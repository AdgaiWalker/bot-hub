import { Hono } from 'hono';
import { decodeStrictUtf8, sha256Prefixed, verifyNodeManifest } from '@bot-hub/protocol';

export interface EdgeIntakeEnv {
  AUDITOR_WEBHOOK_URL?: string;
  INTAKE_HMAC_SECRET?: string;
}

export interface RateLimitConfig {
  enabled?: boolean;
  maxPerIpPerHour?: number;
  maxPerDomainPerDay?: number;
}

export interface IntakeAppOptions {
  fetcher?: typeof fetch;
  maxRedirects?: number;
  maxManifestBytes?: number;
  timeoutMs?: number;
  rateLimit?: RateLimitConfig;
  nowFn?: () => number;
}

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const VALID_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
const RESERVED_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.arpa',
  '.home',
  '.lan',
  '.localdomain',
];

/**
 * 严格校验公网可注册域名：
 * 拦截所有 IPv4（如 127.0.0.1 / 169.254.169.254）、IPv6（如 [::ffff:127.0.0.1]）、
 * 协议前缀、端口与内网保留后缀（.local / .internal / localhost）。
 */
export function isValidPublicDomain(rawDomain: string): boolean {
  const domain = rawDomain.trim().toLowerCase();
  if (!domain || domain.length > 253) return false;
  if (!DOMAIN_RE.test(domain)) return false;
  if (domain === 'localhost') return false;
  if (RESERVED_SUFFIXES.some((suffix) => domain.endsWith(suffix))) return false;
  const labels = domain.split('.');
  const tld = labels[labels.length - 1] ?? '';
  return VALID_TLD_RE.test(tld);
}

/** 仅允许同主域的 apex ↔ www. 跳转（兼容实测的 iwalk.pro 307 → www.iwalk.pro） */
export function isAllowedSameRegistrableRedirect(fromHost: string, toHost: string): boolean {
  const a = fromHost.toLowerCase();
  const b = toHost.toLowerCase();
  if (a === b) return true;
  const stripWww = (h: string) => (h.startsWith('www.') ? h.slice(4) : h);
  return stripWww(a) === stripWww(b);
}

async function computeHmacHex(secret: string, body: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, enc.encode(body));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function readBoundedResponseBytes(res: Response, maxBytes: number): Promise<Uint8Array | null> {
  const declaredLen = res.headers.get('content-length');
  if (declaredLen) {
    const parsed = Number.parseInt(declaredLen, 10);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      return null;
    }
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    return null;
  }
  return buf;
}

class SlidingWindowCounter {
  private readonly buckets = new Map<string, number[]>();

  consume(key: string, nowMs: number, windowMs: number, limit: number): boolean {
    const cutoff = nowMs - windowMs;
    const recent = (this.buckets.get(key) ?? []).filter((ts) => ts > cutoff);
    if (recent.length >= limit) {
      this.buckets.set(key, recent);
      return false;
    }
    recent.push(nowMs);
    this.buckets.set(key, recent);
    return true;
  }
}

export function createEdgeIntakeApp(options?: IntakeAppOptions) {
  const app = new Hono<{ Bindings: EdgeIntakeEnv }>();
  const doFetch = options?.fetcher ?? globalThis.fetch;
  const maxRedirects = options?.maxRedirects ?? 2;
  const maxManifestBytes = options?.maxManifestBytes ?? 256 * 1024;
  const timeoutMs = options?.timeoutMs ?? 3000;
  const nowFn = options?.nowFn ?? (() => Date.now());
  const ipCounter = new SlidingWindowCounter();
  const domainCounter = new SlidingWindowCounter();
  const maxPerIpPerHour = options?.rateLimit?.maxPerIpPerHour ?? 5;
  const maxPerDomainPerDay = options?.rateLimit?.maxPerDomainPerDay ?? 2;
  const forceRateLimit = options?.rateLimit?.enabled === true;

  app.get('/health', (c) => c.json({ status: 'ok', service: 'edge-intake' }));

  /**
   * 零 LLM 算力预检入口：
   * 1. 严格校验公网域名（拒收 IPv4/IPv6 字面量与内网后缀）+ 速率限流；
   * 2. 手动控制 HTTPS 重定向（仅允许同注册域 apex↔www. 最多 2 跳，严禁跨站 302 与协议降级）；
   * 3. 验证 /.well-known/bot-node.json 结构与 Ed25519 签名；
   * 4. 全部通过才携带 expectedManifestSha256 经 HMAC 签名转发 VPS 审稿队列（防 Cloaking / 算力 DoS）。
   */
  app.post('/submit', async (c) => {
    const clientIp =
      c.req.header('cf-connecting-ip')?.trim() ||
      c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ||
      '';
    const rateLimitActive = forceRateLimit || clientIp.length > 0;
    const nowMs = nowFn();

    if (rateLimitActive) {
      const ipKey = clientIp || 'anonymous';
      if (!ipCounter.consume(ipKey, nowMs, 60 * 60 * 1000, maxPerIpPerHour)) {
        return c.json({ code: 'RATE_LIMITED', message: 'IP rate limit exceeded' }, 429);
      }
    }

    let payload: { domain?: unknown };
    try {
      payload = await c.req.json();
    } catch {
      return c.json({ code: 'INVALID_JSON', message: 'Expected JSON body with domain' }, 400);
    }

    const rawDomain = typeof payload.domain === 'string' ? payload.domain.trim().toLowerCase() : '';
    if (!isValidPublicDomain(rawDomain)) {
      return c.json({ code: 'INVALID_DOMAIN', message: 'Invalid public registrable domain' }, 400);
    }

    const canonicalDomainKey = rawDomain.startsWith('www.') ? rawDomain.slice(4) : rawDomain;
    if (rateLimitActive) {
      if (!domainCounter.consume(canonicalDomainKey, nowMs, 24 * 60 * 60 * 1000, maxPerDomainPerDay)) {
        return c.json({ code: 'DOMAIN_COOLDOWN', message: 'Domain submission cooldown active' }, 429);
      }
    }

    let currentUrl = `https://${rawDomain}/.well-known/bot-node.json`;
    let res: Response | null = null;

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
      const currentParsed = new URL(currentUrl);
      let candidateRes: Response;
      try {
        candidateRes = await doFetch(currentUrl, {
          method: 'GET',
          redirect: 'manual',
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch {
        return c.json(
          { code: 'FETCH_FAILED', message: 'Could not reach /.well-known/bot-node.json' },
          502,
        );
      }

      if (candidateRes.status >= 300 && candidateRes.status < 400) {
        const location = candidateRes.headers.get('location');
        if (!location) {
          return c.json({ code: 'INVALID_REDIRECT', message: 'Redirect missing Location header' }, 422);
        }
        let nextUrl: URL;
        try {
          nextUrl = new URL(location, currentUrl);
        } catch {
          return c.json({ code: 'INVALID_REDIRECT', message: 'Malformed redirect Location' }, 422);
        }

        if (nextUrl.protocol !== 'https:') {
          return c.json(
            { code: 'FORBIDDEN_REDIRECT_PROTOCOL', message: 'Redirect downgraded from https' },
            422,
          );
        }
        if (nextUrl.port && nextUrl.port !== '443') {
          return c.json(
            { code: 'FORBIDDEN_REDIRECT_PORT', message: 'Redirect to non-443 port blocked' },
            422,
          );
        }
        if (nextUrl.username || nextUrl.password) {
          return c.json(
            { code: 'FORBIDDEN_REDIRECT_TARGET', message: 'Redirect with credentials blocked' },
            422,
          );
        }

        const nextHost = nextUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();
        if (!isValidPublicDomain(nextHost)) {
          return c.json(
            { code: 'FORBIDDEN_REDIRECT_TARGET', message: `Redirect target blocked: ${nextHost}` },
            422,
          );
        }
        if (!isAllowedSameRegistrableRedirect(currentParsed.hostname, nextHost)) {
          return c.json(
            {
              code: 'CROSS_DOMAIN_REDIRECT',
              message: `Cross-domain redirect blocked: ${currentParsed.hostname} -> ${nextHost}`,
            },
            422,
          );
        }

        if (hop === maxRedirects) {
          return c.json(
            { code: 'TOO_MANY_REDIRECTS', message: `Exceeded ${maxRedirects} redirects` },
            422,
          );
        }

        currentUrl = nextUrl.toString();
        continue;
      }

      res = candidateRes;
      break;
    }

    if (!res) {
      return c.json({ code: 'TOO_MANY_REDIRECTS', message: `Exceeded ${maxRedirects} redirects` }, 422);
    }

    if (!res.ok) {
      return c.json({ code: 'MANIFEST_NOT_FOUND', message: `Manifest HTTP ${res.status}` }, 422);
    }

    const bytes = await readBoundedResponseBytes(res, maxManifestBytes);
    if (!bytes) {
      return c.json(
        { code: 'MANIFEST_TOO_LARGE', message: `Manifest exceeds ${maxManifestBytes} bytes` },
        422,
      );
    }

    let manifestJson: unknown;
    try {
      const text = decodeStrictUtf8(bytes);
      manifestJson = JSON.parse(text);
    } catch {
      return c.json({ code: 'INVALID_MANIFEST_JSON', message: 'Manifest is not valid UTF-8 JSON' }, 422);
    }

    const finalOrigin = new URL(currentUrl).origin;
    const verified = await verifyNodeManifest(manifestJson, { expectedOrigin: finalOrigin });
    if (!verified.ok) {
      return c.json({ code: 'MANIFEST_REJECTED', issues: verified.issues }, 422);
    }

    const expectedManifestSha256 = await sha256Prefixed(verified.canonicalManifestJson);
    const forwardBody = JSON.stringify({
      origin: verified.manifest.origin,
      publicKey: verified.manifest.identity.publicKey,
      expectedManifestSha256,
      workflowCount: verified.manifest.workflows.length,
      submittedAt: new Date(nowMs).toISOString(),
    });

    const webhookUrl = c.env?.AUDITOR_WEBHOOK_URL;
    const hmacSecret = c.env?.INTAKE_HMAC_SECRET;
    if (webhookUrl && hmacSecret) {
      const signature = await computeHmacHex(hmacSecret, forwardBody);
      const forwardRes = await doFetch(webhookUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-intake-signature': signature,
        },
        body: forwardBody,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!forwardRes.ok) {
        return c.json({ code: 'AUDITOR_UNAVAILABLE', message: 'Failed to enqueue submission' }, 503);
      }
    }

    return c.json(
      {
        status: 'queued',
        origin: verified.manifest.origin,
        expectedManifestSha256,
      },
      202,
    );
  });

  return app;
}

export default createEdgeIntakeApp();
