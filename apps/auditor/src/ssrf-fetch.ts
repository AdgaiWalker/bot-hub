import dns from 'node:dns/promises';
import net from 'node:net';
import { Agent, fetch as undiciFetch, type Response as UndiciResponse } from 'undici';

export class SsrfBlockedError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
    this.code = code;
  }
}

export interface ResolvedAddress {
  address: string;
  family: number;
}

export interface SafeFetchResult {
  finalUrl: string;
  status: number;
  contentType: string;
  bytes: Uint8Array;
  etag?: string | null;
}

export type SafeFetchTransportResponse = Pick<
  UndiciResponse,
  'status' | 'headers' | 'body' | 'arrayBuffer'
>;

export interface SafeFetchOptions {
  maxRedirects?: number;
  timeoutMs?: number;
  maxBytes?: number;
  ifNoneMatch?: string;
  lookupFn?: (hostname: string) => Promise<ResolvedAddress[]>;
  /**
   * 仅供受控测试靶场注入传输层，生产路径默认使用固定 IP 的 undici Agent。
   */
  transportFetch?: (
    url: string,
    init: { headers: Record<string, string>; signal: AbortSignal },
    pinned: ResolvedAddress,
  ) => Promise<SafeFetchTransportResponse>;
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return -1;
  }
  return (((parts[0]! << 24) >>> 0) + ((parts[1]! << 16) >>> 0) + ((parts[2]! << 8) >>> 0) + parts[3]!) >>> 0;
}

function inIpv4Cidr(ipInt: number, baseIp: string, prefix: number): boolean {
  const base = ipv4ToInt(baseIp);
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

/**
 * 将任意合法 IPv6 字符串（含 :: 压缩与末尾点分十进制混合形式）解析为 8 个 16-bit 段。
 */
function parseIpv6ToGroups(cleanIp: string): number[] | null {
  let normalized = cleanIp;

  // 若包含混合 IPv4 尾部（如 ::ffff:127.0.0.1 或 64:ff9b::169.254.169.254），将其转为两个 16-bit 段
  const lastColon = normalized.lastIndexOf(':');
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes('.')) {
    const v4Part = normalized.slice(lastColon + 1);
    if (!net.isIPv4(v4Part)) return null;
    const v4Int = ipv4ToInt(v4Part);
    const hi = ((v4Int >>> 16) & 0xffff).toString(16);
    const lo = (v4Int & 0xffff).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = normalized.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (part: string): number[] | null => {
    if (!part) return [];
    const segs = part.split(':');
    const out: number[] = [];
    for (const seg of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      out.push(Number.parseInt(seg, 16));
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSegmentList(doubleColonParts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSegmentList(doubleColonParts[0]!);
  const right = parseSegmentList(doubleColonParts[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function ipv4FromTwoGroups(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/**
 * 拦截所有私有、回环、链路本地、CGNAT、多播与保留 IPv4/IPv6
 * （全覆盖 IPv4-mapped ::ffff:0:0/96、NAT64 64:ff9b::/96、6to4 2002::/16 与任意展开格式）。
 */
export function isBlockedIpAddress(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  if (net.isIPv4(ip)) {
    const n = ipv4ToInt(ip);
    if (n < 0) return true;
    return (
      inIpv4Cidr(n, '0.0.0.0', 8) ||
      inIpv4Cidr(n, '10.0.0.0', 8) ||
      inIpv4Cidr(n, '100.64.0.0', 10) ||
      inIpv4Cidr(n, '127.0.0.0', 8) ||
      inIpv4Cidr(n, '169.254.0.0', 16) ||
      inIpv4Cidr(n, '172.16.0.0', 12) ||
      inIpv4Cidr(n, '192.0.0.0', 24) ||
      inIpv4Cidr(n, '192.0.2.0', 24) ||
      inIpv4Cidr(n, '192.168.0.0', 16) ||
      inIpv4Cidr(n, '198.18.0.0', 15) ||
      inIpv4Cidr(n, '198.51.100.0', 24) ||
      inIpv4Cidr(n, '203.0.113.0', 24) ||
      inIpv4Cidr(n, '224.0.0.0', 4) ||
      inIpv4Cidr(n, '240.0.0.0', 4)
    );
  }

  const cleanV6 = ip.split('%')[0] ?? ip;
  if (net.isIPv6(cleanV6)) {
    const g = parseIpv6ToGroups(cleanV6);
    if (!g) return true;

    const firstFiveZero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
    const firstSixZero = firstFiveZero && g[5] === 0;

    // ::/96（含未指定 ::、回环 ::1、以及已废弃的 IPv4-compatible 地址）
    if (firstSixZero) return true;

    // IPv4-mapped ::ffff:0:0/96
    if (firstFiveZero && g[5] === 0xffff) {
      return isBlockedIpAddress(ipv4FromTwoGroups(g[6]!, g[7]!));
    }

    // IPv4-translated ::ffff:0:0:0/96
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
      return isBlockedIpAddress(ipv4FromTwoGroups(g[6]!, g[7]!));
    }

    // Well-Known NAT64 prefix 64:ff9b::/96 & local NAT64 64:ff9b:1::/48
    if (g[0] === 0x0064 && g[1] === 0xff9b) {
      if (g[2] === 0x0001) return true;
      if (g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
        return isBlockedIpAddress(ipv4FromTwoGroups(g[6]!, g[7]!));
      }
    }

    // 6to4 2002::/16（内嵌 IPv4 位于 g[1], g[2]）
    if (g[0] === 0x2002) {
      return isBlockedIpAddress(ipv4FromTwoGroups(g[1]!, g[2]!));
    }

    // Discard-Only 100::/64
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;

    // Documentation 2001:db8::/32
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true;

    // Teredo 2001::/32 (block tunneling to internal networks)
    if (g[0] === 0x2001 && g[1] === 0x0000) return true;

    // ULA fc00::/7
    if ((g[0]! & 0xfe00) === 0xfc00) return true;

    // Link-local fe80::/10
    if ((g[0]! & 0xffc0) === 0xfe80) return true;

    // Deprecated Site-local fec0::/10
    if ((g[0]! & 0xffc0) === 0xfec0) return true;

    // Multicast ff00::/8
    if ((g[0]! & 0xff00) === 0xff00) return true;

    return false;
  }

  // 非法 IP 表达一律 fail-closed 拦截
  return true;
}

const RESERVED_INTERNAL_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.arpa',
  '.home',
  '.lan',
  '.localdomain',
];

function isBlockedHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.$/, '');
  if (!lower || lower === 'localhost') return true;
  if (RESERVED_INTERNAL_SUFFIXES.some((suffix) => lower.endsWith(suffix))) return true;
  return false;
}

/** 仅允许同主域的 apex ↔ www. 跳转（兼容实测的 iwalk.pro 307 → www.iwalk.pro） */
export function isAllowedSameRegistrableRedirect(fromHost: string, toHost: string): boolean {
  const a = fromHost.toLowerCase().replace(/\.$/, '');
  const b = toHost.toLowerCase().replace(/\.$/, '');
  if (!a || !b) return false;
  if (a === b) return true;
  const stripWww = (h: string) => (h.startsWith('www.') ? h.slice(4) : h);
  const rootA = stripWww(a);
  const rootB = stripWww(b);
  return rootA.includes('.') && rootA === rootB;
}

/**
 * 构造将连接固定到单一已校验 IP 且保留 TLS SNI 的 undici Agent（彻底消除 DNS Rebinding TOCTOU 窗口）。
 */
export function createPinnedAgent(hostname: string, pinned: ResolvedAddress): Agent {
  return new Agent({
    connect: {
      servername: hostname,
      lookup: (_host, opts, cb) => {
        if (opts && typeof opts === 'object' && opts.all) {
          (
            cb as (
              err: NodeJS.ErrnoException | null,
              addresses: Array<{ address: string; family: number }>,
            ) => void
          )(null, [{ address: pinned.address, family: pinned.family }]);
          return;
        }
        (
          cb as (err: NodeJS.ErrnoException | null, address: string, family: number) => void
        )(null, pinned.address, pinned.family);
      },
    },
  });
}

async function readBoundedBytes(
  res: SafeFetchTransportResponse,
  maxBytes: number,
): Promise<Uint8Array> {
  const contentLengthHeader = res.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new SsrfBlockedError('RESPONSE_TOO_LARGE', `Response exceeds ${maxBytes} bytes`);
    }
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new SsrfBlockedError('RESPONSE_TOO_LARGE', `Response exceeds ${maxBytes} bytes`);
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }

    const combined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return combined;
  }

  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new SsrfBlockedError('RESPONSE_TOO_LARGE', `Response exceeds ${maxBytes} bytes`);
  }
  return buf;
}

/**
 * 抗 SSRF / DNS Rebinding 抓取器：
 * 1. 仅允许 https: 且默认 443 端口，禁止内嵌凭据、直接 IP 字面量与保留内网域名；
 * 2. 先解析 DNS 并校验全部解析结果均不在私有/保留网段；
 * 3. 通过自定义 undici Agent 将连接固定到已校验 IP 并设置 TLS SNI，消除 DNS Rebinding TOCTOU 窗口；
 * 4. 最多允许 2 跳同域 apex↔www. HTTPS 重定向，每跳重验 IP。
 */
export async function safeFetchText(
  initialUrl: string,
  options?: SafeFetchOptions,
): Promise<SafeFetchResult> {
  const maxRedirects = options?.maxRedirects ?? 2;
  const timeoutMs = options?.timeoutMs ?? 5000;
  const maxBytes = options?.maxBytes ?? 256 * 1024;
  const lookupFn =
    options?.lookupFn ??
    (async (hostname: string) => dns.lookup(hostname, { all: true, verbatim: true }));

  let currentUrl = initialUrl;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    let parsed: URL;
    try {
      parsed = new URL(currentUrl);
    } catch {
      throw new SsrfBlockedError('INVALID_URL', `Invalid URL: ${currentUrl}`);
    }

    if (parsed.protocol !== 'https:') {
      throw new SsrfBlockedError('FORBIDDEN_PROTOCOL', `Only https: is allowed (${parsed.protocol})`);
    }
    if (parsed.port && parsed.port !== '443') {
      throw new SsrfBlockedError('FORBIDDEN_PORT', `Non-443 port blocked (${parsed.port})`);
    }
    if (parsed.username || parsed.password) {
      throw new SsrfBlockedError('FORBIDDEN_CREDENTIALS', 'Embedded URL credentials are forbidden');
    }

    const hostname = parsed.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(hostname) !== 0) {
      throw new SsrfBlockedError('RAW_IP_FORBIDDEN', 'Direct IP literal URLs are forbidden');
    }
    if (isBlockedHostname(hostname)) {
      throw new SsrfBlockedError('BLOCKED_INTERNAL_HOST', `Internal/reserved hostname blocked: ${hostname}`);
    }

    const addresses = await lookupFn(hostname);
    if (addresses.length === 0) {
      throw new SsrfBlockedError('DNS_EMPTY', `No DNS records for ${hostname}`);
    }
    for (const entry of addresses) {
      if (isBlockedIpAddress(entry.address)) {
        throw new SsrfBlockedError(
          'BLOCKED_PRIVATE_IP',
          `Resolved IP ${entry.address} for ${hostname} is in blocked CIDR`,
        );
      }
    }

    const pinned = addresses[0]!;
    const headers: Record<string, string> = {
      'user-agent': 'BotHubAuditor/0.1 (+https://goodloop.si)',
      accept: 'application/json, text/markdown, text/plain;q=0.9',
    };
    if (options?.ifNoneMatch) {
      headers['if-none-match'] = options.ifNoneMatch;
    }

    const agent = options?.transportFetch ? null : createPinnedAgent(hostname, pinned);

    try {
      const res: SafeFetchTransportResponse = options?.transportFetch
        ? await options.transportFetch(
            currentUrl,
            { headers, signal: AbortSignal.timeout(timeoutMs) },
            pinned,
          )
        : await undiciFetch(currentUrl, {
            method: 'GET',
            redirect: 'manual',
            dispatcher: agent!,
            headers,
            signal: AbortSignal.timeout(timeoutMs),
          });

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (!location) {
          throw new SsrfBlockedError('INVALID_REDIRECT', 'Redirect missing Location header');
        }
        const nextUrl = new URL(location, currentUrl);
        if (nextUrl.protocol !== 'https:') {
          throw new SsrfBlockedError('FORBIDDEN_REDIRECT_PROTOCOL', 'Redirect downgraded from https');
        }
        if (nextUrl.port && nextUrl.port !== '443') {
          throw new SsrfBlockedError('FORBIDDEN_PORT', `Redirect to non-443 port blocked (${nextUrl.port})`);
        }
        const nextHost = nextUrl.hostname.replace(/^\[|\]$/g, '');
        if (net.isIP(nextHost) !== 0) {
          throw new SsrfBlockedError('RAW_IP_FORBIDDEN', `Redirect to IP literal blocked: ${nextHost}`);
        }
        if (!isAllowedSameRegistrableRedirect(hostname, nextHost)) {
          throw new SsrfBlockedError(
            'CROSS_DOMAIN_REDIRECT',
            `Cross-domain redirect blocked: ${hostname} -> ${nextHost}`,
          );
        }
        if (res.body && typeof res.body.cancel === 'function') {
          await res.body.cancel().catch(() => {});
        }
        currentUrl = nextUrl.toString();
        continue;
      }

      const buf = await readBoundedBytes(res, maxBytes);

      return {
        finalUrl: currentUrl,
        status: res.status,
        contentType: res.headers.get('content-type') ?? '',
        bytes: buf,
        etag: res.headers.get('etag'),
      };
    } finally {
      if (agent) {
        await agent.close().catch(() => {});
      }
    }
  }

  throw new SsrfBlockedError('TOO_MANY_REDIRECTS', `Exceeded ${maxRedirects} redirects`);
}
