import { describe, expect, it } from 'vitest';
import {
  canonicalizeJson,
  generateEd25519KeyPair,
  hashCanonicalMarkdown,
  signCanonicalBytes,
} from '@bot-hub/protocol';
import {
  createEdgeIntakeApp,
  isAllowedSameRegistrableRedirect,
  isValidPublicDomain,
} from '../src/index.js';

async function buildSignedManifest(origin: string) {
  const kp = await generateEd25519KeyPair();
  const { canonicalSha256 } = await hashCanonicalMarkdown('# demo\n');
  const unsigned = {
    specVersion: '0.1' as const,
    origin,
    author: { name: 'Walker', homepage: `${origin}/` },
    identity: { keyId: 'main-2026', algorithm: 'Ed25519' as const, publicKey: kp.publicKey },
    workflows: [
      {
        id: 'demo-pack',
        version: '1.0.0',
        title: '演示工作流',
        pageUrl: `${origin}/workflows/demo-pack`,
        rawUrl: `${origin}/workflows/demo-pack/index.md`,
        canonicalSha256,
        updatedAt: '2026-12-07T04:00:00Z',
      },
    ],
    updatedAt: '2026-12-07T04:00:00Z',
  };
  const sig = await signCanonicalBytes(canonicalizeJson(unsigned), kp.privateKeyPkcs8);
  return {
    kp,
    manifest: {
      ...unsigned,
      signature: {
        keyId: 'main-2026',
        algorithm: 'Ed25519' as const,
        canonicalization: 'rfc8785' as const,
        value: sig,
      },
    },
  };
}

describe('@bot-hub/edge-intake pre-flight & G1-4 guards', () => {
  it('rejects raw IPv4/IPv6 literals, metadata hosts, and internal domains without calling fetch (G1-4)', async () => {
    const blockedInputs = [
      '127.0.0.1',
      '169.254.169.254',
      '10.0.0.1',
      '192.168.1.1',
      '[::ffff:127.0.0.1]',
      '::ffff:127.0.0.1',
      '::1',
      'localhost',
      'api.localhost',
      'metadata.google.internal',
      'nas.local',
      'http://127.0.0.1',
      'https://iwalk.pro',
      'iwalk.pro:8443',
    ];

    let fetchCalled = false;
    const app = createEdgeIntakeApp({
      fetcher: async () => {
        fetchCalled = true;
        return new Response('nope', { status: 404 });
      },
    });

    for (const domain of blockedInputs) {
      expect(isValidPublicDomain(domain), `expected ${domain} invalid`).toBe(false);
      const res = await app.request('/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ domain }),
      });
      expect(res.status, `expected 400 for ${domain}`).toBe(400);
    }

    expect(fetchCalled).toBe(false);
    expect(isValidPublicDomain('iwalk.pro')).toBe(true);
    expect(isValidPublicDomain('www.iwalk.pro')).toBe(true);
    expect(isValidPublicDomain('goodloop.si')).toBe(true);
    expect(isAllowedSameRegistrableRedirect('iwalk.pro', 'www.iwalk.pro')).toBe(true);
    expect(isAllowedSameRegistrableRedirect('iwalk.pro', 'evil.example')).toBe(false);
  });

  it('blocks cross-domain 302, IP redirect, HTTP downgrade, and redirect loops with 0 VPS webhook wakeups (G1-4)', async () => {
    const redirectAttackCases = [
      {
        name: 'cross-domain 302',
        location: 'https://victim.example/.well-known/bot-node.json',
        expectedCode: 'CROSS_DOMAIN_REDIRECT',
      },
      {
        name: 'redirect to 169.254.169.254',
        location: 'https://169.254.169.254/latest/meta-data/',
        expectedCode: 'FORBIDDEN_REDIRECT_TARGET',
      },
      {
        name: 'redirect to [::ffff:127.0.0.1]',
        location: 'https://[::ffff:127.0.0.1]/.well-known/bot-node.json',
        expectedCode: 'FORBIDDEN_REDIRECT_TARGET',
      },
      {
        name: 'redirect downgrade to http',
        location: 'http://www.evil.example/.well-known/bot-node.json',
        expectedCode: 'FORBIDDEN_REDIRECT_PROTOCOL',
      },
      {
        name: 'redirect to non-443 port',
        location: 'https://www.evil.example:8443/.well-known/bot-node.json',
        expectedCode: 'FORBIDDEN_REDIRECT_PORT',
      },
    ];

    for (const tc of redirectAttackCases) {
      let webhookCalls = 0;
      const app = createEdgeIntakeApp({
        fetcher: async (input) => {
          const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
          if (url.includes('auditor.internal')) {
            webhookCalls += 1;
            return new Response('ok', { status: 202 });
          }
          return new Response(null, {
            status: 302,
            headers: { location: tc.location },
          });
        },
      });

      const res = await app.request(
        '/submit',
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ domain: 'evil.example' }),
        },
        {
          AUDITOR_WEBHOOK_URL: 'https://auditor.internal/webhook/intake',
          INTAKE_HMAC_SECRET: 'edge-secret',
        },
      );

      expect(res.status, tc.name).toBe(422);
      const body = (await res.json()) as { code: string };
      expect(body.code, tc.name).toBe(tc.expectedCode);
      expect(webhookCalls, `${tc.name} must never wake VPS`).toBe(0);
    }

    // Redirect loop (>2 hops) blocked
    const loopApp = createEdgeIntakeApp({
      fetcher: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const next = url.includes('www.')
          ? 'https://loop.example/.well-known/bot-node.json'
          : 'https://www.loop.example/.well-known/bot-node.json';
        return new Response(null, { status: 307, headers: { location: next } });
      },
    });
    const loopRes = await loopApp.request('/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ domain: 'loop.example' }),
    });
    expect(loopRes.status).toBe(422);
    expect(((await loopRes.json()) as { code: string }).code).toBe('TOO_MANY_REDIRECTS');
  });

  it('allows iwalk.pro 307 -> www.iwalk.pro, verifies Ed25519 signature, and forwards HMAC payload with expectedManifestSha256', async () => {
    const { manifest } = await buildSignedManifest('https://www.iwalk.pro');
    const forwarded: Array<{ url: string; signature: string; body: string }> = [];

    const app = createEdgeIntakeApp({
      fetcher: async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === 'https://iwalk.pro/.well-known/bot-node.json') {
          return new Response(null, {
            status: 307,
            headers: { location: 'https://www.iwalk.pro/.well-known/bot-node.json' },
          });
        }
        if (url === 'https://www.iwalk.pro/.well-known/bot-node.json') {
          return new Response(JSON.stringify(manifest), {
            status: 200,
            headers: { 'content-type': 'application/json; charset=utf-8' },
          });
        }
        if (url === 'https://auditor.example/webhook/intake') {
          const headers = new Headers(init?.headers);
          forwarded.push({
            url,
            signature: headers.get('x-intake-signature') ?? '',
            body: String(init?.body ?? ''),
          });
          return new Response(JSON.stringify({ status: 'accepted', submissionId: 1 }), { status: 202 });
        }
        return new Response('not found', { status: 404 });
      },
    });

    const res = await app.request(
      '/submit',
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ domain: 'iwalk.pro' }),
      },
      {
        AUDITOR_WEBHOOK_URL: 'https://auditor.example/webhook/intake',
        INTAKE_HMAC_SECRET: 'shared-hmac-secret',
      },
    );

    expect(res.status).toBe(202);
    const body = (await res.json()) as {
      status: string;
      origin: string;
      expectedManifestSha256: string;
    };
    expect(body.status).toBe('queued');
    expect(body.origin).toBe('https://www.iwalk.pro');
    expect(body.expectedManifestSha256).toMatch(/^sha256:[a-f0-9]{64}$/);

    expect(forwarded).toHaveLength(1);
    expect(forwarded[0]?.signature).toMatch(/^[a-f0-9]{64}$/);
    const forwardedPayload = JSON.parse(forwarded[0]!.body) as {
      origin: string;
      expectedManifestSha256: string;
    };
    expect(forwardedPayload.origin).toBe('https://www.iwalk.pro');
    expect(forwardedPayload.expectedManifestSha256).toBe(body.expectedManifestSha256);
  });

  it('drops 50 invalid/forged submissions at edge with 0 VPS webhook wakeups (G5-5) and enforces IP/domain rate limits (T6)', async () => {
    const { manifest } = await buildSignedManifest('https://forged.example');
    const forgedManifest = {
      ...manifest,
      signature: {
        ...manifest.signature,
        value: 'A'.repeat(86),
      },
    };

    let webhookCalls = 0;
    const app = createEdgeIntakeApp({
      fetcher: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.includes('webhook')) {
          webhookCalls += 1;
          return new Response('ok', { status: 202 });
        }
        return new Response(JSON.stringify(forgedManifest), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });

    for (let i = 0; i < 50; i += 1) {
      const res = await app.request(
        '/submit',
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ domain: 'forged.example' }),
        },
        {
          AUDITOR_WEBHOOK_URL: 'https://auditor.example/webhook/intake',
          INTAKE_HMAC_SECRET: 'shared-hmac-secret',
        },
      );
      expect(res.status).toBe(422);
    }
    expect(webhookCalls).toBe(0);

    // Rate limit test: 5 req/hour per IP and 2 req/day per domain
    const { manifest: validManifest } = await buildSignedManifest('https://rate-ok.example');
    const limitedApp = createEdgeIntakeApp({
      rateLimit: { enabled: true, maxPerIpPerHour: 5, maxPerDomainPerDay: 2 },
      fetcher: async () =>
        new Response(JSON.stringify(validManifest), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });

    // Same domain submitted 3 times from same IP -> 3rd hits DOMAIN_COOLDOWN (429)
    const r1 = await limitedApp.request('/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.10' },
      body: JSON.stringify({ domain: 'rate-ok.example' }),
    });
    const r2 = await limitedApp.request('/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.10' },
      body: JSON.stringify({ domain: 'rate-ok.example' }),
    });
    const r3 = await limitedApp.request('/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.10' },
      body: JSON.stringify({ domain: 'rate-ok.example' }),
    });
    expect(r1.status).toBe(202);
    expect(r2.status).toBe(202);
    expect(r3.status).toBe(429);
    expect(((await r3.json()) as { code: string }).code).toBe('DOMAIN_COOLDOWN');

    // Different domains from the same IP -> 6th request in 1 hour hits RATE_LIMITED (429)
    const ipApp = createEdgeIntakeApp({
      rateLimit: { enabled: true, maxPerIpPerHour: 5, maxPerDomainPerDay: 2 },
      fetcher: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const origin = new URL(url).origin;
        const { manifest: m } = await buildSignedManifest(origin);
        return new Response(JSON.stringify(m), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });
    for (let i = 1; i <= 5; i += 1) {
      const okRes = await ipApp.request('/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.7' },
        body: JSON.stringify({ domain: `node${i}.example` }),
      });
      expect(okRes.status).toBe(202);
    }
    const sixth = await ipApp.request('/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.7' },
      body: JSON.stringify({ domain: 'node6.example' }),
    });
    expect(sixth.status).toBe(429);
    expect(((await sixth.json()) as { code: string }).code).toBe('RATE_LIMITED');
  });
});
