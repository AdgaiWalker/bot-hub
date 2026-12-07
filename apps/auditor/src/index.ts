import { createHmac, timingSafeEqual } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import { AuditorDatabase } from './db.js';
import { ingestNode, type IngestFetcher, type IngestNodeResult } from './ingest.js';
import { SerialQueue } from './queue.js';

export * from './db.js';
export * from './ingest.js';
export * from './local-origin-fetcher.js';
export * from './queue.js';
export * from './sandbox-probe.js';
export * from './ssrf-fetch.js';

export interface AuditorServerOptions {
  dbPath?: string;
  hmacSecret?: string;
  registryDir?: string;
  fetcher?: IngestFetcher;
  runSandboxProbe?: boolean;
  onIngestComplete?: (submissionId: number, result: IngestNodeResult) => void;
}

function verifyHmacHex(secret: string, body: string, signatureHex: string): boolean {
  if (!/^[a-f0-9]{64}$/i.test(signatureHex)) return false;
  const expected = createHmac('sha256', secret).update(body).digest();
  const actual = Buffer.from(signatureHex, 'hex');
  if (expected.length !== actual.length) return false;
  return timingSafeEqual(expected, actual);
}

export function createAuditorApp(options?: AuditorServerOptions) {
  const db = new AuditorDatabase(options?.dbPath ?? ':memory:');
  const queue = new SerialQueue();
  const hmacSecret = options?.hmacSecret ?? process.env.INTAKE_HMAC_SECRET ?? '';
  const registryDir = options?.registryDir ?? process.env.AUDITOR_REGISTRY_DIR;
  const app = new Hono();

  app.get('/health', (c) =>
    c.json({
      status: 'ok',
      service: 'auditor',
      queueDepth: queue.size,
      rssMb: Math.round(process.memoryUsage().rss / (1024 * 1024)),
    }),
  );

  app.get('/submissions/:id', (c) => {
    const id = Number.parseInt(c.req.param('id'), 10);
    if (!Number.isInteger(id) || id <= 0) {
      return c.json({ code: 'INVALID_ID', message: 'Submission id must be a positive integer' }, 400);
    }
    const row = db.getSubmission(id);
    if (!row) {
      return c.json({ code: 'NOT_FOUND', message: 'Submission not found' }, 404);
    }
    return c.json(row, 200);
  });

  app.post('/webhook/intake', async (c) => {
    const rawBody = await c.req.text();
    if (!hmacSecret) {
      return c.json({ code: 'SERVER_MISCONFIGURED', message: 'INTAKE_HMAC_SECRET not set' }, 503);
    }

    const sig = c.req.header('x-intake-signature') ?? '';
    if (!sig || !verifyHmacHex(hmacSecret, rawBody, sig)) {
      return c.json({ code: 'UNAUTHORIZED', message: 'Invalid intake HMAC signature' }, 401);
    }

    let body: { origin?: string; publicKey?: string; expectedManifestSha256?: string };
    try {
      body = JSON.parse(rawBody);
    } catch {
      return c.json({ code: 'INVALID_JSON', message: 'Malformed JSON body' }, 400);
    }

    if (!body.origin || !body.publicKey || !body.expectedManifestSha256) {
      return c.json({ code: 'MISSING_FIELDS', message: 'origin, publicKey, expectedManifestSha256 required' }, 400);
    }

    const submissionId = db.enqueueSubmission({
      origin: body.origin,
      publicKey: body.publicKey,
      expectedManifestSha256: body.expectedManifestSha256,
    });

    if (registryDir) {
      const origin = body.origin;
      const expectedManifestSha256 = body.expectedManifestSha256;
      void queue.enqueue(async () => {
        if (db.isClosed) return;
        const result = await ingestNode({
          origin,
          registryDir,
          expectedManifestSha256,
          fetcher: options?.fetcher,
          db,
          submissionId,
          runSandboxProbe: options?.runSandboxProbe,
        });
        options?.onIngestComplete?.(submissionId, result);
      });
    }

    return c.json({ status: 'accepted', submissionId, queued: Boolean(registryDir) }, 202);
  });

  return { app, db, queue };
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const port = Number(process.env.AUDITOR_PORT ?? 8790);
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const defaultReg = path.resolve(moduleDir, '../../../registry');
  const { app } = createAuditorApp({
    dbPath: process.env.AUDITOR_DB_PATH ?? './auditor.db',
    registryDir: process.env.AUDITOR_REGISTRY_DIR ?? defaultReg,
  });
  serve({ fetch: app.fetch, port, hostname: '127.0.0.1' }, (info) => {
    console.log(`auditor listening on http://127.0.0.1:${info.port}`);
  });
}
