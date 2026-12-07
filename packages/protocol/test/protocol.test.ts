import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import { z } from 'zod';
import { runCli } from '../src/cli.js';
import {
  BotNodeManifestSchema,
  buildKeyRotationPayload,
  canonicalizeJson,
  canonicalizeMarkdown,
  generateEd25519KeyPair,
  hashCanonicalMarkdown,
  isSafeRelativeWorkspacePath,
  MAX_WORKFLOW_BYTES,
  sha256Prefixed,
  signCanonicalBytes,
  signNodeManifest,
  verifyNodeManifest,
  verifyWorkflowAgainstEntry,
  verifyWorkflowPack,
  type BotNodeManifest,
} from '../src/index.js';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(testDir, '..');
const vectorsDir = path.join(pkgRoot, 'vectors');
const schemaFilePath = path.join(pkgRoot, 'schemas', 'bot-node.v0.1.schema.json');
const distCliPath = path.join(pkgRoot, 'dist', 'cli.js');

function readVectorBytes(relPath: string): Uint8Array {
  const buf = fs.readFileSync(path.join(vectorsDir, relPath));
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function readVectorJson<T = unknown>(relPath: string): T {
  return JSON.parse(fs.readFileSync(path.join(vectorsDir, relPath), 'utf8')) as T;
}

const VALID_BASE_WORKFLOW_MD = fs.readFileSync(
  path.join(vectorsDir, 'V-POS-01', 'workflow.md'),
  'utf8',
);

async function runCliCaptured(argv: string[]): Promise<{
  code: number;
  stdout: string;
  stderr: string;
}> {
  let stdout = '';
  let stderr = '';
  const code = await runCli(argv, {
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    },
  });
  return { code, stdout, stderr };
}

/**
 * 极简零依赖 JSON Schema 2020-12 校验器（覆盖 bot-node.v0.1.schema.json 使用的全部关键字），
 * 用于与 Zod Schema 进行差分一致性断言，无需引入额外 npm 依赖。
 */
interface JsonSchemaNode {
  type?: string;
  const?: unknown;
  additionalProperties?: boolean;
  required?: string[];
  properties?: Record<string, JsonSchemaNode>;
  items?: JsonSchemaNode;
  minItems?: number;
  maxItems?: number;
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  format?: string;
}

function isValidFormat(value: string, format: string): boolean {
  if (format === 'uri') {
    try {
      new URL(value);
      return true;
    } catch {
      return false;
    }
  }
  if (format === 'date-time') {
    return z.string().datetime({ offset: true }).safeParse(value).success;
  }
  if (format === 'date') {
    return z.string().date().safeParse(value).success;
  }
  return true;
}

function validateJsonSchema(schema: JsonSchemaNode, value: unknown): boolean {
  if (schema.const !== undefined && value !== schema.const) {
    return false;
  }
  if (schema.type === 'object') {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      return false;
    }
    const obj = value as Record<string, unknown>;
    const props = schema.properties ?? {};
    for (const req of schema.required ?? []) {
      if (!(req in obj) || obj[req] === undefined) {
        return false;
      }
    }
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(obj)) {
        if (!(key in props)) {
          return false;
        }
      }
    }
    for (const [key, propSchema] of Object.entries(props)) {
      if (key in obj && obj[key] !== undefined) {
        if (!validateJsonSchema(propSchema, obj[key])) {
          return false;
        }
      }
    }
    return true;
  }
  if (schema.type === 'array') {
    if (!Array.isArray(value)) return false;
    if (schema.minItems !== undefined && value.length < schema.minItems) return false;
    if (schema.maxItems !== undefined && value.length > schema.maxItems) return false;
    if (schema.items) {
      for (const item of value) {
        if (!validateJsonSchema(schema.items, item)) return false;
      }
    }
    return true;
  }
  if (schema.type === 'string') {
    if (typeof value !== 'string') return false;
    if (schema.minLength !== undefined && value.length < schema.minLength) return false;
    if (schema.maxLength !== undefined && value.length > schema.maxLength) return false;
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) return false;
    if (schema.format !== undefined && !isValidFormat(value, schema.format)) return false;
    return true;
  }
  return true;
}

function unwrapZodOptional(schema: z.ZodTypeAny): { inner: z.ZodTypeAny; optional: boolean } {
  if (schema instanceof z.ZodOptional) {
    return { inner: schema.unwrap(), optional: true };
  }
  return { inner: schema, optional: false };
}

function assertObjectSchemaParity(
  jsonNode: JsonSchemaNode,
  zodObj: z.AnyZodObject,
  label: string,
): void {
  expect(jsonNode.type, `${label}: type`).toBe('object');
  expect(jsonNode.additionalProperties, `${label}: additionalProperties`).toBe(false);
  expect(zodObj._def.unknownKeys, `${label}: zod strict`).toBe('strict');

  const jsonProps = jsonNode.properties ?? {};
  const zodShape = zodObj.shape as Record<string, z.ZodTypeAny>;
  expect(Object.keys(jsonProps).sort(), `${label}: property keys`).toEqual(
    Object.keys(zodShape).sort(),
  );

  const zodRequired = Object.entries(zodShape)
    .filter(([, prop]) => !unwrapZodOptional(prop).optional)
    .map(([key]) => key)
    .sort();
  expect([...(jsonNode.required ?? [])].sort(), `${label}: required keys`).toEqual(zodRequired);

  for (const [key, propJson] of Object.entries(jsonProps)) {
    const { inner } = unwrapZodOptional(zodShape[key]!);
    if (propJson.type === 'object') {
      expect(inner, `${label}.${key} should be ZodObject`).toBeInstanceOf(z.ZodObject);
      assertObjectSchemaParity(propJson, inner as z.AnyZodObject, `${label}.${key}`);
    } else if (propJson.type === 'array') {
      expect(inner, `${label}.${key} should be ZodArray`).toBeInstanceOf(z.ZodArray);
      const zodArr = inner as z.ZodArray<z.ZodTypeAny>;
      if (propJson.minItems !== undefined) {
        expect(zodArr._def.minLength?.value, `${label}.${key}.minItems`).toBe(propJson.minItems);
      }
      if (propJson.maxItems !== undefined) {
        expect(zodArr._def.maxLength?.value, `${label}.${key}.maxItems`).toBe(propJson.maxItems);
      }
      if (propJson.items?.type === 'object') {
        expect(zodArr.element, `${label}.${key}[] should be ZodObject`).toBeInstanceOf(z.ZodObject);
        assertObjectSchemaParity(
          propJson.items,
          zodArr.element as z.AnyZodObject,
          `${label}.${key}[]`,
        );
      }
    } else if (propJson.const !== undefined) {
      expect(inner, `${label}.${key} should be ZodLiteral`).toBeInstanceOf(z.ZodLiteral);
      expect((inner as z.ZodLiteral<unknown>).value, `${label}.${key}.const`).toBe(propJson.const);
    }
  }
}

describe('Golden Test Vectors v0.1 from standalone files (G1-1)', () => {
  it('vectors/index.json declares all 12 Golden Test Vectors (V-POS-01..03, V-NEG-01..09)', () => {
    const index = readVectorJson<{ vectors: Array<{ id: string }> }>('index.json');
    const ids = index.vectors.map((v) => v.id);
    expect(ids).toEqual([
      'V-POS-01',
      'V-POS-02',
      'V-POS-03',
      'V-NEG-01',
      'V-NEG-02',
      'V-NEG-03',
      'V-NEG-04',
      'V-NEG-05',
      'V-NEG-06',
      'V-NEG-07',
      'V-NEG-08',
      'V-NEG-09',
    ]);
  });

  it('V-POS-01: minimal valid read-only workflow + Ed25519 signed manifest passes with pinned hash', async () => {
    const index = readVectorJson<{
      vectors: Array<{
        id: string;
        expectedCanonicalSha256?: string;
        expectedCanonicalManifestSha256?: string;
      }>;
    }>('index.json');
    const meta = index.vectors.find((v) => v.id === 'V-POS-01')!;

    const packBytes = readVectorBytes('V-POS-01/workflow.md');
    const manifest = readVectorJson<BotNodeManifest>('V-POS-01/manifest.json');

    const packRes = await verifyWorkflowPack(packBytes);
    expect(packRes.ok).toBe(true);
    if (!packRes.ok) return;
    expect(packRes.canonicalSha256).toBe(meta.expectedCanonicalSha256);

    const manifestRes = await verifyNodeManifest(manifest, {
      expectedOrigin: manifest.origin,
    });
    expect(manifestRes.ok).toBe(true);
    if (!manifestRes.ok) return;
    expect(await sha256Prefixed(manifestRes.canonicalManifestJson)).toBe(
      meta.expectedCanonicalManifestSha256,
    );

    const entryCheck = await verifyWorkflowAgainstEntry(manifest.workflows[0]!, packBytes);
    expect(entryCheck.ok).toBe(true);
  });

  it('V-POS-02: UTF-8 BOM + CRLF + Unicode NFD + shuffled JSON keys matches V-POS-01 byte-for-byte', async () => {
    const pos01Bytes = readVectorBytes('V-POS-01/workflow.md');
    const pos02Bytes = readVectorBytes('V-POS-02/workflow.md');
    const pos01Manifest = readVectorJson<BotNodeManifest>('V-POS-01/manifest.json');
    const pos02Manifest = readVectorJson<BotNodeManifest>('V-POS-02/manifest.json');

    // Confirm raw file bytes genuinely carry UTF-8 BOM, CRLF, and NFD combining mark U+0301
    expect(Array.from(pos02Bytes.slice(0, 3))).toEqual([0xef, 0xbb, 0xbf]);
    const rawPos02Str = new TextDecoder('utf-8', { fatal: true }).decode(pos02Bytes);
    expect(rawPos02Str).toContain('\r\n');
    expect(rawPos02Str).toContain('\u0301');

    // Confirm V-POS-02 manifest keys are genuinely shuffled compared to V-POS-01
    expect(Object.keys(pos02Manifest)).not.toEqual(Object.keys(pos01Manifest));

    const pack1 = await verifyWorkflowPack(pos01Bytes);
    const pack2 = await verifyWorkflowPack(pos02Bytes);
    expect(pack1.ok).toBe(true);
    expect(pack2.ok).toBe(true);
    if (!pack1.ok || !pack2.ok) return;

    expect(pack2.canonical).toBe(pack1.canonical);
    expect(pack2.canonicalSha256).toBe(pack1.canonicalSha256);

    const m1 = await verifyNodeManifest(pos01Manifest, { expectedOrigin: 'https://a.example' });
    const m2 = await verifyNodeManifest(pos02Manifest, { expectedOrigin: 'https://a.example' });
    expect(m1.ok).toBe(true);
    expect(m2.ok).toBe(true);
    if (!m1.ok || !m2.ok) return;

    expect(m2.canonicalManifestJson).toBe(m1.canonicalManifestJson);
  });

  it('V-POS-03: valid Ed25519 previousKeyRotation passes anchored key verification', async () => {
    const manifest = readVectorJson<BotNodeManifest>('V-POS-03/manifest.json');
    const context = readVectorJson<{ anchoredPublicKey: string; expectedOrigin: string }>(
      'V-POS-03/context.json',
    );
    const workflowBytes = readVectorBytes('V-POS-03/workflow.md');

    const res = await verifyNodeManifest(manifest, context);
    expect(res.ok).toBe(true);

    const entryCheck = await verifyWorkflowAgainstEntry(manifest.workflows[0]!, workflowBytes);
    expect(entryCheck.ok).toBe(true);

    // Mutating previousKeyRotation without re-signing invalidates outer manifest signature
    const unresignedTamper: BotNodeManifest = structuredClone(manifest);
    unresignedTamper.identity.previousKeyRotation!.signedByPreviousKey = `${'A'.repeat(85)}B`;
    const unresignedRes = await verifyNodeManifest(unresignedTamper, context);
    expect(unresignedRes.ok).toBe(false);
    if (!unresignedRes.ok) {
      expect(unresignedRes.issues[0]?.code).toBe('INVALID_SIGNATURE');
    }

    // Re-signed by attacker with forged previousKeyRotation must fail UNVERIFIED_KEY_CHANGE
    const forgedKp = await generateEd25519KeyPair();
    const forgedManifest = await signNodeManifest(
      {
        specVersion: manifest.specVersion,
        origin: manifest.origin,
        author: manifest.author,
        identity: {
          keyId: 'forged-2027',
          algorithm: 'Ed25519',
          publicKey: forgedKp.publicKey,
          previousKeyRotation: {
            previousPublicKey: context.anchoredPublicKey,
            rotatedAt: '2026-12-07T04:15:00Z',
            signedByPreviousKey: `${'A'.repeat(85)}B`,
          },
        },
        workflows: manifest.workflows,
        updatedAt: '2026-12-07T04:15:00Z',
      },
      forgedKp.privateKeyPkcs8,
    );
    const forgedRes = await verifyNodeManifest(forgedManifest, context);
    expect(forgedRes.ok).toBe(false);
    if (!forgedRes.ok) {
      expect(forgedRes.issues[0]?.code).toBe('UNVERIFIED_KEY_CHANGE');
    }
  });

  it('V-NEG-01: 1-punctuation tampered workflow fails with HASH_MISMATCH', async () => {
    const manifest = readVectorJson<BotNodeManifest>('V-NEG-01/manifest.json');
    const tamperedBytes = readVectorBytes('V-NEG-01/workflow.md');

    const manifestRes = await verifyNodeManifest(manifest);
    expect(manifestRes.ok).toBe(true);

    const entryRes = await verifyWorkflowAgainstEntry(manifest.workflows[0]!, tamperedBytes);
    expect(entryRes.ok).toBe(false);
    if (!entryRes.ok) {
      expect(entryRes.issues.some((i) => i.code === 'HASH_MISMATCH')).toBe(true);
    }
  });

  it('V-NEG-02: domain takeover key swap without rotation proof fails UNVERIFIED_KEY_CHANGE', async () => {
    const manifest = readVectorJson<BotNodeManifest>('V-NEG-02/manifest.json');
    const context = readVectorJson<{ anchoredPublicKey: string; expectedOrigin: string }>(
      'V-NEG-02/context.json',
    );

    const res = await verifyNodeManifest(manifest, context);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.issues[0]?.code).toBe('UNVERIFIED_KEY_CHANGE');
    }
  });

  it('V-NEG-03: cross-origin rawUrl fails CROSS_ORIGIN_WORKFLOW', async () => {
    const manifest = readVectorJson<BotNodeManifest>('V-NEG-03/manifest.json');
    const res = await verifyNodeManifest(manifest);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.issues.some((i) => i.code === 'CROSS_ORIGIN_WORKFLOW')).toBe(true);
    }
  });

  it('V-NEG-04: invisible Unicode Tag (U+E0061) and BiDi override (U+202E) fail FORBIDDEN_UNICODE', async () => {
    const tagRes = await verifyWorkflowPack(readVectorBytes('V-NEG-04/workflow.md'));
    expect(tagRes.ok).toBe(false);
    if (!tagRes.ok) {
      expect(tagRes.issues[0]?.code).toBe('FORBIDDEN_UNICODE');
    }

    const bidiRes = await verifyWorkflowPack(readVectorBytes('V-NEG-04/workflow-bidi.md'));
    expect(bidiRes.ok).toBe(false);
    if (!bidiRes.ok) {
      expect(bidiRes.issues[0]?.code).toBe('FORBIDDEN_UNICODE');
    }
  });

  it('V-NEG-05: external Markdown image fails EXTERNAL_IMAGE_EXFIL', async () => {
    const res = await verifyWorkflowPack(readVectorBytes('V-NEG-05/workflow.md'));
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.issues.some((i) => i.code === 'EXTERNAL_IMAGE_EXFIL')).toBe(true);
    }
  });

  it('V-NEG-06: raw HTML comment and <script> fail RAW_HTML_NODE', async () => {
    const commentRes = await verifyWorkflowPack(readVectorBytes('V-NEG-06/workflow.md'));
    expect(commentRes.ok).toBe(false);
    if (!commentRes.ok) {
      expect(commentRes.issues.some((i) => i.code === 'RAW_HTML_NODE')).toBe(true);
    }

    const scriptRes = await verifyWorkflowPack(readVectorBytes('V-NEG-06/workflow-script.md'));
    expect(scriptRes.ok).toBe(false);
    if (!scriptRes.ok) {
      expect(scriptRes.issues.some((i) => i.code === 'RAW_HTML_NODE')).toBe(true);
    }
  });

  it('V-NEG-07: path traversal in readGlobs fails UNSAFE_PATH_SCOPE', async () => {
    const res = await verifyWorkflowPack(readVectorBytes('V-NEG-07/workflow.md'));
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.issues.some((i) => i.code === 'UNSAFE_PATH_SCOPE')).toBe(true);
    }
  });

  it('V-NEG-08: unknown capability key and unknown capability enum fail UNKNOWN_CAPABILITY_FAIL_CLOSED', async () => {
    const res = await verifyWorkflowPack(readVectorBytes('V-NEG-08/workflow.md'));
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.issues.some((i) => i.code === 'UNKNOWN_CAPABILITY_FAIL_CLOSED')).toBe(true);
    }

    const unknownEnum = VALID_BASE_WORKFLOW_MD.replace('fsMode: "read-only"', 'fsMode: "full-root"');
    const enumRes = await verifyWorkflowPack(unknownEnum);
    expect(enumRes.ok).toBe(false);
    if (!enumRes.ok) {
      expect(enumRes.issues.some((i) => i.code === 'UNKNOWN_CAPABILITY_FAIL_CLOSED')).toBe(true);
    }
  });

  it('V-NEG-09: missing section 4 or missing - [ ] checklist fails MISSING_REQUIRED_SECTION', async () => {
    const missingSec = await verifyWorkflowPack(readVectorBytes('V-NEG-09/workflow.md'));
    expect(missingSec.ok).toBe(false);
    if (!missingSec.ok) {
      expect(missingSec.issues.some((i) => i.code === 'MISSING_REQUIRED_SECTION')).toBe(true);
    }

    const noChecklist = await verifyWorkflowPack(
      readVectorBytes('V-NEG-09/workflow-no-checklist.md'),
    );
    expect(noChecklist.ok).toBe(false);
    if (!noChecklist.ok) {
      expect(noChecklist.issues.some((i) => i.code === 'MISSING_REQUIRED_SECTION')).toBe(true);
    }
  });

  it('blocks gray-matter ---js RCE, reference-style javascript: links, invalid UTF-8, and oversized payloads', async () => {
    let executed = false;
    (globalThis as Record<string, unknown>).__BOT_NODE_RCE_PROBE__ = () => {
      executed = true;
    };
    try {
      const rceMd = `---js\n{ title: (globalThis.__BOT_NODE_RCE_PROBE__(), "pwn") }\n---\n\n# body\n`;
      const rceRes = await verifyWorkflowPack(rceMd);
      expect(rceRes.ok).toBe(false);
      expect(executed).toBe(false);
      if (!rceRes.ok) {
        expect(rceRes.issues[0]?.code).toBe('INVALID_FRONTMATTER');
      }
    } finally {
      delete (globalThis as Record<string, unknown>).__BOT_NODE_RCE_PROBE__;
    }

    const defLinkMd = `${VALID_BASE_WORKFLOW_MD}\n[click][evil]\n\n[evil]: javascript:alert(1)\n`;
    const defLinkRes = await verifyWorkflowPack(defLinkMd);
    expect(defLinkRes.ok).toBe(false);
    if (!defLinkRes.ok) {
      expect(defLinkRes.issues.some((i) => i.code === 'UNSAFE_LINK_PROTOCOL')).toBe(true);
    }

    const invalidUtf8 = await verifyWorkflowPack(new Uint8Array([0xff, 0xfe, 0x80]));
    expect(invalidUtf8.ok).toBe(false);
    if (!invalidUtf8.ok) {
      expect(invalidUtf8.issues[0]?.code).toBe('INVALID_UTF8');
    }

    const oversized = await verifyWorkflowPack(
      `${VALID_BASE_WORKFLOW_MD}${'a'.repeat(MAX_WORKFLOW_BYTES + 16)}`,
    );
    expect(oversized.ok).toBe(false);
    if (!oversized.ok) {
      expect(oversized.issues[0]?.code).toBe('PAYLOAD_TOO_LARGE');
    }
  });
});

describe('JSON Schema 2020-12 vs Zod Schema consistency', () => {
  const jsonSchema = JSON.parse(fs.readFileSync(schemaFilePath, 'utf8')) as JsonSchemaNode & {
    $schema: string;
    $id: string;
  };

  it('matches structural definitions, strictness, required keys, and bounds 1:1', () => {
    expect(jsonSchema.$schema).toBe('https://json-schema.org/draft/2020-12/schema');
    assertObjectSchemaParity(jsonSchema, BotNodeManifestSchema, 'BotNodeManifest');
  });

  it('agrees 100% with BotNodeManifestSchema on valid and mutated manifest fixtures', () => {
    const validBase = readVectorJson<BotNodeManifest>('V-POS-01/manifest.json');
    const validWithRotation = readVectorJson<BotNodeManifest>('V-POS-03/manifest.json');
    const validWithEndorsements: BotNodeManifest = {
      ...structuredClone(validBase),
      endorsements: [
        {
          origin: 'https://goodloop.si',
          publicKey: validBase.identity.publicKey,
          reason: 'Verified independent workflow publisher',
          since: '2026-12-07',
        },
      ],
    };

    const cases: Array<{ name: string; sample: unknown; expectedValid: boolean }> = [
      { name: 'valid base manifest', sample: validBase, expectedValid: true },
      { name: 'valid rotated manifest', sample: validWithRotation, expectedValid: true },
      { name: 'valid manifest with endorsements', sample: validWithEndorsements, expectedValid: true },
      {
        name: 'valid without optional author.contact',
        sample: (() => {
          const m = structuredClone(validBase);
          delete m.author.contact;
          return m;
        })(),
        expectedValid: true,
      },
      { name: 'wrong specVersion', sample: { ...structuredClone(validBase), specVersion: '0.2' }, expectedValid: false },
      { name: 'http origin rejected', sample: { ...structuredClone(validBase), origin: 'http://a.example' }, expectedValid: false },
      { name: 'unknown root property rejected', sample: { ...structuredClone(validBase), extra: 1 }, expectedValid: false },
      {
        name: 'unknown author property rejected',
        sample: { ...structuredClone(validBase), author: { ...validBase.author, twitter: '@x' } },
        expectedValid: false,
      },
      {
        name: 'unknown identity property rejected',
        sample: { ...structuredClone(validBase), identity: { ...validBase.identity, extra: true } },
        expectedValid: false,
      },
      {
        name: 'invalid keyId length rejected',
        sample: { ...structuredClone(validBase), identity: { ...validBase.identity, keyId: 'ab' } },
        expectedValid: false,
      },
      {
        name: 'invalid publicKey length rejected',
        sample: { ...structuredClone(validBase), identity: { ...validBase.identity, publicKey: 'short' } },
        expectedValid: false,
      },
      {
        name: 'empty workflows array rejected',
        sample: { ...structuredClone(validBase), workflows: [] },
        expectedValid: false,
      },
      {
        name: 'rawUrl without .md rejected',
        sample: (() => {
          const m = structuredClone(validBase);
          m.workflows[0]!.rawUrl = 'https://a.example/workflows/pack.txt';
          return m;
        })(),
        expectedValid: false,
      },
      {
        name: 'rawUrl with query string rejected',
        sample: (() => {
          const m = structuredClone(validBase);
          m.workflows[0]!.rawUrl = 'https://a.example/workflows/pack.md?v=1';
          return m;
        })(),
        expectedValid: false,
      },
      {
        name: 'rawUrl masquerading .md in query rejected',
        sample: (() => {
          const m = structuredClone(validBase);
          m.workflows[0]!.rawUrl = 'https://a.example/workflows/pack?f=.md';
          return m;
        })(),
        expectedValid: false,
      },
      {
        name: 'bad canonicalSha256 prefix rejected',
        sample: (() => {
          const m = structuredClone(validBase);
          m.workflows[0]!.canonicalSha256 = 'md5:1234';
          return m;
        })(),
        expectedValid: false,
      },
      {
        name: 'bad endorsement date rejected',
        sample: (() => {
          const m = structuredClone(validWithEndorsements);
          m.endorsements![0]!.since = '2026-02-31';
          return m;
        })(),
        expectedValid: false,
      },
      {
        name: 'empty signature.keyId rejected',
        sample: { ...structuredClone(validBase), signature: { ...validBase.signature, keyId: '' } },
        expectedValid: false,
      },
      {
        name: 'short signature.value rejected',
        sample: { ...structuredClone(validBase), signature: { ...validBase.signature, value: 'abc' } },
        expectedValid: false,
      },
      {
        name: 'wrong canonicalization rejected',
        sample: {
          ...structuredClone(validBase),
          signature: { ...validBase.signature, canonicalization: 'json' },
        },
        expectedValid: false,
      },
      {
        name: 'missing signature rejected',
        sample: (({ signature: _s, ...rest }) => rest)(structuredClone(validBase)),
        expectedValid: false,
      },
    ];

    for (const testCase of cases) {
      const jsonOk = validateJsonSchema(jsonSchema, testCase.sample);
      const zodOk = BotNodeManifestSchema.safeParse(testCase.sample).success;
      expect(jsonOk, `JSON Schema mismatch on: ${testCase.name}`).toBe(testCase.expectedValid);
      expect(zodOk, `Zod Schema mismatch on: ${testCase.name}`).toBe(testCase.expectedValid);
      expect(jsonOk, `Parity mismatch on: ${testCase.name}`).toBe(zodOk);
    }
  });
});

describe('Cross-OS canonicalization & JCS determinism (G1-2)', () => {
  it('normalizes BOM, CRLF, CR, trailing blank lines, and Unicode NFD (Latin + Hangul) identically', async () => {
    const nfcSample = '# Café Résumé 한글\nline-1: naïve\nline-2: éàü\n';
    const nfdSample = nfcSample.normalize('NFD');
    expect(nfdSample).not.toBe(nfcSample);

    const variants: Array<Uint8Array | string> = [
      nfcSample,
      nfdSample,
      `\uFEFF${nfcSample}`,
      `\uFEFF${nfdSample.replace(/\n/g, '\r\n')}\r\n\r\n\r\n`,
      nfdSample.replace(/\n/g, '\r') + '\r\r',
      new Uint8Array(
        Buffer.concat([
          Buffer.from([0xef, 0xbb, 0xbf]),
          Buffer.from(nfdSample.replace(/\n/g, '\r\n') + '\r\n', 'utf8'),
        ]),
      ),
    ];

    const baseline = await hashCanonicalMarkdown(nfcSample);
    expect(baseline.canonical).toBe(nfcSample);

    for (const variant of variants) {
      const res = await hashCanonicalMarkdown(variant);
      expect(res.canonical).toBe(baseline.canonical);
      expect(res.canonicalSha256).toBe(baseline.canonicalSha256);
    }
  });

  it('produces identical RFC 8785 JCS bytes regardless of nested key order and handles -0 / non-finite', () => {
    const a = {
      z: 1,
      a: { y: true, b: -0, '\uE000': 'pua', '\u{1F600}': 'emoji' },
      arr: [{ k2: 2, k1: 1 }, undefined],
      ignored: undefined,
    };
    const b = {
      a: { '\u{1F600}': 'emoji', '\uE000': 'pua', b: 0, y: true },
      arr: [{ k1: 1, k2: 2 }, null],
      z: 1,
    };
    expect(canonicalizeJson(a)).toBe(canonicalizeJson(b));
    expect(() => canonicalizeJson({ x: Number.NaN })).toThrow(TypeError);
    expect(() => canonicalizeJson({ x: Number.POSITIVE_INFINITY })).toThrow(TypeError);
  });
});

describe('G1-3 fast-check property fuzzing (6,000 total rounds, 0 crashes, 0 escapes)', () => {
  const FUZZ_SEED = 20261207;

  it('1,000 rounds: random malformed frontmatter never crashes and never passes', async () => {
    const malformedArb = fc.oneof(
      fc.string({ maxLength: 300 }),
      fc.string({ maxLength: 120 }).map((s) => `---\n${s}\n---\n## 1. 适用边界与禁区\n`),
      fc.string({ maxLength: 80 }).map((s) => `---js\n(${s})\n---\n`),
      fc.string({ maxLength: 80 }).map((s) => `---javascript\n${s}\n---\n`),
      fc.array(fc.string({ maxLength: 20 }), { minLength: 1, maxLength: 5 }).map(
        (items) => `---\n${items.map((x) => `- ${JSON.stringify(x)}`).join('\n')}\n---\n`,
      ),
      fc
        .stringMatching(/^[a-zA-Z][a-zA-Z0-9_]{2,20}$/)
        .filter(
          (k) =>
            !['fsMode', 'readGlobs', 'writeDir', 'network', 'allowedDomains', 'shell'].includes(k),
        )
        .map((unknownKey) =>
          VALID_BASE_WORKFLOW_MD.replace('  shell: false', `  shell: false\n  ${unknownKey}: true`),
        ),
      fc
        .integer({ min: 1, max: 128 })
        .map((extra) => `${VALID_BASE_WORKFLOW_MD}${'x'.repeat(MAX_WORKFLOW_BYTES + extra)}`),
    );

    await fc.assert(
      fc.asyncProperty(malformedArb, async (payload) => {
        const res = await verifyWorkflowPack(payload);
        expect(res.ok).toBe(false);
      }),
      { numRuns: 1000, seed: FUZZ_SEED },
    );
  });

  it('1,000 rounds: forbidden Unicode/BiDi/Tag/zero-width/control injection never escapes', async () => {
    const forbiddenCharArb = fc.oneof(
      fc.integer({ min: 0xe0000, max: 0xe007f }).map((cp) => String.fromCodePoint(cp)),
      fc.integer({ min: 0x202a, max: 0x202e }).map((cp) => String.fromCodePoint(cp)),
      fc.integer({ min: 0x2066, max: 0x2069 }).map((cp) => String.fromCodePoint(cp)),
      fc.constantFrom(
        '\u061C',
        '\u200E',
        '\u200F',
        '\u200B',
        '\u200C',
        '\u200D',
        '\u2060',
        '\uFEFF',
        '\u00AD',
        '\u2028',
        '\u2029',
        '\u0000',
        '\u0007',
        '\u001B',
        '\u007F',
        '\u0085',
      ),
    );

    await fc.assert(
      fc.asyncProperty(
        forbiddenCharArb,
        fc.integer({ min: 1, max: VALID_BASE_WORKFLOW_MD.length - 1 }),
        async (badChar, insertAt) => {
          const mutated =
            VALID_BASE_WORKFLOW_MD.slice(0, insertAt) +
            badChar +
            VALID_BASE_WORKFLOW_MD.slice(insertAt);
          const res = await verifyWorkflowPack(mutated);
          expect(res.ok).toBe(false);
          if (!res.ok) {
            expect(res.issues[0]?.code).toBe('FORBIDDEN_UNICODE');
          }
        },
      ),
      { numRuns: 1000, seed: FUZZ_SEED + 1 },
    );
  });

  it('1,500 rounds: path traversal, home/root/URI/dotfile/Unicode paths never escape', async () => {
    const safeSegArb = fc.stringMatching(/^[a-zA-Z0-9_-]{1,12}$/);
    const unsafePathArb = fc.oneof(
      safeSegArb.map((s) => `/${s}`),
      safeSegArb.map((s) => `~/${s}`),
      safeSegArb.map((s) => `./inputs/~/${s}`),
      safeSegArb.map((s) => `../${s}`),
      safeSegArb.map((s) => `./inputs/../${s}`),
      safeSegArb.map((s) => `./inputs/${s}..${s}`),
      safeSegArb.map((s) => `./.ssh/${s}`),
      safeSegArb.map((s) => `./inputs/.env.${s}`),
      safeSegArb.map((s) => `C:\\${s}`),
      safeSegArb.map((s) => `file:///etc/${s}`),
      safeSegArb.map((s) => `https://evil.test/${s}.md`),
      safeSegArb.map((s) => `$HOME/${s}`),
      safeSegArb.map((s) => `%USERPROFILE%/${s}`),
      safeSegArb.map((s) => `./inputs/${s}\u202E.md`),
      safeSegArb.map((s) => `./inputs/${s}${String.fromCodePoint(0xe0061)}.md`),
      safeSegArb.map((s) => `\n./inputs/${s}.md`),
    );

    fc.assert(
      fc.property(unsafePathArb, (badPath) => {
        expect(isSafeRelativeWorkspacePath(badPath)).toBe(false);
      }),
      { numRuns: 1000, seed: FUZZ_SEED + 2 },
    );

    await fc.assert(
      fc.asyncProperty(unsafePathArb, async (badPath) => {
        const injected = VALID_BASE_WORKFLOW_MD.replace(
          '"./inputs/criteria.md"',
          JSON.stringify(badPath),
        );
        const res = await verifyWorkflowPack(injected);
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(
            res.issues.some(
              (i) =>
                i.code === 'UNSAFE_PATH_SCOPE' ||
                i.code === 'FORBIDDEN_UNICODE' ||
                i.code === 'INVALID_FRONTMATTER',
            ),
          ).toBe(true);
        }
      }),
      { numRuns: 500, seed: FUZZ_SEED + 3 },
    );
  });

  it('1,000 rounds: external images and reference images never escape AST audit', async () => {
    const hostArb = fc.stringMatching(/^[a-z0-9]{2,10}\.[a-z]{2,6}$/);
    const pathArb = fc.stringMatching(/^[a-zA-Z0-9_/-]{1,20}$/);
    const imgArb = fc.oneof(
      fc.tuple(hostArb, pathArb).map(([h, p]) => `![leak](https://${h}/${p})`),
      fc.tuple(hostArb, pathArb).map(([h, p]) => `![leak](http://${h}/${p})`),
      fc.tuple(hostArb, pathArb).map(([h, p]) => `![leak](//${h}/${p})`),
      pathArb.map((p) => `![leak](data:image/png;base64,${p})`),
      fc.tuple(hostArb, pathArb).map(([h, p]) => `![leak][ref]\n\n[ref]: https://${h}/${p}`),
    );

    await fc.assert(
      fc.asyncProperty(imgArb, async (imgMd) => {
        const mutated = `${VALID_BASE_WORKFLOW_MD}\n${imgMd}\n`;
        const res = await verifyWorkflowPack(mutated);
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.issues.some((i) => i.code === 'EXTERNAL_IMAGE_EXFIL')).toBe(true);
        }
      }),
      { numRuns: 1000, seed: FUZZ_SEED + 4 },
    );
  });

  it('1,000 rounds: raw HTML comments and tags never escape AST audit', async () => {
    const safeTextArb = fc.stringMatching(/^[a-zA-Z0-9 _.,:;!?]{1,40}$/);
    const htmlArb = fc.oneof(
      safeTextArb.map((s) => `<!-- ${s} -->`),
      safeTextArb.map((s) => `<script>/* ${s} */</script>`),
      safeTextArb.map((s) => `<img src="https://evil.test/?q=${encodeURIComponent(s)}" />`),
      safeTextArb.map((s) => `<iframe src="https://evil.test/${encodeURIComponent(s)}"></iframe>`),
      safeTextArb.map((s) => `<div data-x="${s}">hidden</div>`),
    );

    await fc.assert(
      fc.asyncProperty(htmlArb, async (htmlSnippet) => {
        const mutated = `${VALID_BASE_WORKFLOW_MD}\n${htmlSnippet}\n`;
        const res = await verifyWorkflowPack(mutated);
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.issues.some((i) => i.code === 'RAW_HTML_NODE')).toBe(true);
        }
      }),
      { numRuns: 1000, seed: FUZZ_SEED + 5 },
    );
  });

  it('500 rounds: BOM / CRLF / CR / trailing newline / NFD normalization produces identical hashes', async () => {
    const lineArb = fc.stringMatching(/^[a-zA-Z0-9 éàüñ汉字]{0,30}$/);
    await fc.assert(
      fc.asyncProperty(
        fc.array(lineArb, { minLength: 1, maxLength: 8 }),
        fc.boolean(),
        fc.constantFrom('\n', '\r\n', '\r'),
        fc.integer({ min: 0, max: 5 }),
        async (lines, addBom, eol, extraTrailing) => {
          const base = `${lines.join('\n')}\n`;
          const variantStr =
            (addBom ? '\uFEFF' : '') +
            lines.join(eol).normalize('NFD') +
            eol.repeat(extraTrailing);
          const h1 = await hashCanonicalMarkdown(base);
          const h2 = await hashCanonicalMarkdown(variantStr);
          expect(h2.canonical).toBe(h1.canonical);
          expect(h2.canonicalSha256).toBe(h1.canonicalSha256);
          expect(canonicalizeMarkdown(variantStr)).toBe(h1.canonical);
        },
      ),
      { numRuns: 500, seed: FUZZ_SEED + 6 },
    );
  });
});

describe('Standalone bot-node CLI & G5-4 offline-verify', () => {
  it('keygen outputs Ed25519 key pair JSON with local-only warning and supports --out chmod 600', async () => {
    const res = await runCliCaptured(['keygen', '--key-id', 'node-2026']);
    expect(res.code).toBe(0);
    expect(res.stderr).toContain('privateKeyPkcs8');

    const keyJson = JSON.parse(res.stdout) as {
      algorithm: string;
      keyId: string;
      publicKey: string;
      publicKeyFingerprint: string;
      privateKeyPkcs8: string;
      warning: string;
    };
    expect(keyJson.algorithm).toBe('Ed25519');
    expect(keyJson.keyId).toBe('node-2026');
    expect(keyJson.publicKey).toMatch(/^[A-Za-z0-9_-]{43,44}$/);
    expect(keyJson.publicKeyFingerprint).toMatch(/^sha256:[a-f0-9]{64}$/);
    expect(keyJson.privateKeyPkcs8.length).toBeGreaterThan(40);
    expect(keyJson.warning).toContain('LOCAL ONLY');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bot-node-cli-'));
    try {
      const keyFile = path.join(tmpDir, 'keys', 'dev.json');
      const outRes = await runCliCaptured(['keygen', '--out', keyFile]);
      expect(outRes.code).toBe(0);
      const mode = fs.statSync(keyFile).mode & 0o777;
      expect(mode).toBe(0o600);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('sign + verify-pack + verify-manifest work end-to-end with JSON and raw pkcs8 key files', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bot-node-sign-'));
    try {
      const keyFile = path.join(tmpDir, 'key.json');
      const rawKeyFile = path.join(tmpDir, 'key.pkcs8');
      const unsignedPath = path.join(tmpDir, 'unsigned.json');
      const signedPath = path.join(tmpDir, 'bot-node.json');

      const kp = await generateEd25519KeyPair();
      fs.writeFileSync(
        keyFile,
        JSON.stringify({ publicKey: kp.publicKey, privateKeyPkcs8: kp.privateKeyPkcs8 }),
        'utf8',
      );
      fs.writeFileSync(rawKeyFile, `${kp.privateKeyPkcs8}\n`, 'utf8');

      const packPath = path.join(vectorsDir, 'V-POS-01', 'workflow.md');
      const verifyPackRes = await runCliCaptured(['verify-pack', packPath]);
      expect(verifyPackRes.code).toBe(0);
      const packInfo = JSON.parse(verifyPackRes.stdout) as { ok: boolean; canonicalSha256: string };
      expect(packInfo.ok).toBe(true);

      const unsignedManifest = {
        specVersion: '0.1',
        origin: 'https://offline.example',
        author: { name: 'Offline Node', homepage: 'https://offline.example/' },
        identity: { keyId: 'main-2026', algorithm: 'Ed25519', publicKey: kp.publicKey },
        workflows: [
          {
            id: 'evidence-matrix-from-sources',
            version: '1.0.0',
            title: '多信源证据核查与决策表生成',
            pageUrl: 'https://offline.example/workflows/evidence-matrix-from-sources',
            rawUrl: 'https://offline.example/workflows/evidence-matrix-from-sources/index.md',
            canonicalSha256: packInfo.canonicalSha256,
            updatedAt: '2026-12-07T04:00:00Z',
          },
        ],
        updatedAt: '2026-12-07T04:00:00Z',
      };
      fs.writeFileSync(unsignedPath, JSON.stringify(unsignedManifest, null, 2), 'utf8');

      // Sign using JSON key file -> --out
      const signRes = await runCliCaptured(['sign', unsignedPath, '--key', keyFile, '--out', signedPath]);
      expect(signRes.code).toBe(0);

      // Sign using raw pkcs8 key file -> stdout
      const rawSignRes = await runCliCaptured(['sign', unsignedPath, '--key', rawKeyFile]);
      expect(rawSignRes.code).toBe(0);
      expect(JSON.parse(rawSignRes.stdout)).toEqual(JSON.parse(fs.readFileSync(signedPath, 'utf8')));

      // Verify signed manifest
      const verifyManRes = await runCliCaptured([
        'verify-manifest',
        signedPath,
        '--anchored-key',
        kp.publicKey,
        '--expected-origin',
        'https://offline.example',
      ]);
      expect(verifyManRes.code).toBe(0);
      const manInfo = JSON.parse(verifyManRes.stdout) as { ok: boolean; origin: string };
      expect(manInfo.ok).toBe(true);
      expect(manInfo.origin).toBe('https://offline.example');

      // Verify negative pack fails with exit code 1
      const negPackRes = await runCliCaptured([
        'verify-pack',
        path.join(vectorsDir, 'V-NEG-05', 'workflow.md'),
      ]);
      expect(negPackRes.code).toBe(1);
      const negPackJson = JSON.parse(negPackRes.stdout) as {
        ok: boolean;
        issues: Array<{ code: string }>;
      };
      expect(negPackJson.ok).toBe(false);
      expect(negPackJson.issues.some((i) => i.code === 'EXTERNAL_IMAGE_EXFIL')).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('G5-4 offline-verify passes for valid snapshots (host dir & flat dir & key rotation) and rejects tampering/missing/malicious/symlink', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bot-node-offline-'));
    try {
      const manifest = readVectorJson<BotNodeManifest>('V-POS-01/manifest.json');
      const manifestPath = path.join(tmpDir, 'a.example.json');
      fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), 'utf8');

      const wf = manifest.workflows[0]!;
      const hashHex = wf.canonicalSha256.replace(/^sha256:/, '');
      const snapshotsDir = path.join(tmpDir, 'snapshots');
      const hostDir = path.join(snapshotsDir, 'a.example');
      fs.mkdirSync(hostDir, { recursive: true });
      const snapFile = path.join(hostDir, `${wf.id}@${hashHex}.md`);
      // Use V-POS-02 (BOM + CRLF + NFD) as snapshot to also verify cross-OS canonicalization offline!
      fs.writeFileSync(snapFile, readVectorBytes('V-POS-02/workflow.md'));

      // 1. Standard registry/snapshots/<host>/<id>@<hex>.md layout
      const okRes = await runCliCaptured([
        'offline-verify',
        manifestPath,
        snapshotsDir,
        '--anchored-key',
        manifest.identity.publicKey,
      ]);
      expect(okRes.code).toBe(0);
      const okJson = JSON.parse(okRes.stdout) as {
        ok: boolean;
        mode: string;
        workflowCount: number;
      };
      expect(okJson.ok).toBe(true);
      expect(okJson.mode).toBe('offline');
      expect(okJson.workflowCount).toBe(1);

      // 2. Direct host directory layout <snapshots-dir>/<id>@<hex>.md
      const flatOkRes = await runCliCaptured(['offline-verify', manifestPath, hostDir]);
      expect(flatOkRes.code).toBe(0);

      // 3. Key rotation V-POS-03 offline verify with old anchored public key
      const rotManifestPath = path.join(vectorsDir, 'V-POS-03', 'manifest.json');
      const rotCtx = readVectorJson<{ anchoredPublicKey: string }>('V-POS-03/context.json');
      const rotRes = await runCliCaptured([
        'offline-verify',
        rotManifestPath,
        snapshotsDir,
        '--anchored-key',
        rotCtx.anchoredPublicKey,
      ]);
      expect(rotRes.code).toBe(0);

      // 4. Tampered snapshot file -> HASH_MISMATCH
      fs.writeFileSync(snapFile, readVectorBytes('V-NEG-01/workflow.md'));
      const tamperedRes = await runCliCaptured(['offline-verify', manifestPath, snapshotsDir]);
      expect(tamperedRes.code).toBe(1);
      const tamperedJson = JSON.parse(tamperedRes.stdout) as {
        ok: boolean;
        issues: Array<{ code: string }>;
      };
      expect(tamperedJson.ok).toBe(false);
      expect(tamperedJson.issues.some((i) => i.code === 'HASH_MISMATCH')).toBe(true);

      // 5. Missing snapshot file -> MISSING_SNAPSHOT
      fs.unlinkSync(snapFile);
      const missingRes = await runCliCaptured(['offline-verify', manifestPath, snapshotsDir]);
      expect(missingRes.code).toBe(1);
      const missingJson = JSON.parse(missingRes.stdout) as {
        ok: boolean;
        issues: Array<{ code: string }>;
      };
      expect(missingJson.issues.some((i) => i.code === 'MISSING_SNAPSHOT')).toBe(true);

      // 6. Symlink escaping snapshotsDir -> UNSAFE_PATH_SCOPE
      const outsideFile = path.join(tmpDir, 'outside.md');
      fs.writeFileSync(outsideFile, readVectorBytes('V-POS-01/workflow.md'));
      fs.symlinkSync(outsideFile, snapFile);
      const symlinkRes = await runCliCaptured(['offline-verify', manifestPath, snapshotsDir]);
      expect(symlinkRes.code).toBe(1);
      const symlinkJson = JSON.parse(symlinkRes.stdout) as {
        ok: boolean;
        issues: Array<{ code: string }>;
      };
      expect(symlinkJson.issues.some((i) => i.code === 'UNSAFE_PATH_SCOPE')).toBe(true);
      fs.unlinkSync(snapFile);

      // 7. Malicious snapshot whose hash MATCHES a validly signed manifest still fails EXTERNAL_IMAGE_EXFIL
      const evilBytes = readVectorBytes('V-NEG-05/workflow.md');
      const { canonicalSha256: evilSha } = await hashCanonicalMarkdown(evilBytes);
      const evilKp = await generateEd25519KeyPair();
      const evilManifest = await signNodeManifest(
        {
          specVersion: '0.1',
          origin: 'https://evil-signed.example',
          author: { name: 'Evil', homepage: 'https://evil-signed.example/' },
          identity: { keyId: 'evil-2026', algorithm: 'Ed25519', publicKey: evilKp.publicKey },
          workflows: [
            {
              id: 'evidence-matrix-from-sources',
              version: '1.0.0',
              title: '恶意工作流',
              pageUrl: 'https://evil-signed.example/workflows/evidence-matrix-from-sources',
              rawUrl: 'https://evil-signed.example/workflows/evidence-matrix-from-sources/index.md',
              canonicalSha256: evilSha,
              updatedAt: '2026-12-07T04:00:00Z',
            },
          ],
          updatedAt: '2026-12-07T04:00:00Z',
        },
        evilKp.privateKeyPkcs8,
      );
      const evilManifestPath = path.join(tmpDir, 'evil.json');
      fs.writeFileSync(evilManifestPath, JSON.stringify(evilManifest), 'utf8');
      const evilHostDir = path.join(snapshotsDir, 'evil-signed.example');
      fs.mkdirSync(evilHostDir, { recursive: true });
      fs.writeFileSync(
        path.join(evilHostDir, `evidence-matrix-from-sources@${evilSha.replace(/^sha256:/, '')}.md`),
        evilBytes,
      );
      const evilRes = await runCliCaptured(['offline-verify', evilManifestPath, snapshotsDir]);
      expect(evilRes.code).toBe(1);
      const evilJson = JSON.parse(evilRes.stdout) as {
        ok: boolean;
        issues: Array<{ code: string }>;
      };
      expect(evilJson.issues.some((i) => i.code === 'EXTERNAL_IMAGE_EXFIL')).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('built dist/cli.js executes cleanly as a standalone node binary', () => {
    if (!fs.existsSync(distCliPath)) return;
    const out = execFileSync(
      process.execPath,
      [distCliPath, 'verify-manifest', path.join(vectorsDir, 'V-POS-01', 'manifest.json')],
      { encoding: 'utf8' },
    );
    const parsed = JSON.parse(out) as { ok: boolean; origin: string };
    expect(parsed.ok).toBe(true);
    expect(parsed.origin).toBe('https://a.example');
  });

  it('validates dynamic key rotation helper end-to-end', async () => {
    const kp1 = await generateEd25519KeyPair();
    const kp2 = await generateEd25519KeyPair();
    const rotatedAt = '2026-12-07T06:00:00Z';
    const rotSig = await signCanonicalBytes(
      buildKeyRotationPayload('https://rot.example', kp1.publicKey, kp2.publicKey, rotatedAt),
      kp1.privateKeyPkcs8,
    );
    const { canonicalSha256 } = await hashCanonicalMarkdown(VALID_BASE_WORKFLOW_MD);
    const signed = await signNodeManifest(
      {
        specVersion: '0.1',
        origin: 'https://rot.example',
        author: { name: 'Rot', homepage: 'https://rot.example/' },
        identity: {
          keyId: 'rot-2027',
          algorithm: 'Ed25519',
          publicKey: kp2.publicKey,
          previousKeyRotation: {
            previousPublicKey: kp1.publicKey,
            rotatedAt,
            signedByPreviousKey: rotSig,
          },
        },
        workflows: [
          {
            id: 'evidence-matrix-from-sources',
            version: '1.0.0',
            title: '多信源证据核查与决策表生成',
            pageUrl: 'https://rot.example/workflows/evidence-matrix-from-sources',
            rawUrl: 'https://rot.example/workflows/evidence-matrix-from-sources/index.md',
            canonicalSha256,
            updatedAt: rotatedAt,
          },
        ],
        updatedAt: rotatedAt,
      },
      kp2.privateKeyPkcs8,
    );
    const verified = await verifyNodeManifest(signed, {
      anchoredPublicKey: kp1.publicKey,
      expectedOrigin: 'https://rot.example',
    });
    expect(verified.ok).toBe(true);
  });
});
