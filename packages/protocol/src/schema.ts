import { z } from 'zod';
import { findForbiddenUnicode } from './unicode.js';

const BASE64URL_PUBKEY_RE = /^[A-Za-z0-9_-]{43,44}$/;
const SHA256_RE = /^sha256:[a-f0-9]{64}$/;
const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const SEMVER_RE = /^\d+\.\d+\.\d+$/;
const ORIGIN_RE = /^https:\/\/[a-z0-9.-]+$/;
const RAW_URL_RE = /^https:\/\/[^?#]+\.md$/;
const SHELL_OR_ENV_META_RE = /[$%`;|&<>'"]/;

/**
 * 校验工作区内安全相对路径/Glob：
 * 禁止绝对路径、家目录 (~)、Windows 盘符/URI 协议 (:)、父目录穿越 (..)、隐藏点段 (.env/.ssh)、
 * 反斜杠、双斜杠、首尾空白、环境变量/Shell 元字符与一切禁止 Unicode/控制字符。
 */
export function isSafeRelativeWorkspacePath(rawPath: string): boolean {
  if (!rawPath || rawPath.length > 200) return false;
  if (rawPath !== rawPath.trim()) return false;
  if (findForbiddenUnicode(rawPath, { allowLfTab: false }) !== null) return false;

  if (
    rawPath.startsWith('/') ||
    rawPath.includes('~') ||
    rawPath.includes('\\') ||
    rawPath.includes(':') ||
    rawPath.includes('//') ||
    rawPath.includes('..')
  ) {
    return false;
  }
  if (SHELL_OR_ENV_META_RE.test(rawPath)) return false;

  let normalized = rawPath;
  if (normalized.startsWith('./')) {
    normalized = normalized.slice(2);
  }
  if (normalized.endsWith('/')) {
    normalized = normalized.slice(0, -1);
  }
  if (!normalized) return false;

  const segments = normalized.split('/');
  for (const seg of segments) {
    if (!seg || seg.trim().length === 0) return false;
    if (seg.startsWith('.')) return false;
  }
  return true;
}

export const KeyRotationSchema = z
  .object({
    previousPublicKey: z.string().regex(BASE64URL_PUBKEY_RE),
    rotatedAt: z.string().datetime({ offset: true }),
    signedByPreviousKey: z.string().min(64),
  })
  .strict();

export const NodeWorkflowEntrySchema = z
  .object({
    id: z.string().regex(SLUG_RE),
    version: z.string().regex(SEMVER_RE),
    title: z.string().min(2).max(120),
    pageUrl: z.string().url().startsWith('https://'),
    rawUrl: z
      .string()
      .url()
      .regex(RAW_URL_RE, 'rawUrl must be an https URL ending with .md without query or fragment')
      .refine((u) => new URL(u).pathname.endsWith('.md'), 'rawUrl must end with .md'),
    canonicalSha256: z.string().regex(SHA256_RE),
    updatedAt: z.string().datetime({ offset: true }),
  })
  .strict();

export const EndorsementSchema = z
  .object({
    origin: z.string().url().regex(ORIGIN_RE),
    publicKey: z.string().regex(BASE64URL_PUBKEY_RE),
    reason: z.string().min(4).max(200),
    since: z.string().date(),
  })
  .strict();

export const BotNodeManifestSchema = z
  .object({
    specVersion: z.literal('0.1'),
    origin: z.string().url().regex(ORIGIN_RE),
    author: z
      .object({
        name: z.string().min(1).max(64),
        homepage: z.string().url().startsWith('https://'),
        contact: z.string().max(128).optional(),
      })
      .strict(),
    identity: z
      .object({
        keyId: z.string().regex(/^[a-z0-9-]{4,32}$/),
        algorithm: z.literal('Ed25519'),
        publicKey: z.string().regex(BASE64URL_PUBKEY_RE),
        previousKeyRotation: KeyRotationSchema.optional(),
      })
      .strict(),
    workflows: z.array(NodeWorkflowEntrySchema).min(1).max(100),
    endorsements: z.array(EndorsementSchema).max(50).optional(),
    updatedAt: z.string().datetime({ offset: true }),
    signature: z
      .object({
        keyId: z.string().min(1),
        algorithm: z.literal('Ed25519'),
        canonicalization: z.literal('rfc8785'),
        value: z.string().min(64),
      })
      .strict(),
  })
  .strict();

export type BotNodeManifest = z.infer<typeof BotNodeManifestSchema>;
export type NodeWorkflowEntry = z.infer<typeof NodeWorkflowEntrySchema>;

/**
 * 权限契约严格 Fail-Closed：任何未在白名单中声明的键直接拒收。
 */
export const WorkflowCapabilitiesSchema = z
  .object({
    fsMode: z.enum(['read-only', 'workspace-write']),
    readGlobs: z.array(z.string().min(1)).max(20),
    writeDir: z.string().optional(),
    network: z.enum(['none', 'allowlist']),
    allowedDomains: z.array(z.string().min(1)).max(20).default([]),
    shell: z.boolean().default(false),
  })
  .strict();

export const WorkflowIoInputSchema = z
  .object({
    name: z.string().min(1).max(64),
    path: z.string().min(1),
    format: z.string().min(1).max(32),
    required: z.boolean(),
    minFiles: z.number().int().min(1).optional(),
    description: z.string().min(1).max(200),
  })
  .strict();

export const WorkflowIoOutputSchema = z
  .object({
    name: z.string().min(1).max(64),
    path: z.string().min(1),
    format: z.string().min(1).max(32),
    schemaHint: z.string().min(1).max(300),
    pipeCompatibleWith: z.array(z.string().regex(SLUG_RE)).optional(),
  })
  .strict();

export const WorkflowIoContractSchema = z
  .object({
    immutableInputs: z.literal(true),
    onMissingInput: z.literal('halt_and_report'),
    inputs: z.array(WorkflowIoInputSchema).min(1).max(20),
    outputs: z.array(WorkflowIoOutputSchema).min(1).max(10),
  })
  .strict();

/**
 * 顶层普通元数据允许向前兼容（passthrough），但安全核心块 `capabilities` 与 `ioContract` 严格 strict Fail-Closed。
 */
export const WorkflowPackFrontmatterSchema = z
  .object({
    packSpec: z.literal('0.1'),
    id: z.string().regex(SLUG_RE),
    version: z.string().regex(SEMVER_RE),
    title: z.string().min(2).max(120),
    scenario: z.enum(['noise-filter', 'decision-audit', 'local-distill', 'periodic-watch']),
    summary: z.string().min(8).max(300),
    minModelTier: z.enum(['local-small', 'flash', 'frontier']),
    cleanSessionRequired: z.literal(true),
    capabilities: WorkflowCapabilitiesSchema,
    ioContract: WorkflowIoContractSchema,
  })
  .passthrough();

export type WorkflowPackFrontmatter = z.infer<typeof WorkflowPackFrontmatterSchema>;
