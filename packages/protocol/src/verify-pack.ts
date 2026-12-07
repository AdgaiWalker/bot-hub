import matter from 'gray-matter';
import {
  buildKeyRotationPayload,
  canonicalizeJson,
  hashCanonicalMarkdown,
  signCanonicalBytes,
  verifyCanonicalBytes,
} from './canonical.js';
import {
  BotNodeManifestSchema,
  isSafeRelativeWorkspacePath,
  WorkflowPackFrontmatterSchema,
  type BotNodeManifest,
  type NodeWorkflowEntry,
  type WorkflowPackFrontmatter,
} from './schema.js';
import {
  MAX_WORKFLOW_BYTES,
  scanMarkdownAstSecurity,
  scanRawTextSecurity,
  type ProtocolIssue,
} from './security.js';

const textEncoder = new TextEncoder();

const DISABLED_ENGINE = {
  parse: (): never => {
    throw new Error('Non-YAML frontmatter engines are disabled for security');
  },
  stringify: (): never => {
    throw new Error('Non-YAML frontmatter engines are disabled for security');
  },
};

const SAFE_MATTER_OPTIONS = {
  language: 'yaml',
  engines: {
    js: DISABLED_ENGINE,
    javascript: DISABLED_ENGINE,
    json: DISABLED_ENGINE,
    coffee: DISABLED_ENGINE,
  },
};

export type VerifyWorkflowPackResult =
  | {
      ok: true;
      frontmatter: WorkflowPackFrontmatter;
      body: string;
      canonical: string;
      canonicalSha256: string;
    }
  | {
      ok: false;
      issues: ProtocolIssue[];
    };

export async function verifyWorkflowPack(
  input: Uint8Array | string,
): Promise<VerifyWorkflowPackResult> {
  // 原始字节长度硬上限预检（先于解码与 NFC 规范化，防止超大载荷 DoS）
  const rawByteLength =
    typeof input === 'string' ? textEncoder.encode(input).byteLength : input.byteLength;
  if (rawByteLength > MAX_WORKFLOW_BYTES) {
    return {
      ok: false,
      issues: [
        {
          code: 'PAYLOAD_TOO_LARGE',
          message: `Workflow exceeds max allowed size (${rawByteLength} > ${MAX_WORKFLOW_BYTES} bytes)`,
        },
      ],
    };
  }

  let canonical: string;
  let canonicalSha256: string;
  try {
    const hashed = await hashCanonicalMarkdown(input);
    canonical = hashed.canonical;
    canonicalSha256 = hashed.canonicalSha256;
  } catch (error) {
    return {
      ok: false,
      issues: [
        {
          code: 'INVALID_UTF8',
          message: error instanceof Error ? error.message : 'Invalid UTF-8 bytes',
        },
      ],
    };
  }

  // 轨道 A：原始文本安全扫描
  const rawIssues = scanRawTextSecurity(canonical);
  if (rawIssues.length > 0) {
    return { ok: false, issues: rawIssues };
  }

  // 严格限制仅允许标准 YAML Frontmatter（必须以 "---\n" 起始且存在闭合 "---"，彻底杜绝 ---js eval RCE）
  if (!canonical.startsWith('---\n') || !/\n---(?:\n|$)/.test(canonical.slice(3))) {
    return {
      ok: false,
      issues: [
        {
          code: 'INVALID_FRONTMATTER',
          message: 'Workflow pack must begin with a closed YAML frontmatter block delimited by ---',
        },
      ],
    };
  }

  // 解析 YAML Frontmatter
  let parsedData: Record<string, unknown>;
  let body: string;
  try {
    const parsed = matter(canonical, SAFE_MATTER_OPTIONS);
    if (
      parsed.data === null ||
      typeof parsed.data !== 'object' ||
      Array.isArray(parsed.data)
    ) {
      return {
        ok: false,
        issues: [
          {
            code: 'INVALID_FRONTMATTER',
            message: 'YAML frontmatter must evaluate to a key-value mapping object',
          },
        ],
      };
    }
    parsedData = parsed.data as Record<string, unknown>;
    body = parsed.content;
  } catch (error) {
    return {
      ok: false,
      issues: [
        {
          code: 'INVALID_FRONTMATTER',
          message: error instanceof Error ? error.message : 'Failed to parse frontmatter',
        },
      ],
    };
  }

  const frontmatterCheck = WorkflowPackFrontmatterSchema.safeParse(parsedData);
  if (!frontmatterCheck.success) {
    const issues: ProtocolIssue[] = frontmatterCheck.error.issues.map((issue) => {
      const isUnknownCapability =
        issue.path[0] === 'capabilities' &&
        (issue.code === 'unrecognized_keys' || issue.code === 'invalid_enum_value');
      return {
        code: isUnknownCapability ? 'UNKNOWN_CAPABILITY_FAIL_CLOSED' : 'INVALID_FRONTMATTER',
        message: `${issue.path.join('.') || 'frontmatter'}: ${issue.message}`,
      };
    });
    return { ok: false, issues };
  }

  const fm = frontmatterCheck.data;
  const contractIssues: ProtocolIssue[] = [];

  if (fm.capabilities.network === 'none' && fm.capabilities.allowedDomains.length > 0) {
    contractIssues.push({
      code: 'INVALID_FRONTMATTER',
      message: 'capabilities.allowedDomains must be empty when network is none',
    });
  }
  if (fm.capabilities.network === 'allowlist' && fm.capabilities.allowedDomains.length === 0) {
    contractIssues.push({
      code: 'INVALID_FRONTMATTER',
      message: 'capabilities.allowedDomains must be non-empty when network is allowlist',
    });
  }

  for (const glob of fm.capabilities.readGlobs) {
    if (!isSafeRelativeWorkspacePath(glob)) {
      contractIssues.push({
        code: 'UNSAFE_PATH_SCOPE',
        message: `Unsafe readGlob outside workspace: ${glob}`,
      });
    }
  }
  if (fm.capabilities.writeDir !== undefined) {
    if (fm.capabilities.fsMode === 'read-only') {
      contractIssues.push({
        code: 'UNSAFE_PATH_SCOPE',
        message: 'writeDir must not be set when fsMode is read-only',
      });
    } else if (!isSafeRelativeWorkspacePath(fm.capabilities.writeDir)) {
      contractIssues.push({
        code: 'UNSAFE_PATH_SCOPE',
        message: `Unsafe writeDir outside workspace: ${fm.capabilities.writeDir}`,
      });
    }
  } else if (fm.capabilities.fsMode === 'workspace-write') {
    contractIssues.push({
      code: 'UNSAFE_PATH_SCOPE',
      message: 'writeDir is required when fsMode is workspace-write',
    });
  }

  for (const ioInput of fm.ioContract.inputs) {
    if (!isSafeRelativeWorkspacePath(ioInput.path)) {
      contractIssues.push({
        code: 'UNSAFE_PATH_SCOPE',
        message: `Unsafe ioContract input path: ${ioInput.path}`,
      });
    }
  }
  for (const ioOutput of fm.ioContract.outputs) {
    if (!isSafeRelativeWorkspacePath(ioOutput.path)) {
      contractIssues.push({
        code: 'UNSAFE_PATH_SCOPE',
        message: `Unsafe ioContract output path: ${ioOutput.path}`,
      });
    }
  }

  if (contractIssues.length > 0) {
    return { ok: false, issues: contractIssues };
  }

  // 轨道 B：Markdown AST 安检与四要素校验
  const astIssues = scanMarkdownAstSecurity(body);
  if (astIssues.length > 0) {
    return { ok: false, issues: astIssues };
  }

  return {
    ok: true,
    frontmatter: fm,
    body,
    canonical,
    canonicalSha256,
  };
}

export type VerifyWorkflowSnapshotResult =
  | {
      ok: true;
      pack: Extract<VerifyWorkflowPackResult, { ok: true }>;
    }
  | {
      ok: false;
      issues: ProtocolIssue[];
    };

/**
 * 核对单个离线/抓取工作流快照与 manifest 条目的一致性（双轨安检 + SHA-256 + id/version 一致）。
 */
export async function verifyWorkflowAgainstEntry(
  entry: NodeWorkflowEntry,
  rawBytes: Uint8Array | string,
): Promise<VerifyWorkflowSnapshotResult> {
  const pack = await verifyWorkflowPack(rawBytes);
  if (!pack.ok) {
    return { ok: false, issues: pack.issues };
  }

  const issues: ProtocolIssue[] = [];
  if (pack.canonicalSha256 !== entry.canonicalSha256) {
    issues.push({
      code: 'HASH_MISMATCH',
      message: `Workflow ${entry.id} hash mismatch: expected ${entry.canonicalSha256}, computed ${pack.canonicalSha256}`,
    });
  }
  if (pack.frontmatter.id !== entry.id) {
    issues.push({
      code: 'INVALID_FRONTMATTER',
      message: `Workflow frontmatter id (${pack.frontmatter.id}) does not match manifest entry id (${entry.id})`,
    });
  }
  if (pack.frontmatter.version !== entry.version) {
    issues.push({
      code: 'INVALID_FRONTMATTER',
      message: `Workflow frontmatter version (${pack.frontmatter.version}) does not match manifest entry version (${entry.version})`,
    });
  }

  if (issues.length > 0) {
    return { ok: false, issues };
  }
  return { ok: true, pack };
}

export type VerifyNodeManifestResult =
  | {
      ok: true;
      manifest: BotNodeManifest;
      canonicalManifestJson: string;
    }
  | {
      ok: false;
      issues: ProtocolIssue[];
    };

export async function verifyNodeManifest(
  rawManifest: unknown,
  options?: { anchoredPublicKey?: string; expectedOrigin?: string },
): Promise<VerifyNodeManifestResult> {
  const parsed = BotNodeManifestSchema.safeParse(rawManifest);
  if (!parsed.success) {
    return {
      ok: false,
      issues: parsed.error.issues.map((issue) => ({
        code: 'INVALID_MANIFEST_SCHEMA',
        message: `${issue.path.join('.') || 'manifest'}: ${issue.message}`,
      })),
    };
  }

  const manifest = parsed.data;
  const issues: ProtocolIssue[] = [];

  if (options?.expectedOrigin && manifest.origin !== options.expectedOrigin) {
    issues.push({
      code: 'CROSS_ORIGIN_WORKFLOW',
      message: `Manifest origin ${manifest.origin} does not match expected ${options.expectedOrigin}`,
    });
  }

  // 同源强约束：所有 pageUrl / rawUrl 必须严格属于 manifest.origin
  for (const wf of manifest.workflows) {
    if (new URL(wf.pageUrl).origin !== manifest.origin) {
      issues.push({
        code: 'CROSS_ORIGIN_WORKFLOW',
        message: `Workflow ${wf.id} pageUrl origin mismatch (${wf.pageUrl})`,
      });
    }
    if (new URL(wf.rawUrl).origin !== manifest.origin) {
      issues.push({
        code: 'CROSS_ORIGIN_WORKFLOW',
        message: `Workflow ${wf.id} rawUrl origin mismatch (${wf.rawUrl})`,
      });
    }
  }

  if (manifest.signature.keyId !== manifest.identity.keyId) {
    issues.push({
      code: 'INVALID_SIGNATURE',
      message: 'signature.keyId does not match identity.keyId',
    });
  }

  if (issues.length > 0) {
    return { ok: false, issues };
  }

  // 校验 RFC 8785 规范化 Ed25519 签名
  const { signature, ...unsignedManifest } = manifest;
  const canonicalManifestJson = canonicalizeJson(unsignedManifest);
  const sigValid = await verifyCanonicalBytes(
    canonicalManifestJson,
    signature.value,
    manifest.identity.publicKey,
  );
  if (!sigValid) {
    return {
      ok: false,
      issues: [{ code: 'INVALID_SIGNATURE', message: 'Ed25519 manifest signature invalid' }],
    };
  }

  // 校验密钥锚定与轮换（防域名过期抢注）
  if (
    options?.anchoredPublicKey &&
    options.anchoredPublicKey !== manifest.identity.publicKey
  ) {
    const rotation = manifest.identity.previousKeyRotation;
    if (!rotation || rotation.previousPublicKey !== options.anchoredPublicKey) {
      return {
        ok: false,
        issues: [
          {
            code: 'UNVERIFIED_KEY_CHANGE',
            message: 'Public key changed without valid previousKeyRotation signed by anchored key',
          },
        ],
      };
    }

    const rotationPayload = buildKeyRotationPayload(
      manifest.origin,
      rotation.previousPublicKey,
      manifest.identity.publicKey,
      rotation.rotatedAt,
    );
    const rotationValid = await verifyCanonicalBytes(
      rotationPayload,
      rotation.signedByPreviousKey,
      options.anchoredPublicKey,
    );
    if (!rotationValid) {
      return {
        ok: false,
        issues: [
          {
            code: 'UNVERIFIED_KEY_CHANGE',
            message: 'previousKeyRotation signature failed verification against anchored key',
          },
        ],
      };
    }
  }

  return { ok: true, manifest, canonicalManifestJson };
}

/**
 * 使用本地 Ed25519 私钥按 RFC 8785 (JCS) 对清单签名，并立刻执行自校验（Fail-Closed）。
 */
export async function signNodeManifest(
  unsignedOrSigned: Omit<BotNodeManifest, 'signature'> | BotNodeManifest,
  privateKeyPkcs8Base64Url: string,
): Promise<BotNodeManifest> {
  const { signature: _ignored, ...unsigned } = unsignedOrSigned as BotNodeManifest;
  if (!unsigned.identity || typeof unsigned.identity.keyId !== 'string') {
    throw new Error('Manifest is missing identity.keyId');
  }
  const canonicalPayload = canonicalizeJson(unsigned);
  const value = await signCanonicalBytes(canonicalPayload, privateKeyPkcs8Base64Url);
  const signed: BotNodeManifest = {
    ...unsigned,
    signature: {
      keyId: unsigned.identity.keyId,
      algorithm: 'Ed25519',
      canonicalization: 'rfc8785',
      value,
    },
  };

  const selfCheck = await verifyNodeManifest(signed);
  if (!selfCheck.ok) {
    throw new Error(
      `Signed manifest failed self-verification: ${selfCheck.issues.map((i) => `${i.code}: ${i.message}`).join('; ')}`,
    );
  }
  return selfCheck.manifest;
}
