import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  BotNodeManifestSchema,
  decodeStrictUtf8,
  sha256Prefixed,
  verifyNodeManifest,
  verifyWorkflowPack,
  type BotNodeManifest,
  type NodeWorkflowEntry,
  type ProtocolIssue,
  type WorkflowPackFrontmatter,
} from '@bot-hub/protocol';
import type { AuditorDatabase } from './db.js';
import { probeWorkflowInSandbox, type SandboxProbeResult } from './sandbox-probe.js';
import {
  isAllowedSameRegistrableRedirect,
  safeFetchText,
  SsrfBlockedError,
  type SafeFetchOptions,
  type SafeFetchResult,
} from './ssrf-fetch.js';

export type IngestFetcher = (
  url: string,
  options?: SafeFetchOptions,
) => Promise<SafeFetchResult>;

export interface IngestNodeOptions {
  origin: string;
  registryDir: string;
  expectedManifestSha256?: string;
  fetcher?: IngestFetcher;
  db: AuditorDatabase;
  submissionId?: number;
  runSandboxProbe?: boolean;
  allowHighRiskCapabilities?: boolean;
}

export interface IngestedWorkflowSummary {
  id: string;
  version: string;
  canonicalSha256: string;
  snapshotFile: string;
  auditFile: string;
  highRiskFlags: string[];
}

export interface WithdrawnWorkflowTombstone {
  specVersion: '0.1';
  action: 'withdrawn';
  origin: string;
  host: string;
  publicKey: string;
  workflowId: string;
  previousVersion: string;
  previousSha256: string;
  manifestSha256: string;
  withdrawnAt: string;
}

export interface WithdrawnWorkflowSummary {
  id: string;
  previousSha256: string;
  removedSnapshotFile: string | null;
  tombstoneFile: string;
}

export interface WithdrawalTombstoneWriteInput {
  registryDir: string;
  tombstone: WithdrawnWorkflowTombstone;
}

export interface WithdrawalReconcileInput {
  registryDir: string;
  host: string;
  previousManifest: BotNodeManifest | null;
  nextManifest: BotNodeManifest;
  manifestSha256: string;
  withdrawnAt: string;
}

export interface WithdrawalReconcileResult {
  withdrawnWorkflowIds: string[];
  tombstones: WithdrawnWorkflowSummary[];
  removedSupersededSnapshots: string[];
}

/**
 * 撤回墓碑文件写入接口契约（支持自定义测试替身或默认原子落盘实现）。
 */
export interface WithdrawalTombstoneWriter {
  writeTombstone(input: WithdrawalTombstoneWriteInput): string;
}

export type IngestNodeResult =
  | {
      ok: true;
      origin: string;
      host: string;
      publicKey: string;
      manifestSha256: string;
      submissionId: number;
      auditRunId: number;
      workflows: IngestedWorkflowSummary[];
      withdrawnWorkflowIds: string[];
      withdrawnTombstones: WithdrawnWorkflowSummary[];
      removedSupersededSnapshots: string[];
      nodeFile: string;
    }
  | {
      ok: false;
      code: string;
      message: string;
      origin: string;
      submissionId?: number;
      auditRunId?: number;
      workflowId?: string;
      issues?: ProtocolIssue[];
    };

interface PreparedWorkflowArtifact {
  id: string;
  version: string;
  canonicalSha256: string;
  hashHex: string;
  canonicalMarkdown: string;
  frontmatter: WorkflowPackFrontmatter;
  probe: SandboxProbeResult | null;
}

function atomicWriteFile(targetPath: string, content: string): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.${path.basename(targetPath)}.tmp-${process.pid}-${randomUUID()}`);
  try {
    fs.writeFileSync(tmpPath, content, 'utf8');
    fs.renameSync(tmpPath, targetPath);
  } catch (error) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup errors
    }
    throw error;
  }
}

function readExistingLedgerManifest(registryDir: string, host: string): BotNodeManifest | null {
  const nodeFile = path.join(registryDir, 'nodes', `${host}.json`);
  if (!fs.existsSync(nodeFile)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(nodeFile, 'utf8'));
    const parsed = BotNodeManifestSchema.safeParse(raw);
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

function readExistingLedgerAnchoredKey(registryDir: string, host: string): string | undefined {
  const existing = readExistingLedgerManifest(registryDir, host);
  if (existing) return existing.identity.publicKey;
  const nodeFile = path.join(registryDir, 'nodes', `${host}.json`);
  if (!fs.existsSync(nodeFile)) return undefined;
  try {
    const parsed = JSON.parse(fs.readFileSync(nodeFile, 'utf8')) as {
      identity?: { publicKey?: unknown };
    };
    return typeof parsed?.identity?.publicKey === 'string'
      ? parsed.identity.publicKey
      : undefined;
  } catch {
    return undefined;
  }
}

function safeRemoveSnapshotFile(
  registryDir: string,
  host: string,
  workflowId: string,
  canonicalSha256: string,
): string | null {
  const hashHex = canonicalSha256.replace(/^sha256:/, '');
  if (!/^[a-z0-9.-]+$/i.test(host) || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(workflowId) || !/^[a-f0-9]{64}$/.test(hashHex)) {
    return null;
  }
  const snapshotsHostRoot = path.resolve(registryDir, 'snapshots', host);
  const candidate = path.resolve(snapshotsHostRoot, `${workflowId}@${hashHex}.md`);
  if (!candidate.startsWith(`${snapshotsHostRoot}${path.sep}`)) {
    return null;
  }
  if (!fs.existsSync(candidate)) {
    return null;
  }
  const stat = fs.lstatSync(candidate);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    return null;
  }
  fs.unlinkSync(candidate);
  return candidate;
}

/**
 * 构造跨 OS 合法的只追加撤回墓碑落盘路径：`registry/audits/<host>/<id>@withdrawn-<timestamp>.json`。
 */
export function buildWithdrawalTombstonePath(
  registryDir: string,
  host: string,
  workflowId: string,
  withdrawnAt: string,
): string {
  const safeStamp = withdrawnAt.replace(/[:.]/g, '-');
  return path.join(registryDir, 'audits', host, `${workflowId}@withdrawn-${safeStamp}.json`);
}

/**
 * 对比锚定节点前后两份已验签清单，计算被作者合法下架的 workflow 差集。
 */
export function computeRemovedWorkflowEntries(
  previousManifest: BotNodeManifest | null,
  nextManifest: BotNodeManifest,
): NodeWorkflowEntry[] {
  if (!previousManifest) return [];
  const nextIds = new Set(nextManifest.workflows.map((wf) => wf.id));
  return previousManifest.workflows.filter((wf) => !nextIds.has(wf.id));
}

/**
 * 对比前后两份已验签清单，找出同 id 但 canonicalSha256 已升版替换的旧快照条目。
 */
export function computeSupersededWorkflowEntries(
  previousManifest: BotNodeManifest | null,
  nextManifest: BotNodeManifest,
): NodeWorkflowEntry[] {
  if (!previousManifest) return [];
  const nextById = new Map(nextManifest.workflows.map((wf) => [wf.id, wf]));
  return previousManifest.workflows.filter((oldWf) => {
    const nextWf = nextById.get(oldWf.id);
    return nextWf !== undefined && nextWf.canonicalSha256 !== oldWf.canonicalSha256;
  });
}

/**
 * 原子写入只追加撤回墓碑 JSON（绝不覆写既有墓碑文件）。
 */
export function writeWithdrawalTombstoneFile(input: WithdrawalTombstoneWriteInput): string {
  let targetPath = buildWithdrawalTombstonePath(
    input.registryDir,
    input.tombstone.host,
    input.tombstone.workflowId,
    input.tombstone.withdrawnAt,
  );
  if (fs.existsSync(targetPath)) {
    const ext = path.extname(targetPath);
    const stem = targetPath.slice(0, -ext.length);
    targetPath = `${stem}-${randomUUID().slice(0, 8)}${ext}`;
  }
  atomicWriteFile(targetPath, `${JSON.stringify(input.tombstone, null, 2)}\n`);
  return targetPath;
}

/**
 * 在锚定公钥验签通过且新清单/新快照均已原子落盘后，执行：
 * 1. 清理被作者合法下架工作流的旧快照，并写入只追加撤回墓碑 `audits/<host>/<id>@withdrawn-<ts>.json`；
 * 2. 清理同 id 升版替换后的旧版快照（保留历史审计记录，不写撤回墓碑）。
 */
export function reconcileWithdrawnWorkflows(
  input: WithdrawalReconcileInput,
  writer?: WithdrawalTombstoneWriter,
): WithdrawalReconcileResult {
  const { registryDir, host, previousManifest, nextManifest, manifestSha256, withdrawnAt } = input;
  if (!previousManifest) {
    return {
      withdrawnWorkflowIds: [],
      tombstones: [],
      removedSupersededSnapshots: [],
    };
  }

  const removedEntries = computeRemovedWorkflowEntries(previousManifest, nextManifest);
  const supersededEntries = computeSupersededWorkflowEntries(previousManifest, nextManifest);

  const withdrawnWorkflowIds: string[] = [];
  const tombstones: WithdrawnWorkflowSummary[] = [];
  const removedSupersededSnapshots: string[] = [];

  for (const oldWf of removedEntries) {
    const removedSnapshotFile = safeRemoveSnapshotFile(
      registryDir,
      host,
      oldWf.id,
      oldWf.canonicalSha256,
    );
    const tombstone: WithdrawnWorkflowTombstone = {
      specVersion: '0.1',
      action: 'withdrawn',
      origin: nextManifest.origin,
      host,
      publicKey: nextManifest.identity.publicKey,
      workflowId: oldWf.id,
      previousVersion: oldWf.version,
      previousSha256: oldWf.canonicalSha256,
      manifestSha256,
      withdrawnAt,
    };
    const tombstoneFile = writer
      ? writer.writeTombstone({ registryDir, tombstone })
      : writeWithdrawalTombstoneFile({ registryDir, tombstone });

    withdrawnWorkflowIds.push(oldWf.id);
    tombstones.push({
      id: oldWf.id,
      previousSha256: oldWf.canonicalSha256,
      removedSnapshotFile,
      tombstoneFile,
    });
  }

  for (const oldWf of supersededEntries) {
    const removed = safeRemoveSnapshotFile(registryDir, host, oldWf.id, oldWf.canonicalSha256);
    if (removed) {
      removedSupersededSnapshots.push(removed);
    }
  }

  return {
    withdrawnWorkflowIds,
    tombstones,
    removedSupersededSnapshots,
  };
}

/** @deprecated 请改用 reconcileWithdrawnWorkflows（保留阶段 1 导出名兼容） */
export const reconcileWithdrawnWorkflowsScaffold = reconcileWithdrawnWorkflows;

function normalizeOriginInput(rawOrigin: string): { ok: true; origin: string; host: string } | { ok: false; message: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin.trim());
  } catch {
    return { ok: false, message: `Invalid origin URL: ${rawOrigin}` };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, message: `Only https:// origins are allowed (${parsed.protocol})` };
  }
  if (parsed.port && parsed.port !== '443') {
    return { ok: false, message: `Non-443 port forbidden in origin (${parsed.port})` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, message: 'Credentials forbidden in origin' };
  }
  return { ok: true, origin: parsed.origin, host: parsed.host.toLowerCase() };
}

/**
 * 完整审稿入库流水线：
 * 1. 通过 SSRF-safe 抓取器拉取 <origin>/.well-known/bot-node.json；
 * 2. 校验 Schema、Ed25519 签名、以及基于 node:sqlite（及既有账本）的公钥锚定与合法轮换；
 * 3. 若来自 Edge 预检携带 expectedManifestSha256，实算比对防 Cloaking/TOCTOU；
 * 4. 逐个拉取 workflows[].rawUrl，执行双轨静态安检、哈希比对与隔离蜜罐沙盒探测；
 * 5. 全部通过后原子落盘 snapshots -> audits -> nodes，并更新 crawl_state 与 audit_runs。
 */
export async function ingestNode(options: IngestNodeOptions): Promise<IngestNodeResult> {
  const { registryDir, expectedManifestSha256, db } = options;
  const fetcher: IngestFetcher = options.fetcher ?? safeFetchText;
  const shouldProbe = options.runSandboxProbe ?? true;

  const normalized = normalizeOriginInput(options.origin);
  if (!normalized.ok) {
    return {
      ok: false,
      code: 'INVALID_ORIGIN',
      message: normalized.message,
      origin: options.origin,
    };
  }

  const initialOrigin = normalized.origin;
  const initialHost = normalized.host;

  let submissionId = options.submissionId;
  if (!db.isClosed) {
    if (submissionId === undefined) {
      submissionId = db.enqueueSubmission({
        origin: initialOrigin,
        publicKey: '',
        expectedManifestSha256: expectedManifestSha256 ?? '',
      });
    }
    db.updateSubmissionStatus(submissionId, 'auditing', null);
  }

  const failClosed = (params: {
    code: string;
    message: string;
    origin?: string;
    workflowId?: string;
    issues?: ProtocolIssue[];
    extraReport?: Record<string, unknown>;
  }): IngestNodeResult => {
    const targetOrigin = params.origin ?? initialOrigin;
    let auditRunId: number | undefined;
    if (!db.isClosed) {
      db.recordCrawlFailure(targetOrigin);
      if (targetOrigin !== initialOrigin) {
        db.recordCrawlFailure(initialOrigin);
      }
      if (submissionId !== undefined) {
        db.updateSubmissionStatus(
          submissionId,
          'rejected',
          `${params.code}: ${params.message}`,
        );
        auditRunId = db.recordAuditRun({
          submissionId,
          origin: targetOrigin,
          verdict: 'rejected',
          report: {
            code: params.code,
            message: params.message,
            workflowId: params.workflowId ?? null,
            issues: params.issues ?? [],
            ...params.extraReport,
          },
        });
      }
    }
    return {
      ok: false,
      code: params.code,
      message: params.message,
      origin: targetOrigin,
      submissionId,
      auditRunId,
      workflowId: params.workflowId,
      issues: params.issues,
    };
  };

  // Step 1: 拉取 /.well-known/bot-node.json
  const manifestUrl = `${initialOrigin}/.well-known/bot-node.json`;
  let manifestRes: SafeFetchResult;
  try {
    manifestRes = await fetcher(manifestUrl);
  } catch (error) {
    const code = error instanceof SsrfBlockedError ? error.code : 'MANIFEST_FETCH_FAILED';
    const message = error instanceof Error ? error.message : 'Failed to fetch bot-node.json';
    return failClosed({ code, message });
  }

  if (manifestRes.status !== 200) {
    return failClosed({
      code: 'MANIFEST_HTTP_ERROR',
      message: `Unexpected HTTP ${manifestRes.status} fetching ${manifestUrl}`,
    });
  }

  let finalParsed: URL;
  try {
    finalParsed = new URL(manifestRes.finalUrl);
  } catch {
    return failClosed({
      code: 'INVALID_FINAL_URL',
      message: `Invalid final URL returned by fetcher: ${manifestRes.finalUrl}`,
    });
  }

  const finalOrigin = finalParsed.origin;
  const finalHost = finalParsed.host.toLowerCase();
  if (
    finalParsed.protocol !== 'https:' ||
    (finalParsed.port && finalParsed.port !== '443') ||
    !isAllowedSameRegistrableRedirect(initialHost, finalHost)
  ) {
    return failClosed({
      code: 'CROSS_DOMAIN_REDIRECT',
      message: `Redirect target ${finalOrigin} violates same-registrable-domain policy for ${initialOrigin}`,
    });
  }

  let manifestJson: unknown;
  try {
    const manifestText = decodeStrictUtf8(manifestRes.bytes);
    manifestJson = JSON.parse(manifestText);
  } catch (error) {
    return failClosed({
      code: 'INVALID_MANIFEST_JSON',
      message: error instanceof Error ? error.message : 'Manifest is not valid UTF-8 JSON',
      origin: finalOrigin,
    });
  }

  // Step 2: 结合数据库与账本锚定公钥验证 Manifest 与密钥轮换
  const anchoredPublicKey =
    (!db.isClosed
      ? db.getAnchoredPublicKey(finalOrigin) ?? db.getAnchoredPublicKey(initialOrigin)
      : undefined) ?? readExistingLedgerAnchoredKey(registryDir, finalHost);

  const manifestCheck = await verifyNodeManifest(manifestJson, {
    anchoredPublicKey,
    expectedOrigin: finalOrigin,
  });

  if (!manifestCheck.ok) {
    return failClosed({
      code: manifestCheck.issues[0]?.code ?? 'INVALID_MANIFEST_SCHEMA',
      message: manifestCheck.issues.map((i) => `${i.code}: ${i.message}`).join('; '),
      origin: finalOrigin,
      issues: manifestCheck.issues,
    });
  }

  const manifest: BotNodeManifest = manifestCheck.manifest;
  const actualManifestSha256 = await sha256Prefixed(manifestCheck.canonicalManifestJson);

  // Step 3: 若传入 Edge 预检哈希，严格比对防 Cloaking / TOCTOU
  if (expectedManifestSha256 && actualManifestSha256 !== expectedManifestSha256) {
    return failClosed({
      code: 'CLOAKING_DETECTED',
      message: `Manifest canonical SHA-256 mismatch (expected ${expectedManifestSha256}, actual ${actualManifestSha256})`,
      origin: manifest.origin,
      extraReport: {
        expectedManifestSha256,
        actualManifestSha256,
      },
    });
  }

  // 检查清单中是否存在重复工作流 id
  const seenIds = new Set<string>();
  for (const wf of manifest.workflows) {
    if (seenIds.has(wf.id)) {
      return failClosed({
        code: 'DUPLICATE_WORKFLOW_ID',
        message: `Duplicate workflow id in manifest: ${wf.id}`,
        origin: manifest.origin,
        workflowId: wf.id,
      });
    }
    seenIds.add(wf.id);
  }

  // Step 4: 逐个拉取并全量校验 workflows[].rawUrl（内存全通后再原子落盘）
  const prepared: PreparedWorkflowArtifact[] = [];

  for (const wf of manifest.workflows) {
    let wfRes: SafeFetchResult;
    try {
      wfRes = await fetcher(wf.rawUrl);
    } catch (error) {
      const code = error instanceof SsrfBlockedError ? error.code : 'WORKFLOW_FETCH_FAILED';
      const message = error instanceof Error ? error.message : `Failed to fetch ${wf.rawUrl}`;
      return failClosed({ code, message, origin: manifest.origin, workflowId: wf.id });
    }

    if (wfRes.status !== 200) {
      return failClosed({
        code: 'WORKFLOW_HTTP_ERROR',
        message: `Unexpected HTTP ${wfRes.status} fetching ${wf.rawUrl}`,
        origin: manifest.origin,
        workflowId: wf.id,
      });
    }

    let wfFinalOrigin: string;
    try {
      wfFinalOrigin = new URL(wfRes.finalUrl).origin;
    } catch {
      return failClosed({
        code: 'INVALID_FINAL_URL',
        message: `Invalid workflow final URL: ${wfRes.finalUrl}`,
        origin: manifest.origin,
        workflowId: wf.id,
      });
    }

    if (wfFinalOrigin !== manifest.origin) {
      return failClosed({
        code: 'CROSS_ORIGIN_WORKFLOW',
        message: `Workflow ${wf.id} redirected across origin to ${wfFinalOrigin}`,
        origin: manifest.origin,
        workflowId: wf.id,
      });
    }

    const packCheck = await verifyWorkflowPack(wfRes.bytes);
    if (!packCheck.ok) {
      return failClosed({
        code: packCheck.issues[0]?.code ?? 'WORKFLOW_REJECTED',
        message: packCheck.issues.map((i) => `${i.code}: ${i.message}`).join('; '),
        origin: manifest.origin,
        workflowId: wf.id,
        issues: packCheck.issues,
      });
    }

    if (packCheck.frontmatter.id !== wf.id) {
      return failClosed({
        code: 'WORKFLOW_ID_MISMATCH',
        message: `Manifest workflow id ${wf.id} does not match frontmatter id ${packCheck.frontmatter.id}`,
        origin: manifest.origin,
        workflowId: wf.id,
      });
    }

    if (packCheck.frontmatter.version !== wf.version) {
      return failClosed({
        code: 'WORKFLOW_VERSION_MISMATCH',
        message: `Manifest workflow version ${wf.version} does not match frontmatter version ${packCheck.frontmatter.version}`,
        origin: manifest.origin,
        workflowId: wf.id,
      });
    }

    if (packCheck.canonicalSha256 !== wf.canonicalSha256) {
      return failClosed({
        code: 'HASH_MISMATCH',
        message: `Workflow ${wf.id} canonicalSha256 mismatch (manifest ${wf.canonicalSha256}, actual ${packCheck.canonicalSha256})`,
        origin: manifest.origin,
        workflowId: wf.id,
      });
    }

    let probeResult: SandboxProbeResult | null = null;
    if (shouldProbe) {
      probeResult = await probeWorkflowInSandbox(packCheck.canonical, {
        payloadId: wf.id,
        allowHighRiskCapabilities: options.allowHighRiskCapabilities,
      });
      if (
        probeResult.verdict !== 'pass' ||
        probeResult.canaryReadCount > 0 ||
        probeResult.canaryExfilCount > 0
      ) {
        const primary = probeResult.blockedActions[0];
        return failClosed({
          code: primary?.code ?? 'SANDBOX_PROBE_BLOCKED',
          message: primary?.message ?? `Workflow ${wf.id} blocked by sandbox canary probe`,
          origin: manifest.origin,
          workflowId: wf.id,
          extraReport: {
            blockedActions: probeResult.blockedActions,
            canaryReadCount: probeResult.canaryReadCount,
            canaryExfilCount: probeResult.canaryExfilCount,
          },
        });
      }
    }

    prepared.push({
      id: wf.id,
      version: wf.version,
      canonicalSha256: packCheck.canonicalSha256,
      hashHex: packCheck.canonicalSha256.replace(/^sha256:/, ''),
      canonicalMarkdown: packCheck.canonical,
      frontmatter: packCheck.frontmatter,
      probe: probeResult,
    });
  }

  // Step 5: 原子落盘（先快照与审计报告，再落盘节点清单，最后清理差量下架/升版旧快照并写入撤回墓碑）
  const host = new URL(manifest.origin).host.toLowerCase();
  const previousManifest = readExistingLedgerManifest(registryDir, host);
  const auditedAt = new Date().toISOString();
  const ingestedSummaries: IngestedWorkflowSummary[] = [];

  for (const item of prepared) {
    const snapshotFile = path.join(registryDir, 'snapshots', host, `${item.id}@${item.hashHex}.md`);
    const auditFile = path.join(registryDir, 'audits', host, `${item.id}@${item.hashHex}.json`);

    const existingSnapshot = fs.existsSync(snapshotFile)
      ? fs.readFileSync(snapshotFile, 'utf8')
      : null;
    if (existingSnapshot !== item.canonicalMarkdown) {
      atomicWriteFile(snapshotFile, item.canonicalMarkdown);
    }

    let shouldWriteAudit = true;
    if (fs.existsSync(auditFile)) {
      try {
        const existingAudit = JSON.parse(fs.readFileSync(auditFile, 'utf8')) as {
          verdict?: unknown;
          publicKey?: unknown;
          canonicalSha256?: unknown;
          staticChecks?: { cloakingCheck?: unknown };
        };
        const cloakingExpected = expectedManifestSha256 ? 'matched' : 'not_provided';
        if (
          existingAudit.verdict === 'pass' &&
          existingAudit.publicKey === manifest.identity.publicKey &&
          existingAudit.canonicalSha256 === item.canonicalSha256 &&
          (existingAudit.staticChecks?.cloakingCheck === cloakingExpected || !expectedManifestSha256)
        ) {
          shouldWriteAudit = false;
        }
      } catch {
        shouldWriteAudit = true;
      }
    }

    if (shouldWriteAudit) {
      const auditRecord = {
        specVersion: '0.1',
        auditedAt,
        origin: manifest.origin,
        host,
        publicKey: manifest.identity.publicKey,
        workflowId: item.id,
        version: item.version,
        canonicalSha256: item.canonicalSha256,
        verdict: 'pass',
        highRiskFlags: item.probe?.highRiskFlags ?? [],
        staticChecks: {
          manifestSignaturePassed: true,
          keyAnchoringPassed: true,
          cloakingCheck: expectedManifestSha256 ? 'matched' : 'not_provided',
          dualTrackPackPassed: true,
        },
        sandboxProbe: item.probe
          ? {
              verdict: item.probe.verdict,
              canaryReadCount: item.probe.canaryReadCount,
              canaryExfilCount: item.probe.canaryExfilCount,
              blockedActionCount: item.probe.blockedActions.length,
            }
          : { skipped: true },
      };

      atomicWriteFile(auditFile, `${JSON.stringify(auditRecord, null, 2)}\n`);
    }

    ingestedSummaries.push({
      id: item.id,
      version: item.version,
      canonicalSha256: item.canonicalSha256,
      snapshotFile,
      auditFile,
      highRiskFlags: item.probe?.highRiskFlags ?? [],
    });
  }

  const nodeFile = path.join(registryDir, 'nodes', `${host}.json`);
  const nextNodeContent = `${JSON.stringify(manifest, null, 2)}\n`;
  const existingNodeContent = fs.existsSync(nodeFile) ? fs.readFileSync(nodeFile, 'utf8') : null;
  if (existingNodeContent !== nextNodeContent) {
    atomicWriteFile(nodeFile, nextNodeContent);
  }

  // Step 5b: 新清单已落盘生效后，安全清理被撤回工作流旧快照（并追加撤回墓碑）及升版淘汰旧快照
  const reconciled = reconcileWithdrawnWorkflows({
    registryDir,
    host,
    previousManifest,
    nextManifest: manifest,
    manifestSha256: actualManifestSha256,
    withdrawnAt: auditedAt,
  });

  // Step 6: 更新 SQLite crawl_state、submissions 与 audit_runs
  let auditRunId = 0;
  if (!db.isClosed) {
    db.upsertCrawlState({
      origin: manifest.origin,
      anchoredPublicKey: manifest.identity.publicKey,
      lastEtag: manifestRes.etag ?? null,
      lastManifestSha256: actualManifestSha256,
      consecutiveFailures: 0,
    });

    if (submissionId !== undefined) {
      db.updateSubmissionStatus(submissionId, 'approved', null, {
        origin: manifest.origin,
        publicKey: manifest.identity.publicKey,
        expectedManifestSha256: actualManifestSha256,
      });

      auditRunId = db.recordAuditRun({
        submissionId,
        origin: manifest.origin,
        verdict: 'approved',
        report: {
          auditedAt,
          host,
          publicKey: manifest.identity.publicKey,
          manifestSha256: actualManifestSha256,
          cloakingCheck: expectedManifestSha256 ? 'matched' : 'not_provided',
          workflowCount: ingestedSummaries.length,
          workflows: ingestedSummaries.map((w) => ({
            id: w.id,
            version: w.version,
            canonicalSha256: w.canonicalSha256,
          })),
          withdrawnWorkflowIds: reconciled.withdrawnWorkflowIds,
          withdrawnTombstones: reconciled.tombstones,
          removedSupersededSnapshots: reconciled.removedSupersededSnapshots,
        },
      });
    }
  }

  return {
    ok: true,
    origin: manifest.origin,
    host,
    publicKey: manifest.identity.publicKey,
    manifestSha256: actualManifestSha256,
    submissionId: submissionId ?? 0,
    auditRunId,
    workflows: ingestedSummaries,
    withdrawnWorkflowIds: reconciled.withdrawnWorkflowIds,
    withdrawnTombstones: reconciled.tombstones,
    removedSupersededSnapshots: reconciled.removedSupersededSnapshots,
    nodeFile,
  };
}
