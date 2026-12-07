import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  decodeStrictUtf8,
  sha256Prefixed,
  verifyNodeManifest,
  verifyWorkflowPack,
  type BotNodeManifest,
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

function readExistingLedgerAnchoredKey(registryDir: string, host: string): string | undefined {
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

  // Step 5: 原子落盘（先快照与审计报告，最后落盘节点清单确保账本一致）
  const host = new URL(manifest.origin).host.toLowerCase();
  const auditedAt = new Date().toISOString();
  const ingestedSummaries: IngestedWorkflowSummary[] = [];

  for (const item of prepared) {
    const snapshotFile = path.join(registryDir, 'snapshots', host, `${item.id}@${item.hashHex}.md`);
    const auditFile = path.join(registryDir, 'audits', host, `${item.id}@${item.hashHex}.json`);

    atomicWriteFile(snapshotFile, item.canonicalMarkdown);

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
  atomicWriteFile(nodeFile, `${JSON.stringify(manifest, null, 2)}\n`);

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
    nodeFile,
  };
}
