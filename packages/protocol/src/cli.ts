#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import {
  computePublicKeyFingerprint,
  decodeStrictUtf8,
  generateEd25519KeyPair,
  sha256Prefixed,
  signNodeManifest,
  verifyNodeManifest,
  verifyWorkflowAgainstEntry,
  verifyWorkflowPack,
  type BotNodeManifest,
  type ProtocolIssue,
} from './index.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
};

const USAGE = `bot-node — Bot Workflow Pack v0.1 standalone CLI (zero external dependencies)

Usage:
  bot-node keygen [--key-id <id>] [--out <priv-file>]
  bot-node sign <manifest.json> --key <priv-file> [--out <signed.json> | --in-place]
  bot-node verify-pack <file.md>
  bot-node verify-manifest <manifest.json> [--anchored-key <pub>] [--expected-origin <origin>]
  bot-node offline-verify <manifest.json> <snapshots-dir> [--anchored-key <pub>] [--expected-origin <origin>]
`;

interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean>;
}

const VALUE_FLAGS = new Set([
  '--key',
  '--out',
  '--key-id',
  '--anchored-key',
  '--expected-origin',
]);
const BOOL_FLAGS = new Set(['--in-place', '-i', '--help', '-h']);

function parseArgs(args: string[]): ParsedArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === undefined) continue;

    if (token === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }

    if (token.startsWith('--') && token.includes('=')) {
      const eqIdx = token.indexOf('=');
      const name = token.slice(0, eqIdx);
      const val = token.slice(eqIdx + 1);
      if (!VALUE_FLAGS.has(name)) {
        throw new Error(`Unknown flag: ${name}`);
      }
      flags[name] = val;
      continue;
    }

    if (VALUE_FLAGS.has(token)) {
      const next = args[i + 1];
      if (next === undefined || next.startsWith('-')) {
        throw new Error(`Flag ${token} requires a value`);
      }
      flags[token] = next;
      i += 1;
      continue;
    }

    if (BOOL_FLAGS.has(token)) {
      flags[token] = true;
      continue;
    }

    if (token.startsWith('-')) {
      throw new Error(`Unknown flag: ${token}`);
    }

    positional.push(token);
  }

  return { positional, flags };
}

function getStringFlag(flags: Record<string, string | boolean>, name: string): string | undefined {
  const val = flags[name];
  return typeof val === 'string' ? val : undefined;
}

function readJsonFileStrict(filePath: string): unknown {
  const bytes = fs.readFileSync(filePath);
  const text = decodeStrictUtf8(new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength));
  return JSON.parse(text);
}

function loadPrivateKeyPkcs8(keyFilePath: string): string {
  const rawText = decodeStrictUtf8(fs.readFileSync(keyFilePath)).trim();
  if (!rawText) {
    throw new Error(`Key file is empty: ${keyFilePath}`);
  }
  if (rawText.startsWith('{')) {
    const parsed = JSON.parse(rawText) as { privateKeyPkcs8?: unknown };
    if (typeof parsed.privateKeyPkcs8 !== 'string' || !parsed.privateKeyPkcs8.trim()) {
      throw new Error(`Key JSON file does not contain a non-empty "privateKeyPkcs8" string: ${keyFilePath}`);
    }
    return parsed.privateKeyPkcs8.trim();
  }
  return rawText;
}

function isInsideDir(parentRealPath: string, targetPath: string): boolean {
  const targetRealPath = fs.realpathSync(targetPath);
  const rel = path.relative(parentRealPath, targetRealPath);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function findSnapshotFile(
  snapshotsRealDir: string,
  host: string,
  workflowId: string,
  canonicalSha256: string,
): { filePath: string; relativePath: string } | null {
  const hashHex = canonicalSha256.replace(/^sha256:/, '');
  const filename = `${workflowId}@${hashHex}.md`;
  const candidates = [
    path.join(snapshotsRealDir, host, filename),
    path.join(snapshotsRealDir, filename),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      if (!isInsideDir(snapshotsRealDir, candidate)) {
        throw new Error(`Refusing snapshot symlink escaping snapshots directory: ${candidate}`);
      }
      return {
        filePath: candidate,
        relativePath: path.relative(snapshotsRealDir, candidate).split(path.sep).join('/'),
      };
    }
  }
  return null;
}

async function handleKeygen(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const keyId = getStringFlag(parsed.flags, '--key-id') ?? `main-${new Date().getUTCFullYear()}`;
  if (!/^[a-z0-9-]{4,32}$/.test(keyId)) {
    io.stderr(`Error: --key-id must match /^[a-z0-9-]{4,32}$/, got "${keyId}"\n`);
    return 2;
  }

  const kp = await generateEd25519KeyPair();
  const publicKeyFingerprint = await computePublicKeyFingerprint(kp.publicKey);
  const payload = {
    algorithm: 'Ed25519' as const,
    keyId,
    publicKey: kp.publicKey,
    publicKeyFingerprint,
    privateKeyPkcs8: kp.privateKeyPkcs8,
    warning:
      'KEEP PRIVATE KEY LOCAL ONLY (chmod 600). NEVER commit privateKeyPkcs8 to Git or upload it to hosting/CI.',
  };

  const outPath = getStringFlag(parsed.flags, '--out');
  const serialized = `${JSON.stringify(payload, null, 2)}\n`;
  if (outPath) {
    const resolvedOut = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true, mode: 0o700 });
    fs.writeFileSync(resolvedOut, serialized, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(resolvedOut, 0o600);
    io.stdout(
      `${JSON.stringify(
        {
          ok: true,
          algorithm: payload.algorithm,
          keyId: payload.keyId,
          publicKey: payload.publicKey,
          publicKeyFingerprint: payload.publicKeyFingerprint,
          savedTo: resolvedOut,
          warning: payload.warning,
        },
        null,
        2,
      )}\n`,
    );
  } else {
    io.stdout(serialized);
  }

  io.stderr(
    '⚠️  提醒：privateKeyPkcs8 仅限本地离线保存（建议权限 chmod 600），严禁提交进 Git 仓库或上传至云端环境变量。\n',
  );
  return 0;
}

async function handleSign(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const manifestPath = parsed.positional[0];
  const keyPath = getStringFlag(parsed.flags, '--key');
  if (!manifestPath || !keyPath) {
    io.stderr('Usage: bot-node sign <manifest.json> --key <priv-file> [--out <signed.json> | --in-place]\n');
    return 2;
  }

  let rawManifest: unknown;
  let privateKeyPkcs8: string;
  try {
    rawManifest = readJsonFileStrict(manifestPath);
    privateKeyPkcs8 = loadPrivateKeyPkcs8(keyPath);
  } catch (error) {
    io.stderr(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }

  if (rawManifest === null || typeof rawManifest !== 'object' || Array.isArray(rawManifest)) {
    io.stderr('Error: Manifest must be a JSON object\n');
    return 1;
  }

  let signed: BotNodeManifest;
  try {
    signed = await signNodeManifest(rawManifest as Omit<BotNodeManifest, 'signature'>, privateKeyPkcs8);
  } catch (error) {
    io.stderr(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }

  const outputJson = `${JSON.stringify(signed, null, 2)}\n`;
  const outPath = getStringFlag(parsed.flags, '--out');
  const inPlace = parsed.flags['--in-place'] === true || parsed.flags['-i'] === true;

  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, outputJson, 'utf8');
  } else if (inPlace) {
    fs.writeFileSync(manifestPath, outputJson, 'utf8');
  } else {
    io.stdout(outputJson);
  }

  return 0;
}

async function handleVerifyPack(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const filePath = parsed.positional[0];
  if (!filePath) {
    io.stderr('Usage: bot-node verify-pack <file.md>\n');
    return 2;
  }

  let bytes: Uint8Array;
  try {
    const buf = fs.readFileSync(filePath);
    bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  } catch (error) {
    io.stderr(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }

  const result = await verifyWorkflowPack(bytes);
  if (!result.ok) {
    io.stdout(`${JSON.stringify({ ok: false, file: filePath, issues: result.issues }, null, 2)}\n`);
    return 1;
  }

  io.stdout(
    `${JSON.stringify(
      {
        ok: true,
        file: filePath,
        id: result.frontmatter.id,
        version: result.frontmatter.version,
        title: result.frontmatter.title,
        scenario: result.frontmatter.scenario,
        canonicalSha256: result.canonicalSha256,
        capabilities: result.frontmatter.capabilities,
        ioContract: result.frontmatter.ioContract,
      },
      null,
      2,
    )}\n`,
  );
  return 0;
}

async function handleVerifyManifest(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const manifestPath = parsed.positional[0];
  if (!manifestPath) {
    io.stderr('Usage: bot-node verify-manifest <manifest.json> [--anchored-key <pub>] [--expected-origin <origin>]\n');
    return 2;
  }

  let rawManifest: unknown;
  try {
    rawManifest = readJsonFileStrict(manifestPath);
  } catch (error) {
    io.stdout(
      `${JSON.stringify(
        {
          ok: false,
          file: manifestPath,
          issues: [
            {
              code: 'INVALID_MANIFEST_SCHEMA',
              message: error instanceof Error ? error.message : String(error),
            },
          ],
        },
        null,
        2,
      )}\n`,
    );
    return 1;
  }

  const anchoredPublicKey = getStringFlag(parsed.flags, '--anchored-key');
  const expectedOrigin = getStringFlag(parsed.flags, '--expected-origin');
  const result = await verifyNodeManifest(rawManifest, {
    ...(anchoredPublicKey ? { anchoredPublicKey } : {}),
    ...(expectedOrigin ? { expectedOrigin } : {}),
  });

  if (!result.ok) {
    io.stdout(`${JSON.stringify({ ok: false, file: manifestPath, issues: result.issues }, null, 2)}\n`);
    return 1;
  }

  const canonicalManifestSha256 = await sha256Prefixed(result.canonicalManifestJson);
  const publicKeyFingerprint = await computePublicKeyFingerprint(result.manifest.identity.publicKey);
  io.stdout(
    `${JSON.stringify(
      {
        ok: true,
        file: manifestPath,
        origin: result.manifest.origin,
        keyId: result.manifest.identity.keyId,
        publicKey: result.manifest.identity.publicKey,
        publicKeyFingerprint,
        workflowCount: result.manifest.workflows.length,
        canonicalManifestSha256,
      },
      null,
      2,
    )}\n`,
  );
  return 0;
}

async function handleOfflineVerify(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const manifestPath = parsed.positional[0];
  const snapshotsDir = parsed.positional[1];
  if (!manifestPath || !snapshotsDir) {
    io.stderr(
      'Usage: bot-node offline-verify <manifest.json> <snapshots-dir> [--anchored-key <pub>] [--expected-origin <origin>]\n',
    );
    return 2;
  }

  let rawManifest: unknown;
  try {
    rawManifest = readJsonFileStrict(manifestPath);
  } catch (error) {
    io.stdout(
      `${JSON.stringify(
        {
          ok: false,
          mode: 'offline',
          stage: 'manifest',
          issues: [
            {
              code: 'INVALID_MANIFEST_SCHEMA',
              message: error instanceof Error ? error.message : String(error),
            },
          ],
        },
        null,
        2,
      )}\n`,
    );
    return 1;
  }

  const anchoredPublicKey = getStringFlag(parsed.flags, '--anchored-key');
  const expectedOrigin = getStringFlag(parsed.flags, '--expected-origin');
  const manifestResult = await verifyNodeManifest(rawManifest, {
    ...(anchoredPublicKey ? { anchoredPublicKey } : {}),
    ...(expectedOrigin ? { expectedOrigin } : {}),
  });

  if (!manifestResult.ok) {
    io.stdout(
      `${JSON.stringify(
        {
          ok: false,
          mode: 'offline',
          stage: 'manifest',
          issues: manifestResult.issues,
        },
        null,
        2,
      )}\n`,
    );
    return 1;
  }

  if (!fs.existsSync(snapshotsDir) || !fs.statSync(snapshotsDir).isDirectory()) {
    io.stdout(
      `${JSON.stringify(
        {
          ok: false,
          mode: 'offline',
          stage: 'snapshots',
          origin: manifestResult.manifest.origin,
          issues: [
            {
              code: 'MISSING_SNAPSHOT',
              message: `Snapshots directory does not exist: ${snapshotsDir}`,
            },
          ],
        },
        null,
        2,
      )}\n`,
    );
    return 1;
  }

  const snapshotsRealDir = fs.realpathSync(snapshotsDir);
  const host = new URL(manifestResult.manifest.origin).host;
  const allIssues: ProtocolIssue[] = [];
  const workflowReports: Array<{
    id: string;
    version: string;
    ok: boolean;
    snapshotFile: string | null;
    canonicalSha256: string;
    fsMode?: string;
    network?: string;
    shell?: boolean;
    issues?: ProtocolIssue[];
  }> = [];

  for (const wf of manifestResult.manifest.workflows) {
    let located: { filePath: string; relativePath: string } | null = null;
    try {
      located = findSnapshotFile(snapshotsRealDir, host, wf.id, wf.canonicalSha256);
    } catch (error) {
      const issue: ProtocolIssue = {
        code: 'UNSAFE_PATH_SCOPE',
        message: error instanceof Error ? error.message : String(error),
      };
      allIssues.push(issue);
      workflowReports.push({
        id: wf.id,
        version: wf.version,
        ok: false,
        snapshotFile: null,
        canonicalSha256: wf.canonicalSha256,
        issues: [issue],
      });
      continue;
    }

    if (!located) {
      const hashHex = wf.canonicalSha256.replace(/^sha256:/, '');
      const issue: ProtocolIssue = {
        code: 'MISSING_SNAPSHOT',
        message: `Missing offline snapshot for ${wf.id}: expected ${host}/${wf.id}@${hashHex}.md or ${wf.id}@${hashHex}.md`,
      };
      allIssues.push(issue);
      workflowReports.push({
        id: wf.id,
        version: wf.version,
        ok: false,
        snapshotFile: null,
        canonicalSha256: wf.canonicalSha256,
        issues: [issue],
      });
      continue;
    }

    const buf = fs.readFileSync(located.filePath);
    const bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    const check = await verifyWorkflowAgainstEntry(wf, bytes);
    if (!check.ok) {
      allIssues.push(...check.issues);
      workflowReports.push({
        id: wf.id,
        version: wf.version,
        ok: false,
        snapshotFile: located.relativePath,
        canonicalSha256: wf.canonicalSha256,
        issues: check.issues,
      });
      continue;
    }

    workflowReports.push({
      id: wf.id,
      version: wf.version,
      ok: true,
      snapshotFile: located.relativePath,
      canonicalSha256: check.pack.canonicalSha256,
      fsMode: check.pack.frontmatter.capabilities.fsMode,
      network: check.pack.frontmatter.capabilities.network,
      shell: check.pack.frontmatter.capabilities.shell,
    });
  }

  const canonicalManifestSha256 = await sha256Prefixed(manifestResult.canonicalManifestJson);
  const publicKeyFingerprint = await computePublicKeyFingerprint(
    manifestResult.manifest.identity.publicKey,
  );

  if (allIssues.length > 0) {
    io.stdout(
      `${JSON.stringify(
        {
          ok: false,
          mode: 'offline',
          stage: 'snapshots',
          origin: manifestResult.manifest.origin,
          keyId: manifestResult.manifest.identity.keyId,
          publicKey: manifestResult.manifest.identity.publicKey,
          publicKeyFingerprint,
          canonicalManifestSha256,
          workflowCount: manifestResult.manifest.workflows.length,
          workflows: workflowReports,
          issues: allIssues,
        },
        null,
        2,
      )}\n`,
    );
    return 1;
  }

  io.stdout(
    `${JSON.stringify(
      {
        ok: true,
        mode: 'offline',
        origin: manifestResult.manifest.origin,
        keyId: manifestResult.manifest.identity.keyId,
        publicKey: manifestResult.manifest.identity.publicKey,
        publicKeyFingerprint,
        canonicalManifestSha256,
        workflowCount: manifestResult.manifest.workflows.length,
        workflows: workflowReports,
      },
      null,
      2,
    )}\n`,
  );
  return 0;
}

export async function runCli(argv: string[], io: CliIo = DEFAULT_IO): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    io.stdout(USAGE);
    return 0;
  }

  let parsed: ParsedArgs;
  try {
    parsed = parseArgs(rest);
  } catch (error) {
    io.stderr(`Error: ${error instanceof Error ? error.message : String(error)}\n${USAGE}`);
    return 2;
  }

  if (parsed.flags['--help'] === true || parsed.flags['-h'] === true) {
    io.stdout(USAGE);
    return 0;
  }

  switch (command) {
    case 'keygen':
      return handleKeygen(parsed, io);
    case 'sign':
      return handleSign(parsed, io);
    case 'verify-pack':
      return handleVerifyPack(parsed, io);
    case 'verify-manifest':
      return handleVerifyManifest(parsed, io);
    case 'offline-verify':
      return handleOfflineVerify(parsed, io);
    default:
      io.stderr(`Unknown subcommand: ${command}\n${USAGE}`);
      return 2;
  }
}

function isExecutedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(entry) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      process.stderr.write(`Fatal error: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    });
}
