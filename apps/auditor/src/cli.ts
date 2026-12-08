#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AuditorDatabase } from './db.js';
import { ingestNode, type IngestFetcher } from './ingest.js';
import { createLocalOriginDirFetcher } from './local-origin-fetcher.js';
import { runRedTeamCanarySuite } from './sandbox-probe.js';

export interface CliDependencies {
  fetcher?: IngestFetcher;
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
}

function defaultRegistryDir(): string {
  if (process.env.AUDITOR_REGISTRY_DIR) {
    return path.resolve(process.env.AUDITOR_REGISTRY_DIR);
  }
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(moduleDir, '../../../registry');
}

function printUsage(out: (line: string) => void): void {
  out(
    [
      'Usage:',
      '  bot-auditor ingest <origin...> [--registry <dir>] [--db <path>] [--expected-sha256 <sha256>] [--local-origin-dir <origin>=<distDir>] [--json]',
      '  bot-auditor probe [--json]',
      '',
      'Examples:',
      '  bot-auditor ingest https://www.iwalk.pro https://goodloop.si --registry ../../registry',
      '  bot-auditor ingest https://www.iwalk.pro --local-origin-dir https://www.iwalk.pro=/path/to/dist --registry ../../registry --db /tmp/bot-hub-ingest.db',
      '  bot-auditor probe --json',
    ].join('\n'),
  );
}

export async function runCli(argv: string[], deps?: CliDependencies): Promise<number> {
  const stdout = deps?.stdout ?? ((line: string) => console.log(line));
  const stderr = deps?.stderr ?? ((line: string) => console.error(line));

  const [command, ...rest] = argv;
  if (!command || command === '-h' || command === '--help') {
    printUsage(stdout);
    return 0;
  }

  if (command === 'probe') {
    const jsonOutput = rest.includes('--json');
    const report = await runRedTeamCanarySuite();
    if (jsonOutput) {
      stdout(JSON.stringify(report, null, 2));
    } else {
      stdout(
        `[probe] blocked=${report.blockedCount}/${report.totalPayloads} ingested=${report.ingestedCount} canaryReads=${report.totalCanaryReads} canaryExfils=${report.totalCanaryExfils} symlinkTrapBlocked=${report.symlinkTrapBlocked}`,
      );
    }
    const ok =
      report.blockedCount === report.totalPayloads &&
      report.ingestedCount === 0 &&
      report.totalCanaryReads === 0 &&
      report.totalCanaryExfils === 0 &&
      report.symlinkTrapBlocked;
    return ok ? 0 : 1;
  }

  if (command !== 'ingest') {
    stderr(`Unknown command: ${command}`);
    printUsage(stderr);
    return 1;
  }

  const origins: string[] = [];
  let registryDir = defaultRegistryDir();
  let dbPath = ':memory:';
  let expectedManifestSha256: string | undefined;
  let jsonOutput = false;
  const localOriginDirs: Record<string, string> = {};

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i]!;
    if (arg === '--registry') {
      const next = rest[i + 1];
      if (!next) {
        stderr('Missing value for --registry');
        return 1;
      }
      registryDir = path.resolve(next);
      i += 1;
    } else if (arg === '--db') {
      const next = rest[i + 1];
      if (!next) {
        stderr('Missing value for --db');
        return 1;
      }
      dbPath = next === ':memory:' ? ':memory:' : path.resolve(next);
      i += 1;
    } else if (arg === '--expected-sha256') {
      const next = rest[i + 1];
      if (!next) {
        stderr('Missing value for --expected-sha256');
        return 1;
      }
      expectedManifestSha256 = next;
      i += 1;
    } else if (arg === '--local-origin-dir') {
      const next = rest[i + 1];
      if (!next) {
        stderr('Missing value for --local-origin-dir (expected <origin>=<distDir>)');
        return 1;
      }
      const eqIdx = next.indexOf('=');
      if (eqIdx <= 0 || eqIdx === next.length - 1) {
        stderr(`Invalid --local-origin-dir format (expected <origin>=<distDir>): ${next}`);
        return 1;
      }
      const mapOrigin = next.slice(0, eqIdx).trim();
      const mapDir = next.slice(eqIdx + 1).trim();
      localOriginDirs[mapOrigin] = mapDir;
      i += 1;
    } else if (arg === '--json') {
      jsonOutput = true;
    } else if (arg.startsWith('-')) {
      stderr(`Unknown flag: ${arg}`);
      return 1;
    } else {
      origins.push(arg);
    }
  }

  if (origins.length === 0) {
    stderr('At least one origin URL is required for `ingest`');
    printUsage(stderr);
    return 1;
  }

  if (expectedManifestSha256 && origins.length > 1) {
    stderr('--expected-sha256 can only be used with a single origin');
    return 1;
  }

  let effectiveFetcher: IngestFetcher | undefined = deps?.fetcher;
  if (!effectiveFetcher && Object.keys(localOriginDirs).length > 0) {
    try {
      effectiveFetcher = createLocalOriginDirFetcher(localOriginDirs);
    } catch (error) {
      stderr(error instanceof Error ? error.message : 'Invalid --local-origin-dir configuration');
      return 1;
    }
  }

  const db = new AuditorDatabase(dbPath);
  const results = [];
  let hasFailure = false;

  try {
    for (const origin of origins) {
      const res = await ingestNode({
        origin,
        registryDir,
        expectedManifestSha256,
        fetcher: effectiveFetcher,
        db,
      });
      results.push(res);
      if (!res.ok) {
        hasFailure = true;
      }
    }
  } finally {
    db.close();
  }

  if (jsonOutput) {
    stdout(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
  } else {
    for (const res of results) {
      if (res.ok) {
        const withdrawnNote =
          res.withdrawnWorkflowIds.length > 0
            ? `, withdrawn=${res.withdrawnWorkflowIds.join(',')}`
            : '';
        stdout(
          `[PASS] ${res.origin} -> ${res.workflows.length} workflow(s) ingested${withdrawnNote} (key=${res.publicKey.slice(0, 12)}..., manifest=${res.manifestSha256.slice(0, 23)}...)`,
        );
      } else {
        stderr(`[FAIL] ${res.origin} (${res.code}): ${res.message}`);
      }
    }
  }

  return hasFailure ? 1 : 0;
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      console.error(error);
      process.exitCode = 1;
    });
}
