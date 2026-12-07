export interface CatalogWorkflowIoInput {
  name: string;
  path: string;
  format: string;
  required: boolean;
  minFiles?: number;
  description: string;
}

export interface CatalogWorkflowIoOutput {
  name: string;
  path: string;
  format: string;
  schemaHint: string;
  pipeCompatibleWith: string[];
}

export interface CatalogWorkflowItem {
  origin: string;
  host: string;
  authorName: string;
  authorHomepage?: string;
  keyId: string;
  publicKey: string;
  publicKeyFingerprint: string;
  id: string;
  version: string;
  title: string;
  scenario: string;
  summary: string;
  minModelTier: string;
  cleanSessionRequired: boolean;
  fsMode: 'read-only' | 'workspace-write';
  readGlobs: string[];
  writeDir?: string;
  network: 'none' | 'allowlist';
  allowedDomains: string[];
  shell: boolean;
  immutableInputs: boolean;
  onMissingInput: string;
  inputs: CatalogWorkflowIoInput[];
  outputs: CatalogWorkflowIoOutput[];
  pipeCompatibleWith: string[];
  pageUrl: string;
  rawUrl: string;
  detailPath: string;
  snapshotPath: string;
  canonicalSha256: string;
  updatedAt: string;
  rawMarkdown: string;
}

export interface GeneratedCatalog {
  generatedAt: string;
  nodeCount: number;
  workflowCount: number;
  items: CatalogWorkflowItem[];
}

export interface CatalogFilterState {
  query: string;
  scenario: string;
  fsMode: string;
}

export type HubRoute =
  | { kind: 'directory' }
  | { kind: 'join' }
  | { kind: 'workflow'; host: string; id: string };

export const SCENARIO_LABELS: Record<string, string> = {
  all: '全部场景',
  'noise-filter': '信息降噪',
  'decision-audit': '多源核查决策',
  'local-distill': '本地私有提炼',
  'periodic-watch': '周期巡检',
};

export const FS_MODE_LABELS: Record<string, string> = {
  all: '全部文件权限',
  'read-only': '只读 (read-only)',
  'workspace-write': '工作区写入 (workspace-write)',
};

export const MODEL_TIER_LABELS: Record<string, string> = {
  'local-small': '本地小模型 (local-small)',
  flash: '轻量云端 (flash)',
  frontier: '前沿强模型 (frontier)',
};

const SAFE_SEGMENT_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i;

export function assertSafeRouteSegment(segment: string, label: string): string {
  if (!SAFE_SEGMENT_RE.test(segment) || segment.includes('..')) {
    throw new Error(`Unsafe ${label} route segment: ${segment}`);
  }
  return segment;
}

export function buildDetailPath(host: string, id: string): string {
  const safeHost = assertSafeRouteSegment(host, 'host');
  const safeId = assertSafeRouteSegment(id, 'workflow id');
  return `/workflows/${safeHost}/${safeId}/`;
}

export function formatEd25519KeyFingerprint(publicKey: string, keySha256?: string): string {
  if (keySha256) {
    const hex = keySha256.replace(/^sha256:/, '');
    if (/^[a-f0-9]{16,}$/i.test(hex)) {
      return `ed25519:${hex.slice(0, 16).toLowerCase()}`;
    }
  }
  if (publicKey.length <= 16) {
    return `ed25519:${publicKey}`;
  }
  return `ed25519:${publicKey.slice(0, 8)}...${publicKey.slice(-6)}`;
}

export function buildOfflineVerifyCommand(
  item: Pick<CatalogWorkflowItem, 'host' | 'publicKey'>,
): string {
  return `bot-node verify-manifest registry/nodes/${item.host}.json --anchored-key ${item.publicKey} && bot-node offline-verify registry/nodes/${item.host}.json registry/snapshots`;
}

export function buildLocalHashCheckCommand(
  item: Pick<CatalogWorkflowItem, 'host' | 'id' | 'canonicalSha256'>,
): string {
  const hashHex = item.canonicalSha256.replace(/^sha256:/, '');
  return `shasum -a 256 registry/snapshots/${item.host}/${item.id}@${hashHex}.md`;
}

export function buildItemSearchCorpus(item: CatalogWorkflowItem): string {
  return [
    item.title,
    item.summary,
    item.host,
    item.authorName,
    item.id,
    item.scenario,
    SCENARIO_LABELS[item.scenario] ?? '',
    item.fsMode,
    `network:${item.network}`,
    `network: ${item.network}`,
    item.minModelTier,
    item.keyId,
    item.publicKey,
    item.publicKeyFingerprint,
    item.canonicalSha256,
    ...item.pipeCompatibleWith,
  ]
    .join(' ')
    .toLowerCase();
}

export function matchesQueryTokens(corpusLower: string, query: string): boolean {
  const normalized = query.trim().toLowerCase();
  if (!normalized) return true;
  if (corpusLower.includes(normalized)) return true;
  const tokens = normalized.split(/\s+/).filter(Boolean);
  return tokens.every((token) => corpusLower.includes(token));
}

export function filterCatalogItems(
  items: readonly CatalogWorkflowItem[],
  filter: CatalogFilterState,
): CatalogWorkflowItem[] {
  return items.filter((item) => {
    if (filter.scenario !== 'all' && item.scenario !== filter.scenario) {
      return false;
    }
    if (filter.fsMode !== 'all' && item.fsMode !== filter.fsMode) {
      return false;
    }
    return matchesQueryTokens(buildItemSearchCorpus(item), filter.query);
  });
}

export function parseRouteFromPathname(pathname: string): HubRoute {
  if (pathname === '/join' || pathname === '/join/') {
    return { kind: 'join' };
  }
  const match = /^\/workflows\/([^/]+)\/([^/]+)\/?$/.exec(pathname);
  if (!match) {
    return { kind: 'directory' };
  }
  const host = match[1];
  const id = match[2];
  if (!host || !id) {
    return { kind: 'directory' };
  }
  try {
    return {
      kind: 'workflow',
      host: assertSafeRouteSegment(host, 'host'),
      id: assertSafeRouteSegment(id, 'workflow id'),
    };
  } catch {
    return { kind: 'directory' };
  }
}
