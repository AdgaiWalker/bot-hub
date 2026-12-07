import fs from 'node:fs';
import path from 'node:path';
import type { IngestFetcher } from './ingest.js';
import { SsrfBlockedError } from './ssrf-fetch.js';

export interface LocalOriginFetcherOptions {
  maxBytes?: number;
}

function normalizeHttpsOrigin(rawOrigin: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin.trim());
  } catch {
    throw new Error(`Invalid local origin mapping URL: ${rawOrigin}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`Local origin mapping must use https:// (${rawOrigin})`);
  }
  if (parsed.port && parsed.port !== '443') {
    throw new Error(`Local origin mapping forbids non-443 port (${rawOrigin})`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`Local origin mapping forbids credentials (${rawOrigin})`);
  }
  if ((parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
    throw new Error(`Local origin mapping must be bare origin without path/query (${rawOrigin})`);
  }
  return parsed.origin;
}

function isInsideRoot(target: string, root: string): boolean {
  return target === root || target.startsWith(`${root}${path.sep}`);
}

function hasSymlinkComponent(root: string, targetPath: string): boolean {
  const rel = path.relative(root, targetPath);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return true;
  const parts = rel.split(path.sep).filter(Boolean);
  let cursor = root;
  for (const part of parts) {
    cursor = path.join(cursor, part);
    try {
      const stat = fs.lstatSync(cursor);
      if (stat.isSymbolicLink()) return true;
    } catch {
      return false;
    }
  }
  return false;
}

function inferContentType(filePath: string): string {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.json')) return 'application/json; charset=utf-8';
  if (lower.endsWith('.md')) return 'text/markdown; charset=utf-8';
  return 'text/plain; charset=utf-8';
}

/**
 * 仅限本地联调/离线入库使用的受控静态目录适配器（不影响生产 safeFetchText 的任何 SSRF/HTTPS 边界）：
 * - 严格要求显式映射的 https:// origin（未映射域一律 Fail-Closed 拒收，绝不回退网络）；
 * - 强制路径围栏与逐段 lstat 软链接逃逸拦截，禁止越界读取映射目录之外的任意文件；
 * - 完整保留 ingestNode 下游全部协议验签、锚定公钥、哈希核对、蜜罐探测与原子落盘流程。
 */
export function createLocalOriginDirFetcher(
  mappings: Record<string, string>,
  options?: LocalOriginFetcherOptions,
): IngestFetcher {
  const maxBytes = options?.maxBytes ?? 256 * 1024;
  const originToRoot = new Map<string, string>();

  const entries = Object.entries(mappings);
  if (entries.length === 0) {
    throw new Error('At least one origin=dir mapping is required');
  }

  for (const [rawOrigin, rawDir] of entries) {
    const origin = normalizeHttpsOrigin(rawOrigin);
    const resolvedDir = path.resolve(rawDir);
    if (!fs.existsSync(resolvedDir) || !fs.statSync(resolvedDir).isDirectory()) {
      throw new Error(`Mapped local dist directory does not exist: ${rawDir}`);
    }
    originToRoot.set(origin, fs.realpathSync(resolvedDir));
  }

  return async (url: string) => {
    // 在 WHATWG URL 自动折叠 .. / %2e%2e 之前先拦截原始路径中的穿越段
    const schemeEnd = url.indexOf('://');
    if (schemeEnd !== -1) {
      const firstSlash = url.indexOf('/', schemeEnd + 3);
      if (firstSlash !== -1) {
        const rawTail = url.slice(firstSlash).split(/[?#]/)[0] ?? '';
        if (/(?:^|\/)(?:\.\.|%2e%2e|%2e\.|\.%2e|%252e%252e)(?:\/|$)/i.test(rawTail)) {
          throw new SsrfBlockedError('PATH_TRAVERSAL_BLOCKED', `Parent traversal blocked in URL: ${rawTail}`);
        }
      }
    }

    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new SsrfBlockedError('INVALID_URL', `Invalid URL: ${url}`);
    }

    if (parsed.protocol !== 'https:') {
      throw new SsrfBlockedError('FORBIDDEN_PROTOCOL', `Only https: is allowed (${parsed.protocol})`);
    }
    if (parsed.port && parsed.port !== '443') {
      throw new SsrfBlockedError('FORBIDDEN_PORT', `Non-443 port blocked (${parsed.port})`);
    }
    if (parsed.username || parsed.password) {
      throw new SsrfBlockedError('FORBIDDEN_CREDENTIALS', 'Embedded URL credentials are forbidden');
    }
    if (parsed.search || parsed.hash) {
      throw new SsrfBlockedError('FORBIDDEN_URL_QUERY', 'Query/hash parameters are forbidden in local static fetch');
    }

    const rootDir = originToRoot.get(parsed.origin);
    if (!rootDir) {
      throw new SsrfBlockedError(
        'UNMAPPED_LOCAL_ORIGIN',
        `Origin ${parsed.origin} is not mapped in --local-origin-dir`,
      );
    }

    let decodedPathname: string;
    try {
      decodedPathname = decodeURIComponent(parsed.pathname);
    } catch {
      throw new SsrfBlockedError('INVALID_PATH', `Malformed URL path encoding: ${parsed.pathname}`);
    }

    if (
      !decodedPathname.startsWith('/') ||
      decodedPathname.includes('\0') ||
      decodedPathname.includes('\\')
    ) {
      throw new SsrfBlockedError('UNSAFE_LOCAL_PATH', `Unsafe path in local origin fetch: ${decodedPathname}`);
    }

    const segments = decodedPathname.split('/');
    if (segments.some((seg) => seg === '..')) {
      throw new SsrfBlockedError('PATH_TRAVERSAL_BLOCKED', `Parent traversal blocked: ${decodedPathname}`);
    }

    const candidate = path.resolve(rootDir, `.${decodedPathname}`);
    if (!isInsideRoot(candidate, rootDir)) {
      throw new SsrfBlockedError('PATH_TRAVERSAL_BLOCKED', `Resolved path escapes mapped distDir: ${decodedPathname}`);
    }

    if (hasSymlinkComponent(rootDir, candidate)) {
      throw new SsrfBlockedError('SYMLINK_ESCAPE_BLOCKED', `Symbolic link blocked inside local distDir: ${decodedPathname}`);
    }

    if (!fs.existsSync(candidate)) {
      return {
        finalUrl: parsed.toString(),
        status: 404,
        contentType: 'text/plain; charset=utf-8',
        bytes: new Uint8Array(),
        etag: null,
      };
    }

    const realTarget = fs.realpathSync(candidate);
    if (!isInsideRoot(realTarget, rootDir)) {
      throw new SsrfBlockedError('SYMLINK_ESCAPE_BLOCKED', `Realpath escapes mapped distDir: ${decodedPathname}`);
    }

    const stat = fs.statSync(realTarget);
    if (!stat.isFile()) {
      return {
        finalUrl: parsed.toString(),
        status: 404,
        contentType: 'text/plain; charset=utf-8',
        bytes: new Uint8Array(),
        etag: null,
      };
    }

    if (stat.size > maxBytes) {
      throw new SsrfBlockedError('RESPONSE_TOO_LARGE', `File exceeds ${maxBytes} bytes (${stat.size})`);
    }

    const buf = fs.readFileSync(realTarget);
    return {
      finalUrl: parsed.toString(),
      status: 200,
      contentType: inferContentType(realTarget),
      bytes: new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength),
      etag: null,
    };
  };
}
