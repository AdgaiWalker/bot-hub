import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { App } from '../src/App';
import { assertSafeRouteSegment, type GeneratedCatalog } from '../src/catalog';
import { HUB_SITE_BRAND, HUB_SITE_HOST } from '../src/site-config';
import {
  buildHeadersFile,
  buildLlmsTxt,
  buildPublicCatalog,
  injectPrerenderedDocument,
} from '../src/static-artifacts';
import catalogRaw from '../src/generated/catalog.json';

export interface PrerenderSiteOptions {
  distDir: string;
  templateHtml: string;
  catalog: GeneratedCatalog;
  snapshotsSrc?: string;
}

export interface PrerenderSiteResult {
  detailPages: string[];
  staticPages: string[];
}

export function prerenderSite(options: PrerenderSiteOptions): PrerenderSiteResult {
  const { distDir, templateHtml, catalog, snapshotsSrc } = options;
  fs.mkdirSync(distDir, { recursive: true });

  // 1. 预渲染首页目录 HTML
  const directoryAppHtml = renderToString(
    createElement(App, { catalog, route: { kind: 'directory' } }),
  );
  const finalIndexHtml = injectPrerenderedDocument(templateHtml, {
    appHtml: directoryAppHtml,
    title: `${HUB_SITE_BRAND} · ${HUB_SITE_HOST} · 去中心化个人 Bot 工作流索引`,
    description: `${HUB_SITE_BRAND} (${HUB_SITE_HOST}) 去中心化个人 Bot 工作流索引站：域名与 Ed25519 公钥主权锚定、本地纯文件 I/O 契约、零登录、零隐私追踪。`,
    canonicalPath: '/',
  });
  fs.writeFileSync(path.join(distDir, 'index.html'), finalIndexHtml, 'utf8');

  // 1b. 预渲染创作者 10 分钟极简接入指南 /join/
  const joinDir = path.join(distDir, 'join');
  fs.mkdirSync(joinDir, { recursive: true });
  const joinAppHtml = renderToString(
    createElement(App, { catalog, route: { kind: 'join' } }),
  );
  const finalJoinHtml = injectPrerenderedDocument(templateHtml, {
    appHtml: joinAppHtml,
    title: `接入你的博客 · 10 分钟极简指南 · ${HUB_SITE_BRAND}`,
    description: `零技术栈门槛接入 ${HUB_SITE_HOST}：在任意独立域名托管 /.well-known/bot-node.json 与四要素 Markdown 工作流，本地 Ed25519 签验，零账号、零托管商锁死。`,
    canonicalPath: '/join/',
  });
  fs.writeFileSync(path.join(joinDir, 'index.html'), finalJoinHtml, 'utf8');
  const staticPages = ['join/index.html'];

  // 2. 为每份已收录工作流生成独立静态详情页 HTML（直达 + Pagefind 精准索引）
  const detailPages: string[] = [];
  for (const item of catalog.items) {
    const safeHost = assertSafeRouteSegment(item.host, 'host');
    const safeId = assertSafeRouteSegment(item.id, 'workflow id');
    const detailDir = path.join(distDir, 'workflows', safeHost, safeId);
    fs.mkdirSync(detailDir, { recursive: true });

    const detailAppHtml = renderToString(
      createElement(App, {
        catalog,
        route: { kind: 'workflow', host: safeHost, id: safeId },
      }),
    );
    const detailHtml = injectPrerenderedDocument(templateHtml, {
      appHtml: detailAppHtml,
      title: `${item.title} · ${HUB_SITE_BRAND}`,
      description: `${item.summary}（来源: ${item.host}, 权限: ${item.fsMode}, network: ${item.network}）`,
      canonicalPath: item.detailPath,
    });
    const outFile = path.join(detailDir, 'index.html');
    fs.writeFileSync(outFile, detailHtml, 'utf8');
    detailPages.push(path.relative(distDir, outFile));
  }

  // 3. 导出精简公开索引 JSON（不含 rawMarkdown，防止前端静态数据膨胀）
  const publicCatalog = buildPublicCatalog(catalog);
  fs.writeFileSync(
    path.join(distDir, 'catalog.json'),
    `${JSON.stringify(publicCatalog, null, 2)}\n`,
    'utf8',
  );

  // 4. 同步静态不可变快照（忽略仓库占位文件 .gitkeep）
  if (snapshotsSrc && fs.existsSync(snapshotsSrc)) {
    fs.cpSync(snapshotsSrc, path.join(distDir, 'snapshots'), {
      recursive: true,
      filter: (src) => path.basename(src) !== '.gitkeep',
    });
  }

  // 5. 生成全局 /llms.txt 与 Cloudflare Static Assets 安全头 _headers
  fs.writeFileSync(path.join(distDir, 'llms.txt'), buildLlmsTxt(catalog), 'utf8');
  fs.writeFileSync(path.join(distDir, '_headers'), buildHeadersFile(), 'utf8');

  return { detailPages, staticPages };
}

const currentFile = fileURLToPath(import.meta.url);
const isDirectExecution =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === path.resolve(currentFile);

if (isDirectExecution) {
  const scriptDir = path.dirname(currentFile);
  const appRoot = path.resolve(scriptDir, '..');
  const repoRoot = path.resolve(appRoot, '../..');
  const distDir = path.join(appRoot, 'dist');
  const templateHtml = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');
  const result = prerenderSite({
    distDir,
    templateHtml,
    catalog: catalogRaw as GeneratedCatalog,
    snapshotsSrc: path.join(repoRoot, 'registry/snapshots'),
  });
  console.log(
    `prerender complete: dist/index.html, ${result.staticPages.map((p) => `dist/${p}`).join(', ')}, ${result.detailPages.length} detail pages, dist/catalog.json, dist/llms.txt, dist/_headers`,
  );
}
