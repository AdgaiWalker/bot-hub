import {
  buildOfflineVerifyCommand,
  type CatalogWorkflowItem,
  type GeneratedCatalog,
} from './catalog';
import {
  buildHubCanonicalUrl,
  HUB_SITE_BRAND,
  HUB_SITE_ORIGIN,
  NODE_ONE_ORIGIN,
} from './site-config';

export interface PublicCatalog {
  generatedAt: string;
  nodeCount: number;
  workflowCount: number;
  items: Array<Omit<CatalogWorkflowItem, 'rawMarkdown'>>;
}

export const STRICT_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "object-src 'none'",
].join('; ');

/**
 * 生成 Cloudflare Static Assets / Pages 静态安全响应头（严格 0 Set-Cookie、0 第三方脚本）。
 */
export function buildHeadersFile(): string {
  return [
    '/*',
    '  X-Content-Type-Options: nosniff',
    '  Referrer-Policy: no-referrer',
    '  X-Frame-Options: DENY',
    '  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()',
    `  Content-Security-Policy: ${STRICT_CSP}`,
    '',
    '/snapshots/*.md',
    '  Content-Type: text/markdown; charset=utf-8',
    '  Cache-Control: public, max-age=31536000, immutable',
    '',
    '/llms.txt',
    '  Content-Type: text/plain; charset=utf-8',
    '  Cache-Control: public, max-age=300',
    '',
    '/catalog.json',
    '  Content-Type: application/json; charset=utf-8',
    '  Cache-Control: public, max-age=300',
    '',
  ].join('\n');
}

export function buildPublicCatalog(catalog: GeneratedCatalog): PublicCatalog {
  return {
    generatedAt: catalog.generatedAt,
    nodeCount: catalog.nodeCount,
    workflowCount: catalog.workflowCount,
    items: catalog.items.map(({ rawMarkdown: _raw, ...meta }) => meta),
  };
}

export function buildLlmsTxt(catalog: GeneratedCatalog): string {
  const workflowLines =
    catalog.items.length === 0
      ? ['- （账本初始化中，待接入 0 号节点 iwalk.pro 与 1 号节点 goodloop.si）']
      : catalog.items.map((item) => {
          const pipeText =
            item.pipeCompatibleWith.length > 0
              ? `, 管道下游: ${item.pipeCompatibleWith.join(', ')}`
              : '';
          return `- [${item.title}](${item.snapshotPath}) ([详情页](${item.detailPath}), 来源: ${item.host}, 公钥指纹: ${item.publicKeyFingerprint}, 权限: ${item.fsMode} / network: ${item.network}, 哈希: ${item.canonicalSha256}${pipeText}): ${item.summary}`;
        });

  const verifyLines =
    catalog.items.length === 0
      ? []
      : [
          '',
          '## 离线验签命令示例',
          '',
          ...catalog.items.map(
            (item) => `- ${item.host}/${item.id}: \`${buildOfflineVerifyCommand(item)}\``,
          ),
        ];

  return [
    `# ${HUB_SITE_BRAND} (${HUB_SITE_ORIGIN}) — 去中心化个人 Bot 工作流全局索引`,
    '',
    `> 面向个人数据主权的开放 Bot 工作流聚合索引站（主域名：${HUB_SITE_ORIGIN}；与既有新手教程站及 1 号异构节点 ${NODE_ONE_ORIGIN} 独立区分）。读者免登录、0 Cookie、0 第三方追踪；所有工作流均经 Ed25519 验签、双轨安全扫描与 SHA-256 哈希锁定。`,
    '',
    '## 机器可读入口与接入指南',
    '',
    `- [全局目录 JSON](/catalog.json)（${buildHubCanonicalUrl('/catalog.json')}）`,
    `- [创作者 10 分钟极简接入指南](/join/)（${buildHubCanonicalUrl('/join/')}）`,
    '',
    '## 已核验工作流快照',
    '',
    ...workflowLines,
    ...verifyLines,
    '',
  ].join('\n');
}

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function escapeHtmlText(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export function injectPrerenderedDocument(
  templateHtml: string,
  params: { appHtml: string; title: string; description: string; canonicalPath?: string },
): string {
  const canonicalUrl = buildHubCanonicalUrl(params.canonicalPath ?? '/');
  let html = templateHtml.replace('<!--app-html-->', () => params.appHtml);
  html = html.replace(
    /<title>[\s\S]*?<\/title>/,
    () => `<title>${escapeHtmlText(params.title)}</title>`,
  );
  html = html.replace(
    /<meta\s+name="description"\s+content="[^"]*"\s*\/?>/,
    () => `<meta name="description" content="${escapeHtmlAttr(params.description)}" />`,
  );
  if (/<link\s+rel="canonical"\s+href="[^"]*"\s*\/?>/.test(html)) {
    html = html.replace(
      /<link\s+rel="canonical"\s+href="[^"]*"\s*\/?>/,
      () => `<link rel="canonical" href="${escapeHtmlAttr(canonicalUrl)}" />`,
    );
  } else {
    html = html.replace(
      /<\/head>/,
      () => `    <link rel="canonical" href="${escapeHtmlAttr(canonicalUrl)}" />\n  </head>`,
    );
  }
  return html;
}
