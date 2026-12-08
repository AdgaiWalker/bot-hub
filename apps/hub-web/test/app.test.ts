import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import {
  base64UrlToBytes,
  generateEd25519KeyPair,
  hashCanonicalMarkdown,
  sha256Prefixed,
  signNodeManifest,
  verifyNodeManifest,
  verifyWorkflowPack,
} from '@bot-hub/protocol';
import { App } from '../src/App';
import {
  MINIMAL_MANIFEST_TEMPLATE,
  MINIMAL_WORKFLOW_TEMPLATE,
} from '../src/join-guide';
import {
  buildHubCanonicalUrl,
  HUB_SITE_HOST,
  HUB_SITE_ORIGIN,
  NODE_ONE_ORIGIN,
} from '../src/site-config';
import { prerenderSite } from '../scripts/prerender';
import {
  buildDetailPath,
  buildItemSearchCorpus,
  filterCatalogItems,
  formatEd25519KeyFingerprint,
  matchesQueryTokens,
  parseRouteFromPathname,
  type CatalogWorkflowItem,
  type GeneratedCatalog,
} from '../src/catalog';
import { copyCanonicalText } from '../src/clipboard';
import {
  buildHeadersFile,
  buildLlmsTxt,
  buildPublicCatalog,
  injectPrerenderedDocument,
  STRICT_CSP,
} from '../src/static-artifacts';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const indexTemplate = fs.readFileSync(path.resolve(testDir, '../index.html'), 'utf8');

function decodeHtmlEntities(html: string): string {
  return html
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function extractCanonicalMarkdownBlocks(html: string): string[] {
  const matches = Array.from(
    html.matchAll(/<code data-canonical-markdown="true">([\s\S]*?)<\/code>/g),
  );
  return matches.map((m) => decodeHtmlEntities(m[1] ?? ''));
}

const WORKFLOW_A_RAW = `---
packSpec: "0.1"
id: "evidence-matrix-from-sources"
version: "1.0.0"
title: "多信源证据核查与决策表生成"
scenario: "decision-audit"
summary: "读取本地原始材料目录，按硬条件生成可回原文定位的对照决策表，缺失材料时诚实停机。"
minModelTier: "flash"
cleanSessionRequired: true
capabilities:
  fsMode: "workspace-write"
  readGlobs:
    - "./inputs/sources/*.md"
    - "./inputs/criteria.md"
  writeDir: "./outputs/decisions/"
  network: "none"
  allowedDomains: []
  shell: false
ioContract:
  immutableInputs: true
  onMissingInput: "halt_and_report"
  inputs:
    - name: "criteria"
      path: "./inputs/criteria.md"
      format: "markdown"
      required: true
      description: "待做决定与不可妥协的硬条件清单"
    - name: "sources"
      path: "./inputs/sources/*.md"
      format: "markdown"
      required: true
      minFiles: 2
      description: "带出处链接与摘录日期的原始公开资料"
  outputs:
    - name: "evidence-matrix"
      path: "./outputs/decisions/evidence-matrix.md"
      format: "markdown"
      schemaHint: "包含条件对照表、原文锚点引用与证据缺口清单"
      pipeCompatibleWith:
        - "decision-redteam-audit"
---

## 1. 适用边界与禁区

仅用于公开资料与用户本地笔记的对比整理；禁止越界读取输入目录外文件或自行拍板。

## 2. 本地文件 I/O 契约

将硬条件放入 \`./inputs/criteria.md\`，至少 2 份资料放入 \`./inputs/sources/*.md\`，结果写入 \`./outputs/decisions/evidence-matrix.md\`。

## 3. 可执行任务指令

1. 检查输入是否完整；若少于 2 份来源或缺少硬条件，立即停机并列出缺件清单。
2. 对照条件 A & B > 基准线，使用 "原话引用" 标注出处文件与段落。

## 4. 脱敏试跑基线与人工验收清单

- [ ] 核对 \`./inputs/\` 文件哈希在运行前后完全未变动
- [ ] 抽查至少 2 条关键结论可逐字回溯至原始摘录
`;

const WORKFLOW_B_RAW = `---
packSpec: "0.1"
id: "compare-sources"
version: "1.1.0"
title: "多份公开资料只读交叉比对"
scenario: "local-distill"
summary: "在纯只读模式下比对多份本地资料的核心立场与冲突点，不修改工作区任何文件。"
minModelTier: "local-small"
cleanSessionRequired: true
capabilities:
  fsMode: "read-only"
  readGlobs:
    - "./inputs/*.md"
  network: "none"
  allowedDomains: []
  shell: false
ioContract:
  immutableInputs: true
  onMissingInput: "halt_and_report"
  inputs:
    - name: "notes"
      path: "./inputs/*.md"
      format: "markdown"
      required: true
      minFiles: 2
      description: "待比对的本地 Markdown 资料"
  outputs:
    - name: "diff-summary"
      path: "./outputs/diff-summary.md"
      format: "markdown"
      schemaHint: "列出共识点、冲突点与证据缺口"
---

## 1. 适用边界与禁区

仅执行只读分析，严禁写入本地磁盘或发起外部网络请求。

## 2. 本地文件 I/O 契约

从 \`./inputs/*.md\` 读取至少 2 份资料，在对话中输出结构化对照摘要。

## 3. 可执行任务指令

逐份读取输入资料，仅引用给定正文，缺失资料时明确点名停机。

## 4. 脱敏试跑基线与人工验收清单

- [ ] 确认未产生任何本地文件写入
- [ ] 核对冲突点均标明了对应来源文件名
`;

async function buildMockCatalog(): Promise<GeneratedCatalog> {
  const keyA = await generateEd25519KeyPair();
  const keyB = await generateEd25519KeyPair();
  const fpA = formatEd25519KeyFingerprint(
    keyA.publicKey,
    await sha256Prefixed(base64UrlToBytes(keyA.publicKey)),
  );
  const fpB = formatEd25519KeyFingerprint(
    keyB.publicKey,
    await sha256Prefixed(base64UrlToBytes(keyB.publicKey)),
  );

  const packA = await verifyWorkflowPack(WORKFLOW_A_RAW);
  const packB = await verifyWorkflowPack(WORKFLOW_B_RAW);
  if (!packA.ok || !packB.ok) {
    throw new Error('Mock workflow fixtures failed protocol verification');
  }

  const hashHexA = packA.canonicalSha256.replace(/^sha256:/, '');
  const hashHexB = packB.canonicalSha256.replace(/^sha256:/, '');

  const itemA: CatalogWorkflowItem = {
    origin: 'https://www.iwalk.pro',
    host: 'www.iwalk.pro',
    authorName: 'Walker',
    authorHomepage: 'https://www.iwalk.pro',
    keyId: 'iwalk-2026',
    publicKey: keyA.publicKey,
    publicKeyFingerprint: fpA,
    id: packA.frontmatter.id,
    version: packA.frontmatter.version,
    title: packA.frontmatter.title,
    scenario: packA.frontmatter.scenario,
    summary: packA.frontmatter.summary,
    minModelTier: packA.frontmatter.minModelTier,
    cleanSessionRequired: packA.frontmatter.cleanSessionRequired,
    fsMode: packA.frontmatter.capabilities.fsMode,
    readGlobs: packA.frontmatter.capabilities.readGlobs,
    writeDir: packA.frontmatter.capabilities.writeDir,
    network: packA.frontmatter.capabilities.network,
    allowedDomains: packA.frontmatter.capabilities.allowedDomains,
    shell: packA.frontmatter.capabilities.shell,
    immutableInputs: packA.frontmatter.ioContract.immutableInputs,
    onMissingInput: packA.frontmatter.ioContract.onMissingInput,
    inputs: packA.frontmatter.ioContract.inputs,
    outputs: packA.frontmatter.ioContract.outputs.map((o) => ({
      ...o,
      pipeCompatibleWith: o.pipeCompatibleWith ?? [],
    })),
    pipeCompatibleWith: ['decision-redteam-audit'],
    pageUrl: 'https://www.iwalk.pro/workflows/evidence-matrix-from-sources',
    rawUrl: 'https://www.iwalk.pro/workflows/evidence-matrix-from-sources/index.md',
    detailPath: buildDetailPath('www.iwalk.pro', packA.frontmatter.id),
    snapshotPath: `/snapshots/www.iwalk.pro/${packA.frontmatter.id}@${hashHexA}.md`,
    canonicalSha256: packA.canonicalSha256,
    updatedAt: '2026-12-07T05:00:00Z',
    rawMarkdown: packA.canonical,
  };

  const itemB: CatalogWorkflowItem = {
    origin: 'https://goodloop.si',
    host: 'goodloop.si',
    authorName: 'GoodLoop',
    authorHomepage: 'https://goodloop.si',
    keyId: 'goodloop-2026',
    publicKey: keyB.publicKey,
    publicKeyFingerprint: fpB,
    id: packB.frontmatter.id,
    version: packB.frontmatter.version,
    title: packB.frontmatter.title,
    scenario: packB.frontmatter.scenario,
    summary: packB.frontmatter.summary,
    minModelTier: packB.frontmatter.minModelTier,
    cleanSessionRequired: packB.frontmatter.cleanSessionRequired,
    fsMode: packB.frontmatter.capabilities.fsMode,
    readGlobs: packB.frontmatter.capabilities.readGlobs,
    writeDir: packB.frontmatter.capabilities.writeDir,
    network: packB.frontmatter.capabilities.network,
    allowedDomains: packB.frontmatter.capabilities.allowedDomains,
    shell: packB.frontmatter.capabilities.shell,
    immutableInputs: packB.frontmatter.ioContract.immutableInputs,
    onMissingInput: packB.frontmatter.ioContract.onMissingInput,
    inputs: packB.frontmatter.ioContract.inputs,
    outputs: packB.frontmatter.ioContract.outputs.map((o) => ({
      ...o,
      pipeCompatibleWith: o.pipeCompatibleWith ?? [],
    })),
    pipeCompatibleWith: [],
    pageUrl: 'https://goodloop.si/tasks/compare-sources',
    rawUrl: 'https://goodloop.si/workflows/compare-sources.md',
    detailPath: buildDetailPath('goodloop.si', packB.frontmatter.id),
    snapshotPath: `/snapshots/goodloop.si/${packB.frontmatter.id}@${hashHexB}.md`,
    canonicalSha256: packB.canonicalSha256,
    updatedAt: '2026-12-07T05:10:00Z',
    rawMarkdown: packB.canonical,
  };

  return {
    generatedAt: '2026-12-07T05:30:00Z',
    nodeCount: 2,
    workflowCount: 2,
    items: [itemA, itemB],
  };
}

describe('@bot-hub/hub-web SSR, security & interaction checks', () => {
  it('renders semantic landmarks, trust metadata and zero external tracking scripts for 2 verified workflows', async () => {
    const catalog = await buildMockCatalog();
    const html = renderToString(
      createElement(App, { catalog, route: { kind: 'directory' } }),
    );

    // 语义地标与平台主域名区分
    expect(HUB_SITE_ORIGIN).toBe('https://hub.goodloop.si');
    expect(NODE_ONE_ORIGIN).toBe('https://goodloop.si');
    expect(HUB_SITE_ORIGIN).not.toBe(NODE_ONE_ORIGIN);
    expect(html).toContain('<h1>');
    expect(html).toContain('<main');
    expect(html).toContain('<search');
    expect(html).toContain('<details');
    expect(html).toContain('href="/join/"');
    expect(html).toContain(HUB_SITE_HOST);
    expect(html).toContain(HUB_SITE_ORIGIN);
    expect(html).toContain(NODE_ONE_ORIGIN);
    expect(html).toContain('/llms.txt');
    expect(html).toContain('/catalog.json');

    // 两份工作流的身份、哈希、权限边界、Unix 管道下游与离线验签命令
    for (const item of catalog.items) {
      expect(html).toContain(item.title);
      expect(html).toContain(item.publicKeyFingerprint);
      expect(html).toContain(item.canonicalSha256);
      expect(html).toContain(item.fsMode);
      expect(html).toContain(`network: ${item.network}`);
      expect(html).toContain(item.detailPath);
      expect(html).toContain(`bot-node verify-manifest registry/nodes/${item.host}.json`);
      expect(html).toContain(`bot-node offline-verify registry/nodes/${item.host}.json`);
    }
    expect(html).toContain('decision-redteam-audit');
    expect(html).toContain('read-only');
    expect(html).toContain('workspace-write');

    // 零外部追踪脚本与零 Cookie 写入
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/<iframe\b/i);
    expect(html).not.toMatch(/google-analytics|googletagmanager|gtag|plausible|umami|clarity|mixpanel/i);
    expect(html).not.toMatch(/document\.cookie|Set-Cookie/i);
  });

  it('preserves byte-exact canonical markdown matching canonicalSha256 and triggers fallback when clipboard is denied', async () => {
    const catalog = await buildMockCatalog();
    const html = renderToString(
      createElement(App, { catalog, route: { kind: 'directory' } }),
    );

    const extractedBlocks = extractCanonicalMarkdownBlocks(html);
    expect(extractedBlocks).toHaveLength(2);

    for (let i = 0; i < catalog.items.length; i += 1) {
      const item = catalog.items[i]!;
      const extracted = extractedBlocks[i]!;
      expect(extracted).toBe(item.rawMarkdown);

      const hashed = await hashCanonicalMarkdown(extracted);
      expect(hashed.canonicalSha256).toBe(item.canonicalSha256);

      // 模拟剪贴板复制路径：写入正文逐字节等于 canonicalSha256
      let copiedPayload = '';
      const okOutcome = await copyCanonicalText(extracted, {
        writeText: async (value) => {
          copiedPayload = value;
        },
      });
      expect(okOutcome).toBe('copied');
      expect(copiedPayload).toBe(item.rawMarkdown);
      expect((await hashCanonicalMarkdown(copiedPayload)).canonicalSha256).toBe(
        item.canonicalSha256,
      );

      // 模拟无剪贴板权限时的兜底展开路径
      let fallbackTriggered = false;
      const fallbackOutcome = await copyCanonicalText(extracted, {
        writeText: async () => {
          throw new Error('NotAllowedError: Clipboard permission denied');
        },
        onFallback: () => {
          fallbackTriggered = true;
        },
      });
      expect(fallbackOutcome).toBe('fallback');
      expect(fallbackTriggered).toBe(true);
    }
  });

  it('renders dedicated static detail HTML pages per workflow with full contract and zero third-party scripts', async () => {
    const catalog = await buildMockCatalog();
    const target = catalog.items[0]!;

    const detailAppHtml = renderToString(
      createElement(App, {
        catalog,
        route: { kind: 'workflow', host: target.host, id: target.id },
      }),
    );
    const fullDoc = injectPrerenderedDocument(indexTemplate, {
      appHtml: detailAppHtml,
      title: `${target.title} · Bot Hub`,
      description: target.summary,
      canonicalPath: target.detailPath,
    });

    expect(fullDoc).toContain(`<title>${target.title} · Bot Hub</title>`);
    expect(fullDoc).toContain(
      `<link rel="canonical" href="${buildHubCanonicalUrl(target.detailPath)}" />`,
    );
    expect(fullDoc).toContain(`<h1 data-pagefind-meta="title">${target.title}</h1>`);
    expect(fullDoc).toContain('<code>network: none</code>');
    expect(fullDoc).toContain('<main');
    expect(fullDoc).toContain('<details');
    expect(fullDoc).toContain(target.publicKey);
    expect(fullDoc).toContain(target.publicKeyFingerprint);
    expect(fullDoc).toContain(target.canonicalSha256);
    expect(fullDoc).toContain('./outputs/decisions/');
    expect(fullDoc).toContain('decision-redteam-audit');
    expect(fullDoc).toContain('bot-node offline-verify');

    const extracted = extractCanonicalMarkdownBlocks(fullDoc);
    expect(extracted).toHaveLength(1);
    expect((await hashCanonicalMarkdown(extracted[0]!)).canonicalSha256).toBe(
      target.canonicalSha256,
    );

    // 仅允许同源入口脚本，禁止任何外部 http(s) 脚本
    const scriptTags = Array.from(fullDoc.matchAll(/<script\b[^>]*>/gi)).map((m) => m[0]);
    expect(scriptTags.length).toBe(1);
    expect(scriptTags[0]).not.toMatch(/https?:\/\//i);
  });

  it('filters workflows accurately by query, scenario, fsMode, and pipeCompatibleWith', async () => {
    const catalog = await buildMockCatalog();
    const { items } = catalog;

    // 默认不过滤
    expect(filterCatalogItems(items, { query: '', scenario: 'all', fsMode: 'all' })).toHaveLength(
      2,
    );

    // 按权限边界过滤
    const readOnlyOnly = filterCatalogItems(items, {
      query: '',
      scenario: 'all',
      fsMode: 'read-only',
    });
    expect(readOnlyOnly.map((i) => i.id)).toEqual(['compare-sources']);

    const workspaceWriteOnly = filterCatalogItems(items, {
      query: '',
      scenario: 'all',
      fsMode: 'workspace-write',
    });
    expect(workspaceWriteOnly.map((i) => i.id)).toEqual(['evidence-matrix-from-sources']);

    // 按场景过滤
    const decisionOnly = filterCatalogItems(items, {
      query: '',
      scenario: 'decision-audit',
      fsMode: 'all',
    });
    expect(decisionOnly.map((i) => i.host)).toEqual(['www.iwalk.pro']);

    // 按 Unix 管道兼容下游关键词过滤
    const pipeFiltered = filterCatalogItems(items, {
      query: 'decision-redteam-audit',
      scenario: 'all',
      fsMode: 'all',
    });
    expect(pipeFiltered.map((i) => i.id)).toEqual(['evidence-matrix-from-sources']);

    // 组合关键词（域名 + 权限），验证与客户端 DOM 语料库匹配一致
    const multiToken = filterCatalogItems(items, {
      query: 'goodloop read-only',
      scenario: 'all',
      fsMode: 'all',
    });
    expect(multiToken.map((i) => i.id)).toEqual(['compare-sources']);
    expect(matchesQueryTokens(buildItemSearchCorpus(items[1]!), 'goodloop read-only')).toBe(true);
    expect(matchesQueryTokens(buildItemSearchCorpus(items[0]!), 'goodloop read-only')).toBe(false);

    // 无匹配结果
    expect(
      filterCatalogItems(items, {
        query: 'nonexistent-workflow-xyz',
        scenario: 'all',
        fsMode: 'all',
      }),
    ).toHaveLength(0);

    // 路由解析与路径穿越防御
    expect(parseRouteFromPathname('/join')).toEqual({ kind: 'join' });
    expect(parseRouteFromPathname('/join/')).toEqual({ kind: 'join' });
    expect(parseRouteFromPathname('/workflows/www.iwalk.pro/evidence-matrix-from-sources/')).toEqual(
      {
        kind: 'workflow',
        host: 'www.iwalk.pro',
        id: 'evidence-matrix-from-sources',
      },
    );
    expect(parseRouteFromPathname('/workflows/..%2fetc/passwd')).toEqual({ kind: 'directory' });
    expect(parseRouteFromPathname('/')).toEqual({ kind: 'directory' });
  });

  it('generates strict static _headers (0 Set-Cookie, zero third-party CSP) and lean machine indexes', async () => {
    const catalog = await buildMockCatalog();

    const headers = buildHeadersFile();
    expect(headers).toContain('X-Content-Type-Options: nosniff');
    expect(headers).toContain('Referrer-Policy: no-referrer');
    expect(headers).toContain("Content-Security-Policy: default-src 'none'; script-src 'self'");
    expect(headers).not.toMatch(/unsafe-inline|unsafe-eval/i);
    expect(headers).not.toMatch(/Set-Cookie/i);
    expect(headers).toContain('/snapshots/*.md\n  Content-Type: text/markdown; charset=utf-8');

    const publicCatalog = buildPublicCatalog(catalog);
    expect(publicCatalog.workflowCount).toBe(2);
    expect('rawMarkdown' in publicCatalog.items[0]!).toBe(false);
    expect(publicCatalog.items[0]!.pipeCompatibleWith).toEqual(['decision-redteam-audit']);

    const llmsTxt = buildLlmsTxt(catalog);
    expect(llmsTxt).toContain(HUB_SITE_ORIGIN);
    expect(llmsTxt).toContain(NODE_ONE_ORIGIN);
    expect(llmsTxt).toContain(buildHubCanonicalUrl('/catalog.json'));
    expect(llmsTxt).toContain(buildHubCanonicalUrl('/join/'));
    expect(llmsTxt).toContain('/catalog.json');
    expect(llmsTxt).toContain('/join/');
    expect(llmsTxt).toContain('/workflows/www.iwalk.pro/evidence-matrix-from-sources/');
    expect(llmsTxt).toContain(catalog.items[0]!.canonicalSha256);
    expect(llmsTxt).toContain('decision-redteam-audit');
    expect(llmsTxt).toContain('bot-node offline-verify');
  });

  it('renders /join/ creator onboarding page with protocol-valid templates, 4 CLI steps and zero tracking', async () => {
    const catalog = await buildMockCatalog();
    const joinAppHtml = renderToString(
      createElement(App, { catalog, route: { kind: 'join' } }),
    );
    const joinDoc = injectPrerenderedDocument(indexTemplate, {
      appHtml: joinAppHtml,
      title: '接入你的博客 · 10 分钟极简指南 · Bot Hub',
      description: '零技术栈门槛接入 Bot Hub 创作者指南',
      canonicalPath: '/join/',
    });

    // 语义地标与导航
    expect(joinDoc).toContain('<h1 data-pagefind-meta="title">接入你的博客 · 10 分钟极简指南</h1>');
    expect(joinDoc).toContain('<main data-pagefind-body="true"');
    expect(joinDoc).toContain('<link rel="canonical" href="https://hub.goodloop.si/join/" />');
    expect(joinDoc).toContain(HUB_SITE_ORIGIN);
    expect(joinDoc).toContain(NODE_ONE_ORIGIN);
    expect(joinDoc).toContain('href="/"');
    expect(joinDoc).toContain('aria-current="page"');

    // 大白话说明、任意建站栈与 2 个静态文件
    expect(joinDoc).toContain('Hugo');
    expect(joinDoc).toContain('Hexo');
    expect(joinDoc).toContain('WordPress');
    expect(joinDoc).toContain('Docusaurus');
    expect(joinDoc).toContain('React');
    expect(joinDoc).toContain('/.well-known/bot-node.json');

    // 4 条 bot-node 本地签验命令与早期极简提交方式
    expect(joinDoc).toContain('bot-node keygen');
    expect(joinDoc).toContain('bot-node verify-pack');
    expect(joinDoc).toContain('bot-node sign');
    expect(joinDoc).toContain('bot-node offline-verify');
    expect(joinDoc).toContain('GitHub PR');
    expect(joinDoc).toContain('不挂载 24 小时自动收单后台');

    // 零外部追踪脚本与零 Cookie
    expect(joinDoc).not.toMatch(/<iframe\b/i);
    expect(joinDoc).not.toMatch(/google-analytics|googletagmanager|gtag|plausible|umami/i);
    expect(joinDoc).not.toMatch(/document\.cookie|Set-Cookie/i);
    const scriptTags = Array.from(joinDoc.matchAll(/<script\b[^>]*>/gi)).map((m) => m[0]);
    expect(scriptTags.length).toBe(1);
    expect(scriptTags[0]).not.toMatch(/https?:\/\//i);

    // 机器自证：/join/ 发布的最小模板本身 100% 通过 @bot-hub/protocol 协议校验
    const packCheck = await verifyWorkflowPack(MINIMAL_WORKFLOW_TEMPLATE);
    expect(packCheck.ok).toBe(true);
    if (!packCheck.ok) return;

    const kp = await generateEd25519KeyPair();
    const rawTemplateManifest = JSON.parse(MINIMAL_MANIFEST_TEMPLATE) as Record<string, unknown>;
    const unsignedManifest = {
      ...rawTemplateManifest,
      identity: {
        ...(rawTemplateManifest.identity as Record<string, unknown>),
        publicKey: kp.publicKey,
      },
      workflows: (rawTemplateManifest.workflows as Array<Record<string, unknown>>).map((wf) => ({
        ...wf,
        canonicalSha256: packCheck.canonicalSha256,
      })),
    };
    const signed = await signNodeManifest(
      unsignedManifest as Parameters<typeof signNodeManifest>[0],
      kp.privateKeyPkcs8,
    );
    const manifestCheck = await verifyNodeManifest(signed, {
      anchoredPublicKey: kp.publicKey,
      expectedOrigin: 'https://your-blog.example',
    });
    expect(manifestCheck.ok).toBe(true);
  });

  it('ships apps/hub-web/vercel.json with strict security headers equivalent to dist/_headers', () => {
    const vercelPath = path.resolve(testDir, '../vercel.json');
    expect(fs.existsSync(vercelPath)).toBe(true);

    const raw = fs.readFileSync(vercelPath, 'utf8');
    expect(raw).not.toMatch(/Set-Cookie/i);
    expect(raw).not.toMatch(/unsafe-inline|unsafe-eval/i);

    const parsed = JSON.parse(raw) as {
      outputDirectory?: string;
      headers: Array<{ source: string; headers: Array<{ key: string; value: string }> }>;
    };
    expect(parsed.outputDirectory).toBe('dist');

    const getHeaderMap = (source: string) => {
      const rule = parsed.headers.find((entry) => entry.source === source);
      expect(rule, `Missing vercel.json header rule for ${source}`).toBeDefined();
      return new Map(rule!.headers.map((h) => [h.key, h.value]));
    };

    const globalHeaders = getHeaderMap('/(.*)');
    expect(globalHeaders.get('X-Content-Type-Options')).toBe('nosniff');
    expect(globalHeaders.get('Referrer-Policy')).toBe('no-referrer');
    expect(globalHeaders.get('X-Frame-Options')).toBe('DENY');
    expect(globalHeaders.get('Content-Security-Policy')).toBe(STRICT_CSP);

    const snapshotHeaders = getHeaderMap('/snapshots/:host/:file');
    expect(snapshotHeaders.get('Content-Type')).toBe('text/markdown; charset=utf-8');

    const llmsHeaders = getHeaderMap('/llms.txt');
    expect(llmsHeaders.get('Content-Type')).toBe('text/plain; charset=utf-8');

    const catalogHeaders = getHeaderMap('/catalog.json');
    expect(catalogHeaders.get('Content-Type')).toBe('application/json; charset=utf-8');
  });

  it('writes complete multi-page static output (index, per-workflow detail pages, _headers, catalog, llms, snapshots)', async () => {
    const catalog = await buildMockCatalog();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'bot-hub-web-prerender-'));
    const distDir = path.join(tmpRoot, 'dist');
    const snapshotsSrc = path.join(tmpRoot, 'snapshots');

    try {
      for (const item of catalog.items) {
        const snapRel = item.snapshotPath.replace(/^\/snapshots\//, '');
        const snapFile = path.join(snapshotsSrc, snapRel);
        fs.mkdirSync(path.dirname(snapFile), { recursive: true });
        fs.writeFileSync(snapFile, item.rawMarkdown, 'utf8');
      }

      const result = prerenderSite({
        distDir,
        templateHtml: indexTemplate,
        catalog,
        snapshotsSrc,
      });

      expect(result.staticPages).toEqual(['join/index.html']);
      expect(result.detailPages).toEqual([
        'workflows/www.iwalk.pro/evidence-matrix-from-sources/index.html',
        'workflows/goodloop.si/compare-sources/index.html',
      ]);

      const emittedIndex = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');
      expect(emittedIndex).toContain('多信源证据核查与决策表生成');
      expect(emittedIndex).toContain('多份公开资料只读交叉比对');
      expect(emittedIndex).toContain('href="/join/"');
      expect(emittedIndex).toContain('<link rel="canonical" href="https://hub.goodloop.si/" />');

      const emittedJoin = fs.readFileSync(path.join(distDir, 'join/index.html'), 'utf8');
      expect(emittedJoin).toContain('接入你的博客 · 10 分钟极简指南');
      expect(emittedJoin).toContain('bot-node offline-verify');
      expect(emittedJoin).toContain('<link rel="canonical" href="https://hub.goodloop.si/join/" />');

      for (const item of catalog.items) {
        const detailFile = path.join(distDir, 'workflows', item.host, item.id, 'index.html');
        expect(fs.existsSync(detailFile)).toBe(true);
        const detailHtml = fs.readFileSync(detailFile, 'utf8');
        expect(detailHtml).toContain(`<title>${item.title} · Bot Hub</title>`);

        // 验证预渲染详情页中的正文与同步落盘的静态快照文件哈希逐字节一致
        const extracted = extractCanonicalMarkdownBlocks(detailHtml);
        expect(extracted).toHaveLength(1);
        const copiedSnap = fs.readFileSync(
          path.join(distDir, item.snapshotPath.replace(/^\//, '')),
          'utf8',
        );
        expect(extracted[0]).toBe(copiedSnap);
        expect((await hashCanonicalMarkdown(copiedSnap)).canonicalSha256).toBe(
          item.canonicalSha256,
        );
      }

      const emittedHeaders = fs.readFileSync(path.join(distDir, '_headers'), 'utf8');
      expect(emittedHeaders).toContain('X-Content-Type-Options: nosniff');
      expect(emittedHeaders).toContain('Referrer-Policy: no-referrer');
      expect(emittedHeaders).toContain('/snapshots/*.md');
      expect(emittedHeaders).not.toMatch(/Set-Cookie/i);

      const emittedCatalog = JSON.parse(
        fs.readFileSync(path.join(distDir, 'catalog.json'), 'utf8'),
      ) as { workflowCount: number; items: Array<Record<string, unknown>> };
      expect(emittedCatalog.workflowCount).toBe(2);
      expect(emittedCatalog.items.every((entry) => !('rawMarkdown' in entry))).toBe(true);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
