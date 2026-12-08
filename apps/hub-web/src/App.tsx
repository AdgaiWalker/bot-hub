import { useMemo, useState } from 'react';
import catalogData from './generated/catalog.json';
import {
  buildItemSearchCorpus,
  buildLocalHashCheckCommand,
  buildOfflineVerifyCommand,
  filterCatalogItems,
  FS_MODE_LABELS,
  MODEL_TIER_LABELS,
  SCENARIO_LABELS,
  type CatalogWorkflowItem,
  type GeneratedCatalog,
  type HubRoute,
} from './catalog';
import { copyCanonicalText } from './clipboard';
import {
  JOIN_ALL_COMMANDS,
  JOIN_CLI_STEPS,
  MINIMAL_MANIFEST_TEMPLATE,
  MINIMAL_WORKFLOW_TEMPLATE,
} from './join-guide';
import {
  HUB_REPO_SLUG,
  HUB_REPO_URL,
  HUB_SITE_HOST,
  HUB_SITE_ORIGIN,
  NODE_ONE_ORIGIN,
} from './site-config';

export interface AppProps {
  catalog?: GeneratedCatalog;
  route?: HubRoute;
}

function ShieldIcon() {
  return (
    <svg
      className="hub-icon"
      width="14"
      height="14"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  );
}

function CopyIcon() {
  return (
    <svg
      className="hub-icon"
      width="14"
      height="14"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect width="14" height="14" x="8" y="8" rx="2" ry="2" />
      <path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg
      className="hub-icon"
      width="14"
      height="14"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M20 6 9 17l-5-5" />
    </svg>
  );
}

function ExternalLinkIcon() {
  return (
    <svg
      className="hub-icon"
      width="13"
      height="13"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M15 3h6v6" />
      <path d="M10 14 21 3" />
      <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
    </svg>
  );
}

function PipeDownstreamLinks({
  slugs,
  itemsById,
}: {
  slugs: string[];
  itemsById: ReadonlyMap<string, CatalogWorkflowItem>;
}) {
  if (slugs.length === 0) {
    return <span className="hub-muted">独立终点（无下游串联声明）</span>;
  }

  return (
    <span className="hub-inline-list">
      {slugs.map((slug, idx) => {
        const target = itemsById.get(slug);
        return (
          <span key={slug}>
            {idx > 0 ? ' · ' : ''}
            {target ? (
              <a href={target.detailPath}>
                <code>{slug}</code>
              </a>
            ) : (
              <code>{slug}</code>
            )}
          </span>
        );
      })}
    </span>
  );
}

function PrimaryNav({ current }: { current: 'directory' | 'workflow' | 'join' }) {
  return (
    <nav aria-label="主导航">
      <ul className="hub-nav">
        <li>
          <a href="/join/" aria-current={current === 'join' ? 'page' : undefined}>
            接入你的博客
          </a>
        </li>
        <li>
          <a href="/llms.txt">llms.txt</a>
        </li>
        <li>
          <a href="/catalog.json">catalog.json</a>
        </li>
      </ul>
    </nav>
  );
}

function DirectoryView({ catalog }: { catalog: GeneratedCatalog }) {
  const [query, setQuery] = useState('');
  const [scenario, setScenario] = useState('all');
  const [fsMode, setFsMode] = useState('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [fallbackKeys, setFallbackKeys] = useState<Record<string, boolean>>({});
  const [feedbackByKey, setFeedbackByKey] = useState<Record<string, string>>({});

  const items = catalog.items;
  const itemsById = useMemo(() => {
    const map = new Map<string, CatalogWorkflowItem>();
    for (const item of items) {
      if (!map.has(item.id)) {
        map.set(item.id, item);
      }
    }
    return map;
  }, [items]);

  const filtered = useMemo(
    () => filterCatalogItems(items, { query, scenario, fsMode }),
    [items, query, scenario, fsMode],
  );

  async function handleCopyMarkdown(item: CatalogWorkflowItem) {
    const key = `${item.host}/${item.id}`;
    const outcome = await copyCanonicalText(item.rawMarkdown, {
      onFallback: () => {
        setFallbackKeys((prev) => ({ ...prev, [key]: true }));
        setFeedbackByKey((prev) => ({
          ...prev,
          [key]: '剪贴板权限不可用，已展开原文供手动复制。',
        }));
      },
    });
    if (outcome === 'copied') {
      setCopiedKey(key);
      setFeedbackByKey((prev) => ({
        ...prev,
        [key]: '已复制与 SHA-256 快照一致的原始 Markdown。',
      }));
      if (typeof window !== 'undefined') {
        window.setTimeout(() => {
          setCopiedKey((current) => (current === key ? null : current));
        }, 2000);
      }
    }
  }

  async function handleCopyCommand(item: CatalogWorkflowItem) {
    const cmdKey = `cmd:${item.host}/${item.id}`;
    const cmd = buildOfflineVerifyCommand(item);
    const outcome = await copyCanonicalText(cmd, {
      onFallback: () => {
        setFeedbackByKey((prev) => ({
          ...prev,
          [cmdKey]: '剪贴板不可用，请手动复制上方验签命令。',
        }));
      },
    });
    if (outcome === 'copied') {
      setCopiedKey(cmdKey);
      setFeedbackByKey((prev) => ({
        ...prev,
        [cmdKey]: '已复制离线验签命令。',
      }));
      if (typeof window !== 'undefined') {
        window.setTimeout(() => {
          setCopiedKey((current) => (current === cmdKey ? null : current));
        }, 2000);
      }
    }
  }

  return (
    <div className="hub-shell">
      <header className="hub-header">
        <div>
          <h1>Bot Hub · 去中心化个人 Bot 工作流索引</h1>
          <p className="hub-meta hub-nums">
            <span>{`主站：${HUB_SITE_HOST}`}</span>
            <span>免登录 · 0 Cookie · 0 第三方追踪</span>
            <span>{`已收录 ${catalog.nodeCount} 个独立主权站`}</span>
            <span>{`${catalog.workflowCount} 份经哈希锁定的工作流`}</span>
          </p>
        </div>
        <PrimaryNav current="directory" />
      </header>

      <main data-pagefind-body>
        <search aria-label="筛选工作流">
          <div className="hub-filter-bar">
            <div className="hub-field hub-field-grow">
              <label htmlFor="hub-search">关键词</label>
              <input
                id="hub-search"
                type="search"
                placeholder="搜索标题、域名、权限或管道下游"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="hub-field">
              <label htmlFor="hub-scenario">场景</label>
              <select
                id="hub-scenario"
                value={scenario}
                onChange={(e) => setScenario(e.target.value)}
              >
                {Object.entries(SCENARIO_LABELS).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
            <div className="hub-field">
              <label htmlFor="hub-fs">本地权限</label>
              <select id="hub-fs" value={fsMode} onChange={(e) => setFsMode(e.target.value)}>
                {Object.entries(FS_MODE_LABELS).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
          </div>
          {items.length > 0 ? (
            <p className="hub-result-meta hub-nums" aria-live="polite">
              当前显示 <strong data-visible-count="true">{filtered.length}</strong> /{' '}
              {items.length} 份已核验工作流
            </p>
          ) : null}
        </search>

        {items.length === 0 ? (
          <section className="hub-empty" aria-label="空目录提示">
            <h2>账本尚无已收录节点</h2>
            <p>
              当前 <code>registry/nodes/</code> 处于初始化空态。接入 0 号主权节点 <code>iwalk.pro</code> 与 1 号异构节点 <code>goodloop.si</code> 后将自动生成静态索引与独立详情页。
            </p>
          </section>
        ) : (
          <>
            <ul className="hub-list" data-workflow-list="true">
              {filtered.map((item) => {
                const key = `${item.host}/${item.id}`;
                const cmdKey = `cmd:${key}`;
                const isCopied = copiedKey === key;
                const isCmdCopied = copiedKey === cmdKey;
                const offlineCmd = buildOfflineVerifyCommand(item);
                const hashCmd = buildLocalHashCheckCommand(item);
                return (
                  <li
                    key={key}
                    className="hub-item"
                    data-workflow-item="true"
                    data-workflow-scope="true"
                    data-scenario={item.scenario}
                    data-fs-mode={item.fsMode}
                    data-search-corpus={buildItemSearchCorpus(item)}
                  >
                    <article>
                      <div className="hub-item-head">
                        <h2>
                          <a href={item.detailPath}>{item.title}</a>
                        </h2>
                        <span className="hub-item-tag hub-nums">
                          {`v${item.version} · ${SCENARIO_LABELS[item.scenario] ?? item.scenario}`}
                        </span>
                      </div>

                      <p className="hub-summary">{item.summary}</p>

                      <dl className="hub-facts">
                        <div className="hub-fact-row">
                          <dt>主权来源与公钥</dt>
                          <dd>
                            <span className="hub-inline-icon">
                              <ShieldIcon />
                              <span>{`${item.host}（${item.authorName}）`}</span>
                            </span>
                            <span className="hub-sep" aria-hidden="true">
                              ·
                            </span>
                            <span>
                              Ed25519 指纹：
                              <code title={item.publicKey}>{item.publicKeyFingerprint}</code>
                              <span className="hub-muted">{` (${item.keyId})`}</span>
                            </span>
                          </dd>
                        </div>

                        <div className="hub-fact-row">
                          <dt>本地权限边界</dt>
                          <dd>
                            <code>{item.fsMode}</code>
                            <span className="hub-sep" aria-hidden="true">
                              ·
                            </span>
                            <code>{`network: ${item.network}`}</code>
                            <span className="hub-sep" aria-hidden="true">
                              ·
                            </span>
                            <code>{`shell: ${item.shell ? 'true' : 'false'}`}</code>
                            <span className="hub-sep" aria-hidden="true">
                              ·
                            </span>
                            <span>
                              {`模型下限：${MODEL_TIER_LABELS[item.minModelTier] ?? item.minModelTier}`}
                            </span>
                          </dd>
                        </div>

                        <div className="hub-fact-row">
                          <dt>SHA-256 哈希</dt>
                          <dd>
                            <code className="hub-hash hub-nums">{item.canonicalSha256}</code>
                          </dd>
                        </div>

                        <div className="hub-fact-row">
                          <dt>Unix 管道下游</dt>
                          <dd>
                            <PipeDownstreamLinks
                              slugs={item.pipeCompatibleWith}
                              itemsById={itemsById}
                            />
                          </dd>
                        </div>
                      </dl>

                      <div className="hub-actions">
                        <button
                          type="button"
                          className="hub-btn hub-btn-primary"
                          data-copy-markdown="true"
                          data-default-label="复制可执行工作流"
                          data-copied-label="已复制校验快照"
                          onClick={() => void handleCopyMarkdown(item)}
                        >
                          {isCopied ? <CheckIcon /> : <CopyIcon />}
                          <span data-copy-label="true">
                            {isCopied ? '已复制校验快照' : '复制可执行工作流'}
                          </span>
                        </button>
                        <a className="hub-action-link" href={item.detailPath}>
                          详情与 I/O 契约
                        </a>
                        <a className="hub-action-link" href={item.snapshotPath}>
                          只读快照 (.md)
                        </a>
                        <a
                          className="hub-action-link"
                          href={item.pageUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          原独立站 <ExternalLinkIcon />
                        </a>
                        <span
                          className="hub-feedback"
                          data-copy-feedback="true"
                          role="status"
                          aria-live="polite"
                        >
                          {feedbackByKey[key] ?? ''}
                        </span>
                      </div>

                      <div className="hub-disclosures" data-pagefind-ignore>
                        <details
                          className="hub-disclosure"
                          data-verify-details="true"
                          data-verify-scope="true"
                        >
                          <summary>离线验签命令与完整 Ed25519 公钥</summary>
                          <div className="hub-disclosure-body">
                            <p className="hub-kv-line">
                              <span>完整 Ed25519 公钥 (Base64url)：</span>
                              <code className="hub-hash">{item.publicKey}</code>
                            </p>
                            <pre
                              className="hub-pre"
                              role="region"
                              aria-label={`${item.title} 离线验签命令`}
                              tabIndex={0}
                            >
                              <code data-verify-command="true">{offlineCmd}</code>
                            </pre>
                            <p className="hub-kv-line">
                              <span>单文件哈希核对：</span>
                              <code className="hub-hash">{hashCmd}</code>
                            </p>
                            <div className="hub-inline-actions">
                              <button
                                type="button"
                                className="hub-btn hub-btn-subtle"
                                data-copy-command="true"
                                data-default-label="复制验签命令"
                                data-copied-label="已复制命令"
                                onClick={() => void handleCopyCommand(item)}
                              >
                                <span data-copy-label="true">
                                  {isCmdCopied ? '已复制命令' : '复制验签命令'}
                                </span>
                              </button>
                              <span
                                className="hub-feedback"
                                data-verify-feedback="true"
                                role="status"
                                aria-live="polite"
                              >
                                {feedbackByKey[cmdKey] ?? ''}
                              </span>
                            </div>
                          </div>
                        </details>

                        <details
                          className="hub-disclosure"
                          data-raw-fallback="true"
                          open={fallbackKeys[key] || undefined}
                        >
                          <summary>展开原文（剪贴板不可用时手动复制）</summary>
                          <pre
                            className="hub-pre"
                            role="region"
                            aria-label={`${item.title} 原始 Markdown`}
                            tabIndex={0}
                          ><code data-canonical-markdown="true">{item.rawMarkdown}</code></pre>
                        </details>
                      </div>
                    </article>
                  </li>
                );
              })}
            </ul>

            <section
              className="hub-empty"
              data-empty-filter="true"
              aria-label="筛选无结果"
              hidden={filtered.length > 0}
            >
              <h2>没有匹配当前条件的工作流</h2>
              <p>可以清空关键词或切换权限/场景筛选条件重新查看。</p>
              <button
                type="button"
                className="hub-btn hub-btn-subtle"
                data-reset-filters="true"
                onClick={() => {
                  setQuery('');
                  setScenario('all');
                  setFsMode('all');
                }}
              >
                重置筛选条件
              </button>
            </section>
          </>
        )}
      </main>

      <footer className="hub-footer">
        <p>
          {`本平台（${HUB_SITE_ORIGIN}）为纯静态主权索引站，与既有新手教程站暨 1 号异构节点（${NODE_ONE_ORIGIN}）独立区分：所有公开快照与 Ed25519 公钥存放于 Git 账本，可离线验签并在用户本机运行。`}
        </p>
      </footer>
    </div>
  );
}

function WorkflowDetailView({
  catalog,
  host,
  id,
}: {
  catalog: GeneratedCatalog;
  host: string;
  id: string;
}) {
  const [copied, setCopied] = useState(false);
  const [cmdCopied, setCmdCopied] = useState(false);
  const [fallbackOpen, setFallbackOpen] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [cmdFeedback, setCmdFeedback] = useState('');

  const item = catalog.items.find((entry) => entry.host === host && entry.id === id);
  const itemsById = useMemo(() => {
    const map = new Map<string, CatalogWorkflowItem>();
    for (const entry of catalog.items) {
      if (!map.has(entry.id)) {
        map.set(entry.id, entry);
      }
    }
    return map;
  }, [catalog.items]);

  if (!item) {
    return (
      <div className="hub-shell">
        <header className="hub-header">
          <nav aria-label="面包屑">
            <a href="/">返回工作流目录</a>
          </nav>
        </header>
        <main>
          <section className="hub-empty">
            <h1>未找到对应工作流</h1>
            <p>
              账本中不存在 <code>{host}/{id}</code>，请返回目录页重新浏览。
            </p>
          </section>
        </main>
      </div>
    );
  }

  const offlineCmd = buildOfflineVerifyCommand(item);
  const hashCmd = buildLocalHashCheckCommand(item);

  async function handleCopyMarkdown() {
    if (!item) return;
    const outcome = await copyCanonicalText(item.rawMarkdown, {
      onFallback: () => {
        setFallbackOpen(true);
        setFeedback('剪贴板权限不可用，已展开原文供手动复制。');
      },
    });
    if (outcome === 'copied') {
      setCopied(true);
      setFeedback('已复制与 SHA-256 快照一致的原始 Markdown。');
      if (typeof window !== 'undefined') {
        window.setTimeout(() => setCopied(false), 2000);
      }
    }
  }

  async function handleCopyCommand() {
    const outcome = await copyCanonicalText(offlineCmd, {
      onFallback: () => {
        setCmdFeedback('剪贴板不可用，请手动复制上方验签命令。');
      },
    });
    if (outcome === 'copied') {
      setCmdCopied(true);
      setCmdFeedback('已复制离线验签命令。');
      if (typeof window !== 'undefined') {
        window.setTimeout(() => setCmdCopied(false), 2000);
      }
    }
  }

  return (
    <div className="hub-shell">
      <header className="hub-header">
        <nav aria-label="面包屑">
          <a href="/">← 返回工作流目录</a>
        </nav>
        <PrimaryNav current="workflow" />
      </header>

      <main data-pagefind-body data-workflow-detail="true" data-workflow-scope="true">
        <article className="hub-detail">
          <div className="hub-detail-head">
            <p className="hub-meta hub-nums">
              <span data-pagefind-filter={`场景:${SCENARIO_LABELS[item.scenario] ?? item.scenario}`}>
                {SCENARIO_LABELS[item.scenario] ?? item.scenario}
              </span>
              <span data-pagefind-filter={`权限:${item.fsMode}`}>{item.fsMode}</span>
              <span data-pagefind-filter={`网络:network:${item.network}`}>
                {`network: ${item.network}`}
              </span>
              <span>{`v${item.version}`}</span>
              <span>{`更新于 ${item.updatedAt}`}</span>
            </p>
            <h1 data-pagefind-meta="title">{item.title}</h1>
            <p className="hub-summary">{item.summary}</p>
          </div>

          <div className="hub-actions">
            <button
              type="button"
              className="hub-btn hub-btn-primary"
              data-copy-markdown="true"
              data-default-label="复制可执行工作流"
              data-copied-label="已复制校验快照"
              onClick={() => void handleCopyMarkdown()}
            >
              {copied ? <CheckIcon /> : <CopyIcon />}
              <span data-copy-label="true">
                {copied ? '已复制校验快照' : '复制可执行工作流'}
              </span>
            </button>
            <a className="hub-action-link" href={item.snapshotPath}>
              只读哈希快照 (.md)
            </a>
            <a
              className="hub-action-link"
              href={item.pageUrl}
              target="_blank"
              rel="noopener noreferrer"
            >
              原独立站教程 <ExternalLinkIcon />
            </a>
            <span
              className="hub-feedback"
              data-copy-feedback="true"
              role="status"
              aria-live="polite"
            >
              {feedback}
            </span>
          </div>

          <section className="hub-section" aria-labelledby="sec-trust">
            <h2 id="sec-trust">主权身份与完整性核验</h2>
            <dl className="hub-facts">
              <div className="hub-fact-row">
                <dt>创作者与主权源</dt>
                <dd>
                  <span className="hub-inline-icon">
                    <ShieldIcon /> {item.authorName} · <code>{item.origin}</code>
                  </span>
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>Ed25519 公钥指纹</dt>
                <dd>
                  <code>{item.publicKeyFingerprint}</code>
                  <span className="hub-muted">（keyId: {item.keyId}）</span>
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>完整 Ed25519 公钥</dt>
                <dd>
                  <code className="hub-hash">{item.publicKey}</code>
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>SHA-256 规范哈希</dt>
                <dd>
                  <code className="hub-hash hub-nums">{item.canonicalSha256}</code>
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>同源原始地址</dt>
                <dd>
                  <a href={item.rawUrl} target="_blank" rel="noopener noreferrer">
                    <code>{item.rawUrl}</code>
                  </a>
                </dd>
              </div>
            </dl>
          </section>

          <section className="hub-section" aria-labelledby="sec-cap">
            <h2 id="sec-cap">本地权限边界</h2>
            <dl className="hub-facts">
              <div className="hub-fact-row">
                <dt>文件系统模式</dt>
                <dd>
                  <code>{item.fsMode}</code>
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>网络策略</dt>
                <dd>
                  <code>{`network: ${item.network}`}</code>
                  {item.allowedDomains.length > 0 ? (
                    <span>{`（白名单：${item.allowedDomains.join(', ')}）`}</span>
                  ) : null}
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>Shell 执行</dt>
                <dd>
                  <code>{`shell: ${item.shell ? 'true' : 'false'}`}</code>
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>读取范围</dt>
                <dd>
                  {item.readGlobs.length > 0
                    ? item.readGlobs.map((glob, idx) => (
                        <span key={glob}>
                          {idx > 0 ? ' · ' : ''}
                          <code>{glob}</code>
                        </span>
                      ))
                    : '未声明'}
                </dd>
              </div>
              {item.writeDir ? (
                <div className="hub-fact-row">
                  <dt>写入目录</dt>
                  <dd>
                    <code>{item.writeDir}</code>
                  </dd>
                </div>
              ) : null}
              <div className="hub-fact-row">
                <dt>隔离与停机策略</dt>
                <dd>
                  <code>{`cleanSessionRequired: ${String(item.cleanSessionRequired)}`}</code>
                  <span className="hub-sep" aria-hidden="true">
                    ·
                  </span>
                  <code>{`immutableInputs: ${String(item.immutableInputs)}`}</code>
                  <span className="hub-sep" aria-hidden="true">
                    ·
                  </span>
                  <code>{`onMissingInput: ${item.onMissingInput}`}</code>
                </dd>
              </div>
            </dl>
          </section>

          <section className="hub-section" aria-labelledby="sec-io">
            <h2 id="sec-io">Unix 管道 I/O 契约</h2>
            <dl className="hub-facts">
              <div className="hub-fact-row">
                <dt>兼容下游模块</dt>
                <dd>
                  <PipeDownstreamLinks slugs={item.pipeCompatibleWith} itemsById={itemsById} />
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>输入文件契约</dt>
                <dd>
                  <ul className="hub-io-list">
                    {item.inputs.map((input) => (
                      <li key={input.name}>
                        <strong>{input.name}</strong>：<code>{input.path}</code>（{input.format}
                        {input.required ? '，必需' : '，可选'}
                        {input.minFiles ? `，至少 ${input.minFiles} 份` : ''}）— {input.description}
                      </li>
                    ))}
                  </ul>
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>输出产物契约</dt>
                <dd>
                  <ul className="hub-io-list">
                    {item.outputs.map((output) => (
                      <li key={output.name}>
                        <strong>{output.name}</strong>：<code>{output.path}</code>（{output.format}
                        ）— {output.schemaHint}
                      </li>
                    ))}
                  </ul>
                </dd>
              </div>
            </dl>
          </section>

          <section className="hub-section" aria-labelledby="sec-verify" data-verify-scope="true">
            <h2 id="sec-verify">离线验签命令示例</h2>
            <pre
              className="hub-pre"
              role="region"
              aria-label={`${item.title} 离线验签命令`}
              tabIndex={0}
            >
              <code data-verify-command="true">{offlineCmd}</code>
            </pre>
            <p className="hub-kv-line">
              <span>单文件 SHA-256 核对：</span>
              <code className="hub-hash">{hashCmd}</code>
            </p>
            <div className="hub-inline-actions">
              <button
                type="button"
                className="hub-btn hub-btn-subtle"
                data-copy-command="true"
                data-default-label="复制验签命令"
                data-copied-label="已复制命令"
                onClick={() => void handleCopyCommand()}
              >
                <span data-copy-label="true">{cmdCopied ? '已复制命令' : '复制验签命令'}</span>
              </button>
              <span
                className="hub-feedback"
                data-verify-feedback="true"
                role="status"
                aria-live="polite"
              >
                {cmdFeedback}
              </span>
            </div>
          </section>

          <section className="hub-section" aria-labelledby="sec-raw">
            <h2 id="sec-raw">原始规范化工作流全文</h2>
            <details
              className="hub-disclosure"
              data-raw-fallback="true"
              open={fallbackOpen || undefined}
            >
              <summary>展开原文（剪贴板不可用时手动复制）</summary>
              <pre
                className="hub-pre"
                role="region"
                aria-label={`${item.title} 原始 Markdown`}
                tabIndex={0}
              ><code data-canonical-markdown="true">{item.rawMarkdown}</code></pre>
            </details>
          </section>
        </article>
      </main>

      <footer className="hub-footer">
        <p>
          {`离线逃生保障：即使 ${HUB_SITE_HOST} 索引站永久下线，凭本页 Ed25519 公钥与 Git 账本快照仍可独立验签运行。`}
        </p>
      </footer>
    </div>
  );
}

function JoinGuideView() {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [feedbackById, setFeedbackById] = useState<Record<string, string>>({});

  async function handleCopyBlock(id: string, text: string, okMessage: string) {
    const outcome = await copyCanonicalText(text, {
      onFallback: () => {
        setFeedbackById((prev) => ({
          ...prev,
          [id]: '剪贴板不可用，请直接选中下方文本手动复制。',
        }));
      },
    });
    if (outcome === 'copied') {
      setCopiedId(id);
      setFeedbackById((prev) => ({ ...prev, [id]: okMessage }));
      if (typeof window !== 'undefined') {
        window.setTimeout(() => {
          setCopiedId((current) => (current === id ? null : current));
        }, 2000);
      }
    }
  }

  return (
    <div className="hub-shell">
      <header className="hub-header">
        <nav aria-label="面包屑">
          <a href="/">← 返回工作流目录</a>
        </nav>
        <PrimaryNav current="join" />
      </header>

      <main data-pagefind-body>
        <article className="hub-detail">
          <div className="hub-detail-head">
            <p className="hub-meta">
              <span>{`聚合主站：${HUB_SITE_HOST}`}</span>
              <span>零技术栈门槛</span>
              <span>只需 2 个静态文件</span>
              <span>私钥永不离机</span>
              <span>免注册 · 0 Cookie</span>
            </p>
            <h1 data-pagefind-meta="title">接入你的博客 · 10 分钟极简指南</h1>
            <p className="hub-summary">
              {`无论你的个人站使用 Hugo、Hexo、WordPress、Docusaurus、React 还是纯手写静态 HTML，都不需要改后端、装插件或注册平台账号。只要在你可控的 HTTPS 域名下放好 2 个静态文件并用本地私钥签个名，就能作为独立主权节点接入 ${HUB_SITE_ORIGIN}（聚合索引主站；既有新手教程站 ${NODE_ONE_ORIGIN} 保持独立并作为 1 号异构节点）。`}
            </p>
          </div>

          <section className="hub-section" aria-labelledby="join-two-files">
            <h2 id="join-two-files">只需要准备 2 个静态文件</h2>
            <dl className="hub-facts">
              <div className="hub-fact-row">
                <dt>文件 1：工作流正文</dt>
                <dd>
                  放在任意同源 HTTPS 路径（例如 <code>/workflows/my-first-workflow.md</code>），包含 Frontmatter 权限声明与 4 节固定正文结构（适用边界、I/O 契约、可执行指令、人工验收清单）。
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>文件 2：节点清单</dt>
                <dd>
                  固定放在域名根目录 <code>/.well-known/bot-node.json</code>，声明站点 <code>origin</code>、作者信息、Ed25519 公钥、工作流列表及其 <code>canonicalSha256</code>，最后由你的本地私钥签发 <code>signature</code>。
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>安全与同源底线</dt>
                <dd>
                  所有 <code>pageUrl</code> 与 <code>rawUrl</code> 必须与顶层 <code>origin</code> 严格同源；Ed25519 私钥仅保存在你个人电脑（建议权限 <code>chmod 600</code>），严禁提交进 Git 或托管平台环境变量。
                </dd>
              </div>
            </dl>
          </section>

          <section className="hub-section" aria-labelledby="join-workflow-tpl" data-verify-scope="true">
            <h2 id="join-workflow-tpl">模板 1：最小四要素工作流 (.md)</h2>
            <p className="hub-note">
              将下面模板保存为 <code>workflows/my-first-workflow.md</code>（示例采用最保守的 <code>read-only</code> 与 <code>network: none</code> 权限，已通过协议双轨安检校验）：
            </p>
            <pre
              className="hub-pre"
              role="region"
              aria-label="最小四要素工作流 Markdown 模板"
              tabIndex={0}
            ><code data-verify-command="true">{MINIMAL_WORKFLOW_TEMPLATE}</code></pre>
            <div className="hub-inline-actions">
              <button
                type="button"
                className="hub-btn hub-btn-primary"
                data-copy-command="true"
                data-default-label="复制工作流模板"
                data-copied-label="已复制工作流模板"
                data-copied-feedback="已复制最小四要素工作流模板。"
                onClick={() =>
                  void handleCopyBlock(
                    'workflow-tpl',
                    MINIMAL_WORKFLOW_TEMPLATE,
                    '已复制最小四要素工作流模板。',
                  )
                }
              >
                {copiedId === 'workflow-tpl' ? <CheckIcon /> : <CopyIcon />}
                <span data-copy-label="true">
                  {copiedId === 'workflow-tpl' ? '已复制工作流模板' : '复制工作流模板'}
                </span>
              </button>
              <span
                className="hub-feedback"
                data-verify-feedback="true"
                role="status"
                aria-live="polite"
              >
                {feedbackById['workflow-tpl'] ?? ''}
              </span>
            </div>
          </section>

          <section className="hub-section" aria-labelledby="join-manifest-tpl" data-verify-scope="true">
            <h2 id="join-manifest-tpl">模板 2：最小节点发现清单 (/.well-known/bot-node.json)</h2>
            <p className="hub-note">
              先按模板填写域名、公钥与 <code>verify-pack</code> 算出的 <code>canonicalSha256</code>，再运行下方的 <code>bot-node sign</code> 自动写入 <code>signature</code>：
            </p>
            <pre
              className="hub-pre"
              role="region"
              aria-label="最小 bot-node.json 节点清单模板"
              tabIndex={0}
            ><code data-verify-command="true">{MINIMAL_MANIFEST_TEMPLATE}</code></pre>
            <div className="hub-inline-actions">
              <button
                type="button"
                className="hub-btn hub-btn-subtle"
                data-copy-command="true"
                data-default-label="复制清单模板"
                data-copied-label="已复制清单模板"
                data-copied-feedback="已复制 bot-node.json 清单模板。"
                onClick={() =>
                  void handleCopyBlock(
                    'manifest-tpl',
                    MINIMAL_MANIFEST_TEMPLATE,
                    '已复制 bot-node.json 清单模板。',
                  )
                }
              >
                <span data-copy-label="true">
                  {copiedId === 'manifest-tpl' ? '已复制清单模板' : '复制清单模板'}
                </span>
              </button>
              <span
                className="hub-feedback"
                data-verify-feedback="true"
                role="status"
                aria-live="polite"
              >
                {feedbackById['manifest-tpl'] ?? ''}
              </span>
            </div>
          </section>

          <section className="hub-section" aria-labelledby="join-cli">
            <h2 id="join-cli">4 条本地签验命令（bot-node CLI）</h2>
            <p className="hub-note">
              全部签验均在你的本机离线完成（零外部网络依赖）：
            </p>
            <ol className="hub-steps">
              {JOIN_CLI_STEPS.map((step) => (
                <li key={step.id} className="hub-step" data-verify-scope="true">
                  <p className="hub-step-title">{step.label}</p>
                  <p className="hub-note">{step.note}</p>
                  <pre
                    className="hub-pre"
                    role="region"
                    aria-label={step.label}
                    tabIndex={0}
                  ><code data-verify-command="true">{step.command}</code></pre>
                  <div className="hub-inline-actions">
                    <button
                      type="button"
                      className="hub-btn hub-btn-subtle"
                      data-copy-command="true"
                      data-default-label="复制命令"
                      data-copied-label="已复制命令"
                      data-copied-feedback={`已复制 ${step.id} 命令。`}
                      onClick={() =>
                        void handleCopyBlock(step.id, step.command, `已复制 ${step.id} 命令。`)
                      }
                    >
                      <span data-copy-label="true">
                        {copiedId === step.id ? '已复制命令' : '复制命令'}
                      </span>
                    </button>
                    <span
                      className="hub-feedback"
                      data-verify-feedback="true"
                      role="status"
                      aria-live="polite"
                    >
                      {feedbackById[step.id] ?? ''}
                    </span>
                  </div>
                </li>
              ))}
            </ol>
            <div className="hub-inline-actions" data-verify-scope="true">
              <pre hidden><code data-verify-command="true">{JOIN_ALL_COMMANDS}</code></pre>
              <button
                type="button"
                className="hub-btn hub-btn-subtle"
                data-copy-command="true"
                data-default-label="一次复制全部 4 条命令"
                data-copied-label="已复制全部 4 条命令"
                data-copied-feedback="已复制 4 条本地签验命令。"
                onClick={() =>
                  void handleCopyBlock('all-cmds', JOIN_ALL_COMMANDS, '已复制 4 条本地签验命令。')
                }
              >
                <span data-copy-label="true">
                  {copiedId === 'all-cmds' ? '已复制全部 4 条命令' : '一次复制全部 4 条命令'}
                </span>
              </button>
              <span
                className="hub-feedback"
                data-verify-feedback="true"
                role="status"
                aria-live="polite"
              >
                {feedbackById['all-cmds'] ?? ''}
              </span>
            </div>
          </section>

          <section className="hub-section" aria-labelledby="join-submit">
            <h2 id="join-submit">如何提交收录（首批种子独立站）</h2>
            <p className="hub-note">
              为坚持早期零运维、零中心化账号与最低攻击面原则，本平台当前<strong>不挂载 24 小时自动收单后台或在线表单</strong>，首批种子独立站通过以下两种极简方式入库：
            </p>
            <dl className="hub-facts">
              <div className="hub-fact-row">
                <dt>方式 A：GitHub PR</dt>
                <dd>
                  向{' '}
                  <a href={HUB_REPO_URL} target="_blank" rel="noopener noreferrer">
                    <code>{HUB_REPO_SLUG}</code>
                  </a>{' '}
                  公开账本仓库提 Pull Request（或 Issue），写明你的独立站 <code>origin</code>、
                  <code>/.well-known/bot-node.json</code> 链接与 Ed25519 公钥指纹。
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>方式 B：发给站主审核</dt>
                <dd>
                  {`直接把你的域名（如 https://your-blog.example）和公钥指纹发给站主；站主在隔离沙盒完成验签、双轨安检与蜜罐复核后合入 registry/，${HUB_SITE_HOST} 静态站重新构建即刻上线。`}
                </dd>
              </div>
              <div className="hub-fact-row">
                <dt>静态响应头提示</dt>
                <dd>
                  在 Vercel（<code>vercel.json</code>）或 Cloudflare Pages（<code>_headers</code>）为 <code>/.well-known/bot-node.json</code> 配 <code>Content-Type: application/json; charset=utf-8</code>，为 <code>/workflows/*.md</code> 配 <code>Content-Type: text/markdown; charset=utf-8</code> 即可。
                </dd>
              </div>
            </dl>
          </section>
        </article>
      </main>

      <footer className="hub-footer">
        <p>
          主权归创作者所有：即使将来离开本索引站，你的工作流与 Ed25519 公钥仍完全保存在你自己的域名与公开 Git 账本中。
        </p>
      </footer>
    </div>
  );
}

export function App({ catalog, route }: AppProps) {
  const resolvedCatalog = catalog ?? (catalogData as GeneratedCatalog);
  const resolvedRoute = route ?? { kind: 'directory' };

  if (resolvedRoute.kind === 'join') {
    return <JoinGuideView />;
  }

  if (resolvedRoute.kind === 'workflow') {
    return (
      <WorkflowDetailView
        catalog={resolvedCatalog}
        host={resolvedRoute.host}
        id={resolvedRoute.id}
      />
    );
  }

  return <DirectoryView catalog={resolvedCatalog} />;
}
