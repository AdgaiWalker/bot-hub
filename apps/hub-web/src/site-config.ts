/**
 * 聚合平台主域名与站点身份单一真相源（SSOT）。
 *
 * 域名策略约定：
 * - `https://hub.goodloop.si`：聚合平台静态索引站主域名（零迁移风险）；
 * - `https://goodloop.si`：保留为既有新手教程站与 1 号异构工作流节点，两者明确区分。
 */
export const HUB_SITE_ORIGIN = 'https://hub.goodloop.si' as const;
export const HUB_SITE_HOST = 'hub.goodloop.si' as const;
export const HUB_SITE_BRAND = 'Bot Hub' as const;
export const HUB_REPO_SLUG = 'AdgaiWalker/bot-hub' as const;
export const HUB_REPO_URL = `https://github.com/${HUB_REPO_SLUG}` as const;

export const NODE_ZERO_ORIGIN = 'https://www.iwalk.pro' as const;
export const NODE_ONE_ORIGIN = 'https://goodloop.si' as const;

export function buildHubCanonicalUrl(pathname: string): string {
  const normalized = pathname.startsWith('/') ? pathname : `/${pathname}`;
  return `${HUB_SITE_ORIGIN}${normalized}`;
}
