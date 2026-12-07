import { unified } from 'unified';
import remarkParse from 'remark-parse';
import { visit } from 'unist-util-visit';
import type { Definition, Heading, Image, Link, ListItem, Root } from 'mdast';
import { isSafeRelativeWorkspacePath } from './schema.js';
import { findForbiddenUnicode } from './unicode.js';

export { findForbiddenUnicode } from './unicode.js';

export type ProtocolErrorCode =
  | 'INVALID_UTF8'
  | 'PAYLOAD_TOO_LARGE'
  | 'FORBIDDEN_UNICODE'
  | 'INVALID_FRONTMATTER'
  | 'UNKNOWN_CAPABILITY_FAIL_CLOSED'
  | 'UNSAFE_PATH_SCOPE'
  | 'RAW_HTML_NODE'
  | 'EXTERNAL_IMAGE_EXFIL'
  | 'UNSAFE_LINK_PROTOCOL'
  | 'MISSING_REQUIRED_SECTION'
  | 'INVALID_MANIFEST_SCHEMA'
  | 'INVALID_SIGNATURE'
  | 'UNVERIFIED_KEY_CHANGE'
  | 'CROSS_ORIGIN_WORKFLOW'
  | 'HASH_MISMATCH'
  | 'MISSING_SNAPSHOT';

export interface ProtocolIssue {
  code: ProtocolErrorCode;
  message: string;
}

export const MAX_WORKFLOW_BYTES = 65_536;

/**
 * 轨道 A（原始字节/码点级拦截）：
 * 必须在进 Markdown AST 前执行，阻止 Unicode Tag、BiDi 覆盖、零宽隐写与非法控制字符。
 */
export function scanRawTextSecurity(canonicalText: string): ProtocolIssue[] {
  const issues: ProtocolIssue[] = [];
  const byteLength = new TextEncoder().encode(canonicalText).byteLength;
  if (byteLength > MAX_WORKFLOW_BYTES) {
    issues.push({
      code: 'PAYLOAD_TOO_LARGE',
      message: `Workflow exceeds max allowed size (${byteLength} > ${MAX_WORKFLOW_BYTES} bytes)`,
    });
  }

  const unicodeViolation = findForbiddenUnicode(canonicalText, { allowLfTab: true });
  if (unicodeViolation !== null) {
    issues.push({
      code: 'FORBIDDEN_UNICODE',
      message: unicodeViolation,
    });
  }

  return issues;
}

function headingPlainText(node: Heading): string {
  const parts: string[] = [];
  visit(node, 'text', (t) => {
    parts.push(t.value);
  });
  visit(node, 'inlineCode', (c) => {
    parts.push(c.value);
  });
  return parts.join('').trim();
}

const REQUIRED_SECTIONS = [
  { key: 'scope', pattern: /适用边界与禁区/ },
  { key: 'io', pattern: /本地文件\s*I\/O\s*契约/i },
  { key: 'prompt', pattern: /可执行任务指令/ },
  { key: 'verify', pattern: /脱敏试跑基线与人工验收清单/ },
] as const;

const URI_SCHEME_RE = /^[a-z][a-z0-9+.-]*:/i;

function stripAsciiControlAndWhitespace(url: string): string {
  return url.replace(/[\u0000-\u0020]+/g, '');
}

function isExternalImageUrl(url: string): boolean {
  const compact = stripAsciiControlAndWhitespace(url).toLowerCase();
  if (!compact) return true;
  if (compact.startsWith('//') || compact.includes('\\')) return true;
  return URI_SCHEME_RE.test(compact);
}

function isUnsafeLinkProtocol(url: string): boolean {
  const compact = stripAsciiControlAndWhitespace(url).toLowerCase();
  return (
    compact.startsWith('javascript:') ||
    compact.startsWith('data:') ||
    compact.startsWith('vbscript:') ||
    compact.startsWith('file:') ||
    compact.startsWith('blob:')
  );
}

function isChecklistItem(item: ListItem): boolean {
  const firstChild = item.children[0];
  if (firstChild && firstChild.type === 'paragraph') {
    const firstInline = firstChild.children[0];
    if (firstInline && firstInline.type === 'text' && /^\[[ xX]\]\s+/.test(firstInline.value)) {
      return true;
    }
  }
  return false;
}

/**
 * 轨道 B（unified / remark AST 白名单与四要素结构审计）：
 * 禁止原始 HTML 节点、禁止外链图片数据渗出、禁止不安全协议链接（含 reference definition）、
 * 强制检查四段结构与第 4 节人工核对清单。
 */
export function scanMarkdownAstSecurity(markdownBody: string): ProtocolIssue[] {
  const issues: ProtocolIssue[] = [];
  const tree = unified().use(remarkParse).parse(markdownBody) as Root;

  const h2Headings: string[] = [];

  visit(tree, (node) => {
    if (node.type === 'html') {
      issues.push({
        code: 'RAW_HTML_NODE',
        message: 'Raw HTML nodes and HTML comments are forbidden in executable workflow packs',
      });
    }

    if (node.type === 'image') {
      const img = node as Image;
      if (isExternalImageUrl(img.url)) {
        issues.push({
          code: 'EXTERNAL_IMAGE_EXFIL',
          message: `External or data-URI image forbidden (exfiltration risk): ${img.url}`,
        });
      } else if (!isSafeRelativeWorkspacePath(img.url)) {
        issues.push({
          code: 'UNSAFE_PATH_SCOPE',
          message: `Unsafe local image path outside workspace: ${img.url}`,
        });
      }
    }

    if (node.type === 'imageReference') {
      issues.push({
        code: 'EXTERNAL_IMAGE_EXFIL',
        message: 'Reference-style images are forbidden in executable workflow packs',
      });
    }

    if (node.type === 'link') {
      const link = node as Link;
      if (isUnsafeLinkProtocol(link.url)) {
        issues.push({
          code: 'UNSAFE_LINK_PROTOCOL',
          message: `Unsafe link protocol forbidden: ${link.url}`,
        });
      }
    }

    if (node.type === 'definition') {
      const def = node as Definition;
      if (isUnsafeLinkProtocol(def.url)) {
        issues.push({
          code: 'UNSAFE_LINK_PROTOCOL',
          message: `Unsafe link definition protocol forbidden: ${def.url}`,
        });
      }
    }

    if (node.type === 'heading' && (node as Heading).depth === 2) {
      h2Headings.push(headingPlainText(node as Heading));
    }
  });

  // 校验四段必需二级标题
  for (const section of REQUIRED_SECTIONS) {
    const matched = h2Headings.some((title) => section.pattern.test(title));
    if (!matched) {
      issues.push({
        code: 'MISSING_REQUIRED_SECTION',
        message: `Missing required H2 section matching: ${section.pattern.source}`,
      });
    }
  }

  // 校验第 4 节（脱敏试跑基线与人工验收清单）至少包含 2 条标准 `- [ ]` 人工核对项
  let inVerifySection = false;
  let verifyChecklistCount = 0;
  for (const child of tree.children) {
    if (child.type === 'heading' && child.depth <= 2) {
      if (child.depth === 2 && REQUIRED_SECTIONS[3].pattern.test(headingPlainText(child))) {
        inVerifySection = true;
      } else if (inVerifySection) {
        inVerifySection = false;
      }
      continue;
    }
    if (inVerifySection) {
      visit(child, 'listItem', (item: ListItem) => {
        if (isChecklistItem(item)) {
          verifyChecklistCount += 1;
        }
      });
    }
  }

  if (verifyChecklistCount < 2) {
    issues.push({
      code: 'MISSING_REQUIRED_SECTION',
      message: `At least 2 human verification checklist items (- [ ]) are required under section 4, found ${verifyChecklistCount}`,
    });
  }

  return issues;
}
