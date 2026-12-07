export interface UnicodeScanOptions {
  /** 允许 LF (0x0A) 与 TAB (0x09)；文本正文为 true，工作区路径为 false。 */
  allowLfTab?: boolean;
}

/**
 * 检测隐藏提示注入 / BiDi 欺骗 / 零宽隐写 / 非法控制字符与孤立代理项。
 * 返回首条违规可读描述；安全时返回 null。
 */
export function findForbiddenUnicode(
  text: string,
  options?: UnicodeScanOptions,
): string | null {
  const allowLfTab = options?.allowLfTab ?? true;

  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;

    // Unicode Tags block (U+E0000..U+E007F) — classic invisible prompt injection
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      return `Forbidden Unicode Tag character U+${cp.toString(16).toUpperCase()}`;
    }

    // BiDi overrides & isolates + LRM/RLM/ALM
    if (
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0x061c ||
      cp === 0x200e ||
      cp === 0x200f
    ) {
      return `Forbidden BiDi control character U+${cp.toString(16).toUpperCase()}`;
    }

    // Zero-width invisible format characters, soft hyphen, invisible math ops & stray BOM
    if (
      (cp >= 0x200b && cp <= 0x200d) ||
      cp === 0x2060 ||
      cp === 0xfeff ||
      cp === 0x00ad ||
      cp === 0x034f ||
      cp === 0x180e ||
      (cp >= 0x2061 && cp <= 0x2064)
    ) {
      return `Forbidden zero-width invisible character U+${cp.toString(16).toUpperCase()}`;
    }

    // Unicode line & paragraph separators (breaks YAML/JS line boundaries)
    if (cp === 0x2028 || cp === 0x2029) {
      return `Forbidden Unicode line separator U+${cp.toString(16).toUpperCase()}`;
    }

    // Lone UTF-16 surrogates
    if (cp >= 0xd800 && cp <= 0xdfff) {
      return `Forbidden lone UTF-16 surrogate U+${cp.toString(16).toUpperCase()}`;
    }

    // C0 / C1 control characters
    const isAllowedControl = allowLfTab && (cp === 0x0a || cp === 0x09);
    if ((cp < 0x20 && !isAllowedControl) || (cp >= 0x7f && cp <= 0x9f)) {
      return `Forbidden control character U+${cp.toString(16).toUpperCase()}`;
    }
  }

  return null;
}
