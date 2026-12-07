export interface CopyCanonicalOptions {
  writeText?: (value: string) => Promise<void>;
  onFallback?: () => void;
}

export type CopyOutcome = 'copied' | 'fallback';

/**
 * 逐字节原样复制 canonical 文本；严禁做 trim 或换行改写。
 * 剪贴板 API 不可用或被拒绝权限时，调用 onFallback 触发 <details> 原文展开兜底。
 */
export async function copyCanonicalText(
  text: string,
  options: CopyCanonicalOptions = {},
): Promise<CopyOutcome> {
  const writer =
    options.writeText ??
    (typeof navigator !== 'undefined' &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === 'function'
      ? (value: string) => navigator.clipboard.writeText(value)
      : undefined);

  if (!writer) {
    options.onFallback?.();
    return 'fallback';
  }

  try {
    await writer(text);
    return 'copied';
  } catch {
    options.onFallback?.();
    return 'fallback';
  }
}
