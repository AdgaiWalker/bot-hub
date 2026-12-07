import { matchesQueryTokens } from './catalog';
import { copyCanonicalText } from './clipboard';

function selectTextNode(codeEl: HTMLElement): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  try {
    const selection = window.getSelection();
    if (!selection) return;
    const range = document.createRange();
    range.selectNodeContents(codeEl);
    selection.removeAllRanges();
    selection.addRange(range);
  } catch {
    // Ignore selection errors in restricted environments.
  }
}

function bindDirectoryFilters(doc: Document): void {
  const searchInput = doc.getElementById('hub-search') as HTMLInputElement | null;
  const scenarioSelect = doc.getElementById('hub-scenario') as HTMLSelectElement | null;
  const fsSelect = doc.getElementById('hub-fs') as HTMLSelectElement | null;
  const listEl = doc.querySelector<HTMLElement>('[data-workflow-list]');
  if (!searchInput || !scenarioSelect || !fsSelect || !listEl) {
    return;
  }

  const items = Array.from(listEl.querySelectorAll<HTMLElement>('[data-workflow-item]'));
  const visibleCountEl = doc.querySelector<HTMLElement>('[data-visible-count]');
  const emptyFilterEl = doc.querySelector<HTMLElement>('[data-empty-filter]');
  const resetBtn = doc.querySelector<HTMLButtonElement>('[data-reset-filters]');

  let isComposing = false;

  const applyFilters = () => {
    const query = searchInput.value;
    const scenario = scenarioSelect.value;
    const fsMode = fsSelect.value;
    let visibleCount = 0;

    for (const itemEl of items) {
      const itemScenario = itemEl.dataset.scenario ?? '';
      const itemFsMode = itemEl.dataset.fsMode ?? '';
      const corpus = itemEl.dataset.searchCorpus ?? '';
      const matched =
        (scenario === 'all' || itemScenario === scenario) &&
        (fsMode === 'all' || itemFsMode === fsMode) &&
        matchesQueryTokens(corpus, query);

      itemEl.hidden = !matched;
      if (matched) visibleCount += 1;
    }

    if (visibleCountEl) {
      visibleCountEl.textContent = String(visibleCount);
    }
    if (emptyFilterEl) {
      emptyFilterEl.hidden = visibleCount > 0;
    }
  };

  searchInput.addEventListener('compositionstart', () => {
    isComposing = true;
  });
  searchInput.addEventListener('compositionend', () => {
    isComposing = false;
    applyFilters();
  });
  searchInput.addEventListener('input', () => {
    if (!isComposing) {
      applyFilters();
    }
  });
  scenarioSelect.addEventListener('change', applyFilters);
  fsSelect.addEventListener('change', applyFilters);

  resetBtn?.addEventListener('click', () => {
    searchInput.value = '';
    scenarioSelect.value = 'all';
    fsSelect.value = 'all';
    applyFilters();
    searchInput.focus();
  });
}

function bindCopyButtons(doc: Document): void {
  const markdownButtons = Array.from(
    doc.querySelectorAll<HTMLButtonElement>('[data-copy-markdown]'),
  );

  for (const button of markdownButtons) {
    let resetTimer: number | undefined;
    button.addEventListener('click', () => {
      const scope = button.closest<HTMLElement>('[data-workflow-scope]');
      if (!scope) return;
      const codeEl = scope.querySelector<HTMLElement>('[data-canonical-markdown]');
      const detailsEl = scope.querySelector<HTMLDetailsElement>('[data-raw-fallback]');
      const feedbackEl = scope.querySelector<HTMLElement>('[data-copy-feedback]');
      const labelEl = button.querySelector<HTMLElement>('[data-copy-label]');
      const canonicalText = codeEl?.textContent ?? '';
      const defaultLabel = button.dataset.defaultLabel ?? '复制可执行工作流';
      const copiedLabel = button.dataset.copiedLabel ?? '已复制校验快照';

      void copyCanonicalText(canonicalText, {
        onFallback: () => {
          if (detailsEl) {
            detailsEl.open = true;
          }
          const preEl = codeEl?.closest<HTMLElement>('pre');
          preEl?.focus();
          if (codeEl) {
            selectTextNode(codeEl);
          }
          if (feedbackEl) {
            feedbackEl.textContent = '剪贴板权限不可用，已展开原文供手动复制。';
          }
        },
      }).then((outcome) => {
        if (outcome === 'copied') {
          if (labelEl) labelEl.textContent = copiedLabel;
          if (feedbackEl) {
            feedbackEl.textContent = '已复制与 SHA-256 快照一致的原始 Markdown。';
          }
          if (resetTimer !== undefined) {
            window.clearTimeout(resetTimer);
          }
          resetTimer = window.setTimeout(() => {
            if (labelEl) labelEl.textContent = defaultLabel;
          }, 2000);
        }
      });
    });
  }

  const commandButtons = Array.from(
    doc.querySelectorAll<HTMLButtonElement>('[data-copy-command]'),
  );

  for (const button of commandButtons) {
    let resetTimer: number | undefined;
    button.addEventListener('click', () => {
      const scope = button.closest<HTMLElement>('[data-verify-scope]');
      if (!scope) return;
      const cmdEl = scope.querySelector<HTMLElement>('[data-verify-command]');
      const feedbackEl = scope.querySelector<HTMLElement>('[data-verify-feedback]');
      const labelEl = button.querySelector<HTMLElement>('[data-copy-label]');
      const commandText = cmdEl?.textContent ?? '';
      const defaultLabel = button.dataset.defaultLabel ?? '复制验签命令';
      const copiedLabel = button.dataset.copiedLabel ?? '已复制命令';
      const copiedFeedback = button.dataset.copiedFeedback ?? '已复制离线验签命令。';

      void copyCanonicalText(commandText, {
        onFallback: () => {
          const preEl = cmdEl?.closest<HTMLElement>('pre');
          if (preEl) {
            preEl.hidden = false;
            preEl.focus();
          }
          if (cmdEl) {
            selectTextNode(cmdEl);
          }
          if (feedbackEl) {
            feedbackEl.textContent = '剪贴板不可用，已选中文本供手动复制。';
          }
        },
      }).then((outcome) => {
        if (outcome === 'copied') {
          if (labelEl) labelEl.textContent = copiedLabel;
          if (feedbackEl) feedbackEl.textContent = copiedFeedback;
          if (resetTimer !== undefined) {
            window.clearTimeout(resetTimer);
          }
          resetTimer = window.setTimeout(() => {
            if (labelEl) labelEl.textContent = defaultLabel;
          }, 2000);
        }
      });
    });
  }
}

export function hydrateStaticHub(doc: Document = document): void {
  bindDirectoryFilters(doc);
  bindCopyButtons(doc);
}
