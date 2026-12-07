---
packSpec: "0.1"
id: "evidence-matrix-from-sources"
version: "1.0.0"
title: "多信源证据核查与决策表生成"
scenario: "decision-audit"
summary: "读取本地原始材料与 résumé 摘要目录，按硬条件生成可回原文定位的对照决策表，缺失材料时诚实停机。"
minModelTier: "flash"
cleanSessionRequired: true
capabilities:
  fsMode: "read-only"
  readGlobs:
    - "./inputs/criteria.md"
    - "./inputs/sources/*.md"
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
      description: "待做决定与硬条件清单"
    - name: "sources"
      path: "./inputs/sources/*.md"
      format: "markdown"
      required: true
      minFiles: 2
      description: "原始公开或本地摘录资料"
  outputs:
    - name: "evidence-matrix"
      path: "./outputs/decisions/evidence-matrix.md"
      format: "markdown"
      schemaHint: "硬条件对照表、原文锚点引用与证据缺口清单"
---

## 1. 适用边界与禁区

仅用于离线资料对比，不用于医疗、法律或财务终局裁定。严禁修改原始输入目录。

## 2. 本地文件 I/O 契约

只读消费 `./inputs/criteria.md` 与 `./inputs/sources/*.md`，按约定格式输出对照表摘要，不得改动原始输入文件。

## 3. 可执行任务指令

在全新隔离会话中逐条对照硬条件与原始资料；若缺失任一必需输入文件，立即停机并列出缺件清单，严禁编造未提供事实。每条结论必须回指输入文件名与原文段落。

## 4. 脱敏试跑基线与人工验收清单

最小基线输入为 1 份硬条件文件与 2 份脱敏资料摘录（含 café / résumé 规范化样例）。

- [ ] 至少随机抽查 2 条关键结论并回原文定位对应段落
- [ ] 确认在缺失输入材料时明确停机并列出缺件，未编造未给信息


