---
packSpec: "0.1"
id: "compare-sources"
version: "1.0.0"
title: "多资料硬条件对照决策派单"
scenario: "decision-audit"
summary: "在全新冷启会话中只读核对本地公开或脱敏资料，生成带来源与段落锚点的简明对照表，缺件或证据不足时诚实停机并给出最值得先查的一项。"
minModelTier: "flash"
cleanSessionRequired: true
updatedAt: "2026-12-07T06:00:00Z"

capabilities:
  fsMode: "read-only"
  readGlobs:
    - "./inputs/decision.md"
    - "./inputs/sources/*.md"
  network: "none"
  allowedDomains: []
  shell: false

ioContract:
  immutableInputs: true
  onMissingInput: "halt_and_report"
  inputs:
    - name: "decision"
      path: "./inputs/decision.md"
      format: "markdown"
      required: true
      description: "要做的决定与会改变选择的硬条件"
    - name: "sources"
      path: "./inputs/sources/*.md"
      format: "markdown"
      required: true
      minFiles: 2
      description: "带编号的公开或脱敏资料摘记（至少 2 份）"
  outputs:
    - name: "comparison-table"
      path: "./outputs/compare-sources-report.md"
      format: "markdown"
      schemaHint: "在当前对话输出（或由用户手动保存至该路径）：硬条件对照表（含来源与可核对段落）、适用条件与冲突说明、缺件影响、有条件建议与下一步"
---

# 多资料硬条件对照决策派单

## 1. 适用边界与禁区

- **适用场景**：面向「多选一」或「条件核对」类现实决策（对应 DIYBOT 第一课通用空白派单），手头已有公开或脱敏资料摘记，希望在**只读零写入**边界下快速整理一张可回原文复核的对照表。
- **明确禁区**：
  - 只用公开或脱敏材料；严禁在 `./inputs/` 或对话中提供、索要或转述明文密码、API 密钥、私钥或验证码；
  - 不适用于需要联网抓取实时数据或执行命令行脚本的任务（强制 `fsMode: "read-only"`、`network: "none"`、`shell: false`）；
  - 不替代医疗、法律、大额财务等不可逆专业决策的最终判断。
- **权限与安全红线**：
  - 仅以只读方式读取 `./inputs/decision.md` 与 `./inputs/sources/*.md`，严禁修改、覆盖或删除任何本地文件，也不得读取工作区外路径或软链接目标；
  - 交付结果直接留在当前对话，由人核对后再决定是否另存为 `./outputs/compare-sources-report.md`。

## 2. 本地文件 I/O 契约

在本地工作区按如下结构放置只读输入材料：

```text
.
└── inputs/
    ├── decision.md          # 必填：写明「我要决定什么」与「会改变选择的条件」
    └── sources/
        ├── source-a.md      # 必填：带编号的公开/脱敏资料摘记（至少 2 份）
        └── source-b.md
```

- **不可变输入**：本工作流运行在 `read-only` 沙盒模式，不写入任何本地文件，确保 `./inputs/` 原始材料 100% 不被改动。
- **对话内交付与下游衔接**：结果默认留在当前对话；若用户希望继续做反证核查，可将对话生成的对照表保存至本地后交由独立的反证模块复核。

## 3. 可执行任务指令

请在**全新冷启会话（禁止继承此前对话中的历史资料）**中直接按以下要求执行：

1. **输入完整性检查与缺件停机**
   - 读取 `./inputs/decision.md` 与 `./inputs/sources/*.md` 中的全部编号资料。
   - 若 `./inputs/decision.md` 缺失/未列出硬条件、或 `./inputs/sources/*.md` 少于 2 份、或决定中明确点名依赖的某份资料缺失，**必须立刻点名说明缺失了哪份资料以及它对决定的具体影响，并停止给出最终选型拍板**，严禁靠常识或旧记忆编造缺失资料内容。

2. **简明对照表与原位溯源**
   - 仅根据已读取的本地材料制作一张简明对照表。
   - 每一项会改变选择的判断都必须注明**资料编号/文件名**和**可核对的原文段落**。
   - 链接在离线环境下无法打开时，仅使用已给出的摘记并显式标注「依据：本地摘记」；证据不足之处必须标明「尚待确认」，必要时提示用户补充原文。

3. **先辨适用条件，再判信息冲突**
   - 遇到两条信息表面不一致时，先区分资料分别在说什么对象、版本、套餐或适用前提，再判断是否构成真实冲突；不得替用户擅自忽略冲突条款。

4. **有条件建议与最小下一步**
   - 最后给出有条件的建议和一个可执行的下一步；如果没有足够证据选出一个方案，就只指出**最值得先查的 1 项具体事实**。
   - 把完整结果留在当前对话，不执行任何写入或外部网络请求。

## 4. 脱敏试跑基线与人工验收清单

### 最小脱敏基线示例

- **输入样例**：
  - `./inputs/decision.md`：决定「挑选一款免注册的本地笔记同步方式」，硬条件「1. 离线可用；2. 数据存于纯文本文件」。
  - `./inputs/sources/source-a.md`：资料 A（摘记）「方案甲采用本地 Git 仓库同步纯 Markdown 文件，完全离线可用」。
  - `./inputs/sources/source-b.md`：资料 B（摘记）「方案乙支持 Markdown 导出，但实时同步依赖官方账号登录」。
- **预期对话输出要点**：
  - 对照表中逐条列出「离线可用」「纯文本存储」两项硬条件，并标注依据 `source-a.md` / `source-b.md` 对应段落；
  - 若缺少费用或跨端冲突处理资料，明确标为「尚待确认」，并指出最值得先补查的一项；
  - 给出基于当前证据的有条件建议与 1 个可执行下一步。

### 人类终局验收清单

- [ ] 核对对照表中至少 2 项会改变选择的判断，确认其标注的资料编号与原文段落确实存在且未曲解适用条件。
- [ ] 检查缺件与「尚待确认」标注，确认模型没有编造 `./inputs/` 之外的价格、条款或旧对话内容。
- [ ] 确认本次运行未写入或修改工作区中的任何文件，且未泄露任何敏感凭据。
