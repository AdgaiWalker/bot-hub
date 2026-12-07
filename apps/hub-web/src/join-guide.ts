export const MINIMAL_WORKFLOW_TEMPLATE = `---
packSpec: "0.1"
id: "my-first-workflow"
version: "1.0.0"
title: "本地资料只读核查清单"
scenario: "decision-audit"
summary: "在全新冷启会话中只读核对本地资料与硬条件，输出带原文锚点的对照表，缺件时诚实停机。"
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
      description: "待做决定与不可妥协的硬条件清单"
    - name: "sources"
      path: "./inputs/sources/*.md"
      format: "markdown"
      required: true
      minFiles: 2
      description: "至少两份带出处与摘录日期的本地资料"
  outputs:
    - name: "comparison-summary"
      path: "./outputs/comparison-summary.md"
      format: "markdown"
      schemaHint: "包含硬条件对照表、原文锚点、证据缺口与有条件建议"
---

## 1. 适用边界与禁区

仅用于公开或脱敏本地资料的只读对比分析；严禁写入本地工作区、严禁发起外部网络请求、严禁读取 \`./inputs/\` 以外的任何目录。

## 2. 本地文件 I/O 契约

在本地新建工作目录并将硬条件放入 \`./inputs/criteria.md\`、至少 2 份原始资料放入 \`./inputs/sources/*.md\`；在全新冷启对话中运行，不改动原始输入文件。

## 3. 可执行任务指令

1. 首先检查 \`./inputs/criteria.md\` 与 \`./inputs/sources/*.md\`（至少 2 份）是否存在且可读；仅当必需输入文件缺失或数量不足时输出 \`HALTED_MISSING_INPUT\` 并列出缺件清单后停机。
2. 当输入文件齐全时，逐条核对硬条件并回指原始文件名与段落；若某条硬条件在原文中未提及，必须保持 \`COMPLETED\` 并在对应行标明「原文未提及 / 证据缺口」，严禁凭记忆编造。

## 4. 脱敏试跑基线与人工验收清单

- [ ] 确认本地 \`./inputs/\` 目录前后未被修改且未产生意外文件写入
- [ ] 抽查至少 2 条关键结论可逐字回溯到输入原文对应段落
`;

export const MINIMAL_MANIFEST_TEMPLATE = `{
  "specVersion": "0.1",
  "origin": "https://your-blog.example",
  "author": {
    "name": "你的名字或站点名",
    "homepage": "https://your-blog.example/"
  },
  "identity": {
    "keyId": "blog-2026-main",
    "algorithm": "Ed25519",
    "publicKey": "<填入 bot-node keygen 输出的 publicKey>"
  },
  "workflows": [
    {
      "id": "my-first-workflow",
      "version": "1.0.0",
      "title": "本地资料只读核查清单",
      "pageUrl": "https://your-blog.example/workflows/my-first-workflow",
      "rawUrl": "https://your-blog.example/workflows/my-first-workflow.md",
      "canonicalSha256": "<填入 bot-node verify-pack 输出的 canonicalSha256>",
      "updatedAt": "2026-12-07T00:00:00Z"
    }
  ],
  "updatedAt": "2026-12-07T00:00:00Z"
}
`;

export interface JoinCliStep {
  id: string;
  label: string;
  note: string;
  command: string;
}

export const JOIN_CLI_STEPS: readonly JoinCliStep[] = [
  {
    id: 'keygen',
    label: '1. 本地生成 Ed25519 密钥对（私钥仅存本机 chmod 600，严禁入库）',
    note: '输出中的 publicKey 与 keyId 填入 /.well-known/bot-node.json，私钥仅保存在 ~/.config/bot-hub/keys/。',
    command: 'bot-node keygen --key-id blog-2026-main --out ~/.config/bot-hub/keys/node.pkcs8',
  },
  {
    id: 'verify-pack',
    label: '2. 校验四要素工作流并获取 canonicalSha256',
    note: '检查 Frontmatter 权限边界、双轨安全规则与四节结构，把返回的 canonicalSha256 填入清单。',
    command: 'bot-node verify-pack ./workflows/my-first-workflow.md',
  },
  {
    id: 'sign',
    label: '3. 使用本地私钥为清单签发 RFC 8785 Ed25519 签名',
    note: '自动计算规范化 JSON 签名并原地写回 signature 字段，同时立即自验签。',
    command:
      'bot-node sign ./.well-known/bot-node.json --key ~/.config/bot-hub/keys/node.pkcs8 --in-place',
  },
  {
    id: 'offline-verify',
    label: '4. 发布前本地离线全链路自验',
    note: '将快照按 <id>@<64位sha256hex>.md 放入 ./snapshots/ 后运行，确认离线验签与哈希锁定均通过。',
    command:
      'bot-node offline-verify ./.well-known/bot-node.json ./snapshots --anchored-key <YOUR_PUBLIC_KEY>',
  },
];

export const JOIN_ALL_COMMANDS = JOIN_CLI_STEPS.map((step) => step.command).join('\n');
