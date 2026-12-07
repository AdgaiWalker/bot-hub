# Bot Hub — 去中心化个人 Bot 工作流平台脚手架

基于 [完整技术方案.md](../完整技术方案.md) 与 [验收报告.md](../验收报告.md) 搭建的极简 Monorepo 骨架。

## 目录结构

- `packages/protocol`（`@bot-hub/protocol`）：零 IO 纯协议与安全安检内核（RFC 8785 JCS、LF+NFC SHA-256、Ed25519、Zod/JSON Schema 2020-12、原始字节 + `remark` AST 双轨安检）
- `apps/hub-web`（`@bot-hub/hub-web`）：React 19 + Vite 6 + React Router 7 静态预渲染 + Pagefind + 全局 `/llms.txt`（零 Cookie、零登录、零追踪）
- `apps/edge-intake`（`@bot-hub/edge-intake`）：Cloudflare Worker（Hono），边缘速率限流 + 零 LLM 算力预检 + HMAC 转发
- `apps/auditor`（`@bot-hub/auditor`）：24h VPS 轻量审稿守护端（Hono + Node 24 原生 `node:sqlite` 3 张表 + `undici` SSRF-Safe 抓取器 + 单并发 FIFO 队列）
- `registry/`：公开 Git 纯文本主权账本（`nodes/`、`snapshots/`、`audits/`）

## 常用命令

```sh
pnpm install
pnpm verify
```
