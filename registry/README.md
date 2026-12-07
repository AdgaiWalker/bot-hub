# Sovereign Git Registry

平台公开真相源目录（纯文本、不可变快照、全网可镜像）：

- `nodes/<origin-host>.json`：已通过 Ed25519 验签与审核的独立站清单（锚定作者公钥指纹）
- `snapshots/<origin-host>/<workflow-id>@<sha256>.md`：LF + NFC 规范化后的不可变只读工作流快照
- `audits/<origin-host>/<workflow-id>@<sha256>.json`：机器初审与沙盒试跑摘要记录
