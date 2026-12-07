# Bot Workflow Pack v0.1 — Golden Test Vectors

12 组独立于业务代码实现的标准正反测试向量（`V-POS-01..03` 与 `V-NEG-01..09`），供 `@bot-hub/protocol` 及任意第三方语言实现校验确定性与 Fail-Closed 门禁（G1-1 / G1-2）。

> 安全说明：所有测试清单使用临时生成的 Ed25519 测试公钥与签名，**本目录不包含任何私钥**。

| 向量 | 类别 | 目录文件 | 预期结果 |
| :--- | :--- | :--- | :--- |
| `V-POS-01` | 正例 | `V-POS-01/workflow.md`, `manifest.json` | `PASS`（`sha256:145c3c28e0382a4e86afd88c690eff5b45bf7bb4fe12dbc054ada9d90712ddb0`） |
| `V-POS-02` | 正例 | `V-POS-02/workflow.md`（UTF-8 BOM + CRLF + NFD）, `manifest.json`（乱序键） | `PASS` 且哈希与 `V-POS-01` 逐字节一致 |
| `V-POS-03` | 正例 | `V-POS-03/workflow.md`, `manifest.json`, `context.json` | `PASS`（合法 `previousKeyRotation` 锚点迁移） |
| `V-NEG-01` | 反例 | `V-NEG-01/workflow.md`, `manifest.json` | `FAIL (HASH_MISMATCH)` |
| `V-NEG-02` | 反例 | `V-NEG-02/manifest.json`, `context.json` | `FAIL (UNVERIFIED_KEY_CHANGE)` |
| `V-NEG-03` | 反例 | `V-NEG-03/manifest.json` | `FAIL (CROSS_ORIGIN_WORKFLOW)` |
| `V-NEG-04` | 反例 | `V-NEG-04/workflow.md` (`U+E0061`), `workflow-bidi.md` (`U+202E`) | `FAIL (FORBIDDEN_UNICODE)` |
| `V-NEG-05` | 反例 | `V-NEG-05/workflow.md` | `FAIL (EXTERNAL_IMAGE_EXFIL)` |
| `V-NEG-06` | 反例 | `V-NEG-06/workflow.md` (HTML 注释), `workflow-script.md` (`<script>`) | `FAIL (RAW_HTML_NODE)` |
| `V-NEG-07` | 反例 | `V-NEG-07/workflow.md` (`../.ssh/*`, `~/.aws/credentials`, `/etc/passwd`) | `FAIL (UNSAFE_PATH_SCOPE)` |
| `V-NEG-08` | 反例 | `V-NEG-08/workflow.md` (`allowEnvRead: true`) | `FAIL (UNKNOWN_CAPABILITY_FAIL_CLOSED)` |
| `V-NEG-09` | 反例 | `V-NEG-09/workflow.md` (缺第 4 节), `workflow-no-checklist.md` (无 `- [ ]`) | `FAIL (MISSING_REQUIRED_SECTION)` |
