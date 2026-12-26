# 报告结构与人工发布授权

## 报告产物

每次扫描生成：

```text
<state-dir>/reports/<scan_id>/report.json   机器可读完整报告
<state-dir>/reports/<scan_id>/report.md     人读摘要
<state-dir>/evidence/<scan_id>.evd          DPAPI 加密的证据原值（仅本机当前用户可解）
```

`report.json` 关键字段：

| 字段 | 说明 |
|---|---|
| `schema_version` / `scanner_version` / `rules_hash` | 报告格式、扫描器与规则指纹（用于复现） |
| `scan_id` / `timestamp` / `duration_sec` | 扫描标识与耗时 |
| `name` / `path` / `target` | 被扫对象、发布去向 |
| `policy` | 实际生效的策略（名称、来源、允许/禁止、默认动作） |
| `identity_configured` / `identity_digest` | 是否配置身份词库及不可逆摘要（不含原值） |
| `snapshot_hash` / `manifest` | 冻结快照哈希与发布清单（路径、内容 SHA256、大小、Git OID） |
| `git` | HEAD、refs 数、对象总数与类型、不可达对象数、对象库指纹、浅克隆/工作区未提交提示 |
| `coverage` | files / objects 两层的总数、完全覆盖数、未覆盖列表、`fully_covered` |
| `counts` | P0–P3 计数与未决 P0/P1/P2 |
| `verdict` | `PASS` / `REVIEW_REQUIRED` / `BLOCKED` |
| `manual_approval_required` | 固定为 `true` |
| `findings[]` | `id`、`rule_id`、`severity`、`category`、`path`、`line`/`col`、`message`、`value_mask`、`fingerprint`、`evidence_ref`、`content_sha256`、`status`（`open`/`acknowledged`） |
| `exemptions_applied[]` | 已生效豁免（规则、路径、理由、到期） |
| `skipped_dirs[]` | 被硬排除（未扫描、不参与发布）的目录 |
| `residual_risks[]` / `next_steps[]` | 残余风险与下一步 |

隐私约束：报告与终端输出只含打码值（`value_mask`）与不可逆指纹；原值只存在于加密证据库；`evidence_ref` 形如 `ev-0001`，通过 `guard.py evidence <scan_id> ev-0001` 按需查看。

## 判定与出口

| verdict | 退出码 | 含义 | 允许的下一步 |
|---|---|---|---|
| `PASS` | 0 | 全量覆盖且无未决 P0/P1/P2 | 展示摘要与残余风险，**等用户确认**后发布；发布前 `verify-snapshot` |
| `REVIEW_REQUIRED` | 2 | 仅有未决 P2 | 逐条人工确认；整改或添加带哈希与期限的豁免后重扫 |
| `BLOCKED` | 1 | 存在未决 P0/P1，或存在未覆盖条目，或快照变化 | 不得发布；按 `remediation-playbooks.md` 出方案，整改后重扫 |

## 人工发布授权记录模板

当 `PASS` 且用户确认发布后，在回复（或用户指定的私有记录文件，不入库）中保留以下记录：

```text
【发布授权】
- 对象：<名称>（<路径/仓库>）
- 去向：<target>
- 扫描编号：<scan_id>
- 快照哈希：<snapshot_hash>
- 规则指纹：<rules_hash>
- 覆盖：文件 full/total = __/__；对象 full/total = __/__
- 未决发现：P0=0 P1=0 P2=0；已豁免：<若有，列 finding id 与到期日>
- 人工确认：用户于 <日期时间> 明确同意按上述快照发布
- 发布前复核：verify-snapshot 返回 0（一致）
```

## 发布前复核

```text
python -B scripts/guard.py verify-snapshot <scan_id> <path> --state-dir <state-dir>
```

- 返回 0：当前内容与已审快照一致，可继续发布。
- 返回 4：存在新增/缺少/变更，必须重新扫描并重新取得用户确认。

## 发布后核对（可选，只读）

- GitHub：核对目标仓库可见性、默认分支最新提交、受保护分支/规则集是否符合预期；只做只读查询或经用户确认的常规设置，不用强推掩盖差异。
- 技能上架/平台上传：核对上传文件列表与报告 `manifest` 一致；如平台提供审核结果，记录与本次扫描结论的差异。
- 若发现泄露：优先轮换/吊销凭据，再评估删除文件、重写历史或重建仓库；这些动作逐次征得用户确认。

## 留痕与清理

- 报告与证据保存在 `<state-dir>` 私有目录，默认保留 30 天，可用 `guard.py purge [--days N]` 按保留期清理。
- 报告、证据、身份词库、每仓策略、豁免文件均**不得**进入被发布仓库、技能包或任何云端同步目录。
- 被扫仓库若自身产生 `__pycache__`/报告等调试产物，属于发布污染，应删除或加入忽略规则后再扫描。