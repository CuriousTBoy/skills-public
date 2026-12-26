# 验证协议与验收口径

## 1. 承诺口径

不承诺“100% 安全”。对外结论固定为：

> **一次明确发布的冻结范围内全量清点 + 可提取内容全扫 + 未覆盖显式拦截（fail-closed）+ 已知类别回归召回 + 残余风险披露**。

`PASS` 只代表扫描结论，不代表发布授权；人工确认是第二道闸门。

## 2. 回归测试（`tests/test_guard.py`）

运行方式（本机）：

```text
python -B tests/test_guard.py -v
```

覆盖的验收点：

| 验收点 | 用例 |
|---|---|
| 已知类别回归召回（P0/P1） | `test_plain_secret_blocks_and_is_masked`（GitHub 令牌 P0）、`test_zip_nested_and_traversal_and_corrupt`（嵌套 zip 内 AWS Key）、`test_docx_macro_and_author`（docx 正文令牌 + VBA 宏 P1 + 作者身份）、`test_git_history_deleted_secret_and_dangling`（历史已删文件与悬空对象中的令牌）、`test_git_commit_identity_email` |
| 本机身份词与字符串拼接还原 | `test_identity_plain_and_split_concat`（路径、身份词、拼接还原、邮箱身份词） |
| 误报基准（占位假 Key 不阻断） | `test_placeholder_key_is_p3_and_passes` |
| 豁免与 P2 流程 | `test_private_ip_is_p2_review_and_exemption`（P2 → REVIEW；绑定哈希豁免后 PASS；P0 豁免被拒） |
| 未覆盖即阻断（fail-closed） | `test_png_without_ocr_blocks`、`test_zip_nested_and_traversal_and_corrupt`（损坏 zip → failed） |
| 范围策略与目录 | `test_docs_dir_out_of_scope_blocks`（skill-market 下 docs 阻断）、`test_policy_init_and_explicit_policy`（policy init + 显式策略 + 新增文件进入 review） |
| 只读、可重复、快照复核 | `test_readonly_repeatable_and_verify_snapshot`（重复扫描快照一致、不改动被扫目录、verify-snapshot 检出修改） |
| Git 全对象对账 | `test_git_history_deleted_secret_and_dangling`（对象总数、不可达对象计数、HEAD 清单与对象层分离） |
| 技能自审 | `test_self_audit_skill_package`（把 `SKILL.md` + `scripts/` + `references/` 复制到临时目录，以 `skill-market` 目标扫描，必须 `PASS`） |

测试夹具全部在临时目录动态生成；敏感测试串在运行时拼接，不落盘为字面量；子进程使用 `python -B` 与 `PYTHONDONTWRITEBYTECODE=1`。

## 3. 真实样本回归（2026-12-26 实测）

1. **`ferry-gateway`（GitHub 公开仓库）**：`policy init` 生成允许 10 个快照文件的策略后扫描，结论 `BLOCKED`（退出码 1）：文件覆盖 10/10，对象覆盖 44/78；P0=0 / P1=0 / P2=0 / P3=7（7 条均为 `sk-` 测试占位假 Key，只提示不阻断）；阻断原因是本地 Git 对象库中仍有 34 个不可达/悬空的历史二进制对象（来自清理前的旧提交，含 47 个 docs/截图文件）无法机器覆盖。`verify-snapshot` 返回 0（与已审快照一致）。快照哈希 `a5c8eca51364ae29a706b71a23b9e96c1f668aeaa408bdb726b0b66dc5e77a5e`。说明 10 个 HEAD 文件本身干净，但悬空历史需用户确认后清理对象库或按未覆盖处理。
2. **`trip-orchestrator`（技能包）**：`skill-market` 目标，结论 `BLOCKED`，文件覆盖 11/11、对象 0/0、全量覆盖；P1=2：`scripts/audit_skill.py` 命中 `scope.denied`（禁止清单 `audit*.py`）与 `pii.split_concat_identity`（第 184 行把本机用户名拆成两段字符串再相加来规避扫描，被拼接还原规则命中）。验证身份词库与拼接还原有效。
3. **release-guard 自审**：把 `SKILL.md` + `scripts/` + `references/` 安装到技能目录后按 `skill-market` 目标扫描，结论 `PASS`（文件 16/16，全量覆盖，P0=P1=P2=P3=0），技能目录无 `__pycache__`。
4. **报告脱敏与证据**：全部真实样本报告中不含任何身份词原值；证据文件为 DPAPI 密文，`evidence show` 可解出对应 finding 原文。

## 4. 红队/独立验证建议

- **盲测**：在另一目录随机生成含以下内容的样本，先不让实现者看答案：云 Key（AWS/阿里云/腾讯云/Google/Slack/Stripe）、私钥块、带口令 URL、Bearer 字面量、JWT、组合占位 Key、内网 IP、手机号、身份证样式、Windows/Linux 路径、本机身份词（明文/拼接/base64）、嵌套 zip、损坏 zip、带宏 docx、带外链 xlsx、含 JS/内嵌附件的 PDF、无 OCR 图片、音视频、LFS 指针、子模块。
- **fail-closed 用例**：任何未覆盖项进入外部去向必须 `BLOCKED`；任何 `failed`/`denied`/`skipped_by_limit` 不得被忽略。
- **假阳性用例**：占位假 Key、noreply GitHub 邮箱、示例域名、localhost、模板插值表达式、普通 URL 中的用户名信息不得误报为 P0/P1。
- **只读校验**：扫描前后被扫目录（含 `.git`）文件哈希与修改时间不变；扫描器自身目录不产生 `__pycache__`。
- **快照校验**：扫描前修改任一发布文件后 `verify-snapshot` 必须报不一致；扫描过程中修改文件会得到 `snapshot.changed_during_scan`。

## 5. 性能目标与实测

- 目标：1,000 文件 / 100MB 文本 ≤ 60 秒；10,000 文件或 1GB ≤ 10 分钟。
- 当前实现：单进程、纯标准库；文本按文件读入内存逐规则正则扫描；Git 对象经单个 `git cat-file --batch` 进程流式读取；结果与时间随报告 `duration_sec` 记录。
- 本机实测（2026-12-26，Windows，Python 3.13）：1,000 个 `.py` 文件共 50MB 纯文本，`send` 目标，`PASS`，耗时 **46.7 秒**；按线性外推 100MB 约 93 秒，**未达到 100MB/60 秒的目标**（文件数维度 1,000 文件/50MB 在 60 秒内）。
- 结论：当前版本满足“1,000 文件级 ≤ 60 秒 / 50MB 文本”的可用性，100MB 单批需进一步优化（合并正则趟数、按扩展名裁剪规则、多进程分片）或拆批扫描；如超出 `config.json` 限额或扫描超时，相关条目须显式标记 `skipped_by_limit` / `skipped_by_timeout`（会被阻断，不会静默跳过）。

## 6. 已知限制

- 图片/音视频默认不做 OCR/ASR，按未覆盖阻断；PDF 文本提取依赖可选依赖，否则为 `partial`。
- 7z/rar 自动解包未启用（本机无 7z 时标 `unsupported`）。
- 字符串拼接还原只处理静态有限形式（字面量相加）；动态构造、加密/隐写/更深层编码无法静态判定，需人工确认。
- Git 发布后无法证明远端旧 SHA 已彻底清除；强推后远端可能仍可通过缓存/API 访问旧对象，应以轮换凭据和仓库重建为主。
- 本技能约束走本技能的流程，不能阻止用户或其他工具绕过直接上传。