# release-guard · 发布前安全审查技能

一个给 AI 助手用的「发布前闸门」技能：在把内容推到 GitHub、上架技能、发给别人或上传平台之前，对冻结范围做一次可审计的安全审查。

> 它不承诺“100% 安全”。它承诺的是：**约定范围内全量清点 + 可提取内容全扫 + 未覆盖显式拦截（fail-closed）+ 已知类别回归召回 + 残余风险披露**。
> `PASS` 只是扫描结论，不等于发布授权；最终发布仍需人工确认。

## 它能抓什么

- **凭据与密钥**：GitHub / 云厂商 / 平台令牌、私钥块、带口令 URL、Bearer 字面量、通用凭据赋值、高熵串
- **个人隐私与身份**：邮箱、手机号、身份证样式、含用户名的绝对路径、SID、本机身份词（支持静态字符串拼接还原与一层 base64）
- **发布范围违规**：按去向（`github-public` / `github-private` / `skill-market` / `send` / `platform-upload`）检查允许/禁止清单与硬排除目录
- **嵌套与派生内容**：zip/tar/gz 嵌套、压缩包路径穿越/重复条目、OOXML（含宏/外链）、PDF（含内嵌附件/JS）、图片元数据、HTML data URI、SQLite/二进制字符串
- **Git 全对象库**：历史已删文件、不可达/悬空对象、reflog/stash/notes/remotes、子模块、LFS 指针、浅克隆与 alternates，并做扫描前后指纹复核
- **恶意行为与提示注入**（`skill-market` 目标启用）：下载即执行、读取凭据目录、编码执行、环境变量外传、递归删除、提示词覆盖
- **未覆盖即拦截**：音视频、未配置 OCR 的图片、加密条目、超限/损坏文件、未知二进制等都会显式标记状态并阻断对外发布

## 安装（作为豆包技能）

把本仓库的 `SKILL.md`、`scripts/`、`references/` 放进技能的安装目录，例如：

```text
<doubao-skills>/release-guard/
  SKILL.md
  scripts/
  references/
```

无需第三方依赖；需要 Python 3.10+。身份词库与证据库使用 Windows DPAPI 加密（仅当前登录用户可解），非 Windows 平台会明确报错而不是降级明文。

## 使用

```text
# 1) 扫描（核心）
python -B scripts/guard.py scan <path> --target github-public --name <name> --state-dir <state-dir>

# 2) 配置本机身份词库（首次；文件内容只在本机加密保存，命令输出全是打码值）
python -B scripts/guard.py identity set --file <terms.json> --state-dir <state-dir>
python -B scripts/guard.py identity show [--raw] --state-dir <state-dir>

# 3) 生成每仓/每包范围策略
python -B scripts/guard.py policy init <path> --name <name> --target <target> --state-dir <state-dir>

# 4) 其他
python -B scripts/guard.py evidence <scan_id> [ref] --state-dir <state-dir>
python -B scripts/guard.py exempt add --rule <rule_id> --path <rel> --content-sha256 <sha> --reason <原因> --days 30 --state-dir <state-dir>
python -B scripts/guard.py exempt list --state-dir <state-dir>
python -B scripts/guard.py verify-snapshot <scan_id> <path> --state-dir <state-dir>
python -B scripts/guard.py purge [--days 30] --state-dir <state-dir>
python -B scripts/guard.py version
```

- 私有状态目录由环境变量 `RELEASE_GUARD_HOME` 指定，未设置时默认 `<LOCALAPPDATA>/ReleaseGuard`。
- 退出码：`0=PASS`，`1=BLOCKED`，`2=REVIEW_REQUIRED`，`3=参数/路径错误`，`4=快照不一致`。
- 结论规则：未决 P0/P1 → `BLOCKED`；存在未覆盖条目 → `BLOCKED`；未决 P2 → `REVIEW_REQUIRED`；否则 `PASS`（仍带 `manual_approval_required: true`）。
- 报告只显示打码值、指纹与证据编号；原值存在本机加密证据库里，按需用 `evidence` 命令查看，不会写进报告和终端摘要。

## 验证

- 技能自身的回归测试覆盖：P0/P1 召回、占位假 Key 不误报、身份词拼接还原、zip 嵌套/路径穿越/损坏、带宏 docx、无 OCR 图片阻断、范围策略、只读可重复、快照复核、Git 历史与悬空对象、豁免与 P0 不可豁免、技能自审。
- 技能发布物按 `skill-market` 目标扫描自身应得到 `PASS`，且安装目录不产生 `__pycache__`。

## 目录约定

- `SKILL.md`：技能入口与硬闸门
- `scripts/`：扫描引擎、提取器、检测器、报告渲染与规则文件
- `references/`：类别矩阵、发布策略、整改手册、验证协议、报告与人工授权模板
- 测试、方案评审文档、本机私有状态不随本仓库发布

## 许可与边界

- 本工具只约束通过本技能执行的审查流程，无法阻止其他工具绕过直接上传。
- 发布后远端可能存在的副本、fork、缓存与搜索索引无法由本工具清除；若发生泄露，应优先轮换凭据并按平台流程处理。
- 更完整的类别与处置说明见 `references/` 下的手册。