# 安全类别与级别矩阵（S1–S12）

| 类别 | 含义 | 典型规则 / 证据 | 首版处理 |
|---|---|---|---|
| S1 凭据与密钥 | API Key、访问令牌、私钥、带口令 URL、Bearer 字面量、通用凭据赋值、高熵字符串 | `secret.github_token`、`secret.private_key_block`、`secret.aws_access_key`、`secret.openai_sk`、`secret.generic_assignment`、`secret.high_entropy` | 已实现确定性规则；P0 阻断，通用赋值/高熵 P1/P2 |
| S2 个人隐私与身份 | 邮箱、手机号、身份证样式、含用户名的绝对路径、SID、本机身份词（含字符串拼接还原与一层 base64） | `pii.email`、`pii.cn_mobile`、`pii.cn_id`、`pii.windows_user_path`、`pii.windows_sid`、`pii.identity_*`、`pii.split_concat_identity` | 已实现；身份词库 DPAPI 加密放本机私有目录 |
| S3 内部资料与未公开内容 | 内部文档、客户数据、未发布素材、审计/规划/截图材料 | `scope.denied`、`scope.review_required`（按策略判定） | 通过每仓/每包范围策略与去向禁止清单处理 |
| S4 范围与结构完整性 | 发布范围外文件、禁止目录、压缩包路径穿越/重复条目、Git 子模块、快照中途变化 | `scope.*`、`archive.path_traversal`、`archive.duplicate_entry`、`git.submodule`、`snapshot.changed_during_scan` | 已实现；范围外与 TOCTOU 阻断 |
| S5 媒体与二进制 | 图片 OCR、EXIF、音视频 ASR、PDF 扫描件、未知二进制 | `media.exif`、`pii.private_ip` 等 | 无 OCR/ASR 适配器时标 `unsupported` 并按去向阻断；EXIF 为 P2 |
| S6 假阳性与占位处理 | 测试用假 Key、示例占位串 | `info.placeholder_secret`（P3） | 占位白名单放行并留痕；豁免可绑定哈希与期限 |
| S7 恶意行为与提示注入 | 下载后交给 shell 执行、读取凭据目录、编码后执行、环境变量外传、递归删除、提示词覆盖 | `behavior.*` | 仅在 `skill-market` 目标启用；P1 阻断，P2 人工确认 |
| S8 第三方与版权许可 | 许可证、引用来源、再分发边界 | 人工清单（策略 notes/报告人工确认项） | 首版提示型，由人工确认；不自动判定法律结论 |
| S9 合规与平台规则 | 平台禁止内容、敏感话题 | 人工确认项 | 首版仅提示，不代替平台审核 |
| S10 供应链与制品 | 安装包、字体、锁文件、source map、构建产物、依赖目录 | 硬排除目录/文件名；锁文件按普通文本扫描私有 registry 令牌 | 构建产物/依赖目录默认不进范围；安装包按未知二进制标 partial |
| S11 审查器自身泄露 | 技能包内混入报告、证据、身份词库、缓存、本机路径、测试夹具 | 自审（`skill-market` 目标扫描自身发布物）+ 范围策略 | 通过自审用例保证发布物干净 |
| S12 发布动作与账号权限 | 强推、公开可见性、分支保护、令牌权限 | 人工确认项与只读核对 | 首版不自动改远端设置；发布动作由用户确认后执行 |

## 分级定义

- **P0**：可直接利用或造成实质泄露；永不豁免；命中即 `BLOCKED`。
- **P1**：高概率泄露、身份暴露、范围违规或高危行为；默认阻断；非 P0 可按规则豁免（绑定规则+路径+内容哈希+理由+期限）。
- **P2**：需要人工判断（内网地址、高熵串、元数据、外部链接、中危行为）；`REVIEW_REQUIRED`。
- **P3**：提示信息（占位假 Key 等），不阻断。

## 覆盖状态（fail-closed）

| 状态 | 含义 |
|---|---|
| `full` | 内容被完整读取并运行全部适用规则 |
| `partial` | 仅部分读取（超限截断、未知二进制仅提取字符串、SQLite 仅字符串、PDF 无文本层） |
| `unsupported` | 当前无解析能力（音视频、未配置 OCR 的图片、加密条目、VBA 宏、LFS 指针） |
| `failed` | 读取/解析失败（损坏压缩包等） |
| `denied` | 被拒绝处理（路径穿越条目、策略禁止） |
| `skipped_by_limit` | 超出嵌套深度/条目数/总大小限额 |
| `skipped_by_timeout` | 预留状态（当前版本未启用超时中断） |

规则：`files` 层（发布范围内的文件/HEAD 条目）与 `objects` 层（派生对象、压缩包成员、OOXML 部件、Git 全对象与元信息）都进入覆盖账本；**任何未覆盖条目出现在外部发布去向时结论为 `BLOCKED`**。旧版把 `unsupported` 静默跳过或把不可解码内容直接丢弃的做法都不满足本口径。