# 发布去向与范围策略

## 内置去向（`--target`）

| target | 适用场景 | 允许清单 | 禁止清单 | 未列入白名单时 |
|---|---|---|---|---|
| `github-public` | 推送到公开 GitHub 仓库 | 全部（`**`）但受禁止清单与硬排除约束 | `docs/**`、`**/docs/**`、`data/**`、`**/data/**`、截图 `real-*.png` / `real-after-*.png` | allow |
| `github-private` | 推送到私有仓库 | 全部 | `data/**`、`**/data/**`、`real-*.png` / `real-after-*.png` | allow |
| `skill-market` | 技能上架 / 分享技能包 | `SKILL.md`、`skill.json`、`ask_user_rules.json`、`agents/**`、`scripts/**`、`references/**`、`assets/**` | `tests/**`、`docs/**`、`local/**`、`reports/**`、`evidence/**`、`**/audit*.py` | review（记 `scope.review_required` 并阻断） |
| `send` | 发给别人（通用外发） | 全部 | 无 | allow |
| `platform-upload` | 上传到内容平台 | 全部 | 无 | allow |

行为安全规则（`behavior.*`）只在 `skill-market` 目标启用，避免对通用仓库误报；`send`/`platform-upload` 仍做全部凭据、隐私、结构与覆盖检查。

## 硬排除（任何策略都不能放行）

以下内容永远不进入发布范围；扫描目录时这些目录被直接剪枝（记入 `skipped_dirs`，不产生 finding），文件命中则记 `scope.hard_deny`（P1）：

- 依赖/缓存/版本库目录：虚拟环境目录、`node_modules`、`__pycache__`、`.git`、各种工具缓存、`.DS_Store`、`Thumbs.db`；
- 常见临时/日志：`*.pyc`、`*.pyo`、`*.log`、`*.bak`、`*.tmp`；
- 凭据文件名：`.env` 及 `.env.*`、SSH 私钥文件名（`id_` 前缀的常见密钥名）、`*.pem`、`*.key`、`*.p12`、`*.pfx`、`.npmrc`、`.pypirc`、`.netrc`、`.docker/config.json`、`cookies*`。

## 每仓/每包策略

策略文件是 JSON，放在 `<state-dir>/policies/<name>.json`（私有，不入库）：

```json
{
  "name": "example-repo",
  "target": "github-public",
  "allowed": ["README.md", "app.py", "requirements.txt", "start.bat", "test_smoke.py", "test_ui.py", "ui/app.css", "ui/app.js", "ui/index.html", ".gitignore"],
  "denied": ["docs/**", "data/**", "local/**", "reports/**", "evidence/**", "tests/**", "**/real-*.png"],
  "default_action": "review",
  "notes": "允许清单按冻结快照枚举；新增文件默认进入人工确认"
}
```

- `default_action`：`allow` / `review` / `deny`；`review` 与 `deny` 都会让未列入允许清单的文件产生 P1 范围违规（`scope.review_required` / `scope.not_allowed`）并阻断。
- 生成：`guard.py policy init <path> --name <name> --target <target>` 会按当前快照（Git 取 `HEAD` 树，普通目录遍历并跳过硬排除）枚举允许文件，写入策略模板。
- 优先级：`--policy <file>` > `<state-dir>/policies/<name>.json` > 内置默认。
- 策略调整本身需要用户确认，并基于新策略重扫；不得通过改策略把敏感目录变成允许范围。

## 豁免（exemptions）

- 存放 `<state-dir>/exemptions.json`；字段：`rule_id`、`path`、`content_sha256`、`reason`、`approver`、`created`、`expires`。
- **P0 永不豁免**（`exempt add` 对 P0 凭据规则直接拒绝，判定引擎也会跳过 P0）。
- 非 P0 必须说明原因并带到期日（默认 90 天），到期自动失效。
- 建议同时绑定 `content_sha256`（取报告 findings 中的 `content_sha256`），内容改动后豁免自动失效。
- 被扫描的内容不能创建或修改豁免；豁免只由用户在本机通过 CLI 操作。

## Git 仓库规则

- 发布范围 = `HEAD` 树内条目（文件内容从 Git 对象读取），与将要被 `git push` 的快照一致；工作区未跟踪内容与未提交改动不计入发布清单，报告会给出 `worktree_dirty_uncommitted` 提示。
- 同时全量扫描对象库（`cat-file --batch-all-objects`）：历史 blob（含已删文件）、tree 中的文件名、commit/tag 文本（作者/提交信息）、`.git` 元信息（config、refs、reflog、stash、notes、remotes、浅克隆与 alternates 提示）。
- 不可达/悬空对象：不会被普通 push 传输，但可被显式推送或重新引用而复活；本工具照样扫描并计入覆盖账本，其中的 P0/P1 命中会阻断，未覆盖（如无 OCR 的图片）同样阻断。清理（如 `git gc --prune=now`）属于改动仓库的操作，必须经用户确认。
- 子模块（gitlink）内容不在本仓库对象库，标 `unsupported` 并阻断公开去向。
- Git LFS 指针 blob 标 `partial`（对象本体不在对象库），需单独扫描 LFS 对象。
- 浅克隆（`.git/shallow`）与 objects alternates 会被记为 `partial` 未覆盖项（历史可能不完整），对外发布去向阻断。
- 扫描前后各计算一次对象库与 refs 指纹；任何变化都会产生 `snapshot.changed_during_scan`（P1）并作废结论。
- `find_git` 读取顺序：环境变量 `RELEASE_GUARD_GIT` → PATH 中的 git → 常见安装路径；只使用只读命令并设置 `GIT_OPTIONAL_LOCKS=0`。

## 快照校验

`verify-snapshot <scan_id> <path>`：

- 普通目录：按报告内策略忽略硬排除/禁止目录，比较当前文件哈希清单与报告 `manifest`；
- Git 仓库：比较当前 `HEAD` 树路径与 blob OID 是否与 `manifest[].git_oid` 一致；
- 有新增、缺少或变更即返回退出码 4，必须重新扫描。