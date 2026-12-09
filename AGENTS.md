# Agent Security 仓库工程约束与路标

## 1. 核心开发纪律（写代码前先自检）

- **单一职责与强制复用（严禁重复造轮子）**：保持模块职责单一、边界清晰。动手写逻辑前必须先检索并复用工程内已有的专职模块——例如涉及配置读取与校验，必须调用既有的配置模块能力，**严禁在业务代码或调用侧自行另写一套配置解析逻辑**（路径/URL 规范化、Shell AST 解析、IPC 帧编解码等底层能力同理，禁止在多处散落重复实现）。
- **最小修改与变更规模熔断（严控改动半径）**：每次修改严格限制在当前需求/问题直接关联的最小范围内，绝不顺手重构周边无关代码。
  - **10 行常态基准**：绝大多数 Bug 修复在找准根因后，核心实现改动应控制在 **10 行以内**（配套测试用例除外）。
  - **100 行方案熔断**：若一个 Bug 级修复的实现改动预计或实际**超过 100 行**，极大概率是找错了拦截/抽象层级或在表象上强打补丁——**必须立即停下重新审视根因与方案正确性**，在向开发者说明原因并确认方案前，不得继续堆砌代码。

## 2. 环境与跑测试的真实姿势（必看，避开 Workspace 与 Windows 编码坑）

- **Windows 必加 `PYTHONUTF8=1`**：跑任何测试或脚本前必须设置 `PYTHONUTF8=1`（PowerShell: `$env:PYTHONUTF8="1"`）。部分历史代码（如 `jiuwenbox/.../policy_engine.py`）存在未带 `encoding="utf-8"` 的 `open()`，在中文 Windows 默认 GBK 下会直接炸 `UnicodeDecodeError`。**新写任何 `open()` / `read_text()` / `write_text()` 必须显式传 `encoding="utf-8"`。**
- **`uv` Workspace 命令陷阱**：根 `pyproject.toml` 用 `[dependency-groups] dev` 提供 `pytest`/`ruff`，而子包把测试依赖放在 `[project.optional-dependencies]`（且名字不统一：`agent-ssas` 叫 `test`，其余叫 `dev`）。
  - **正确跑法**（在仓库根目录）：
    ```powershell
    uv sync --all-packages
    $env:PYTHONUTF8="1"; uv run pytest <具体测试路径> -q
    ```
  - **不要**裸写 `uv run --package <pkg> pytest`（会脱离根 `dev` 组报 `pytest not found`，除非额外补 `--extra dev` 或 `--extra test`）。
  - **严禁**把根聚合包 `openjiuwen-security` 安装进开发 `.venv`（根配置 `tool.uv.package = false` 仅用于发版打单包 wheel，装入同一环境会与 6 个 editable 子包模块重复冲突）。
- **Ruff 增量检查死规矩**：仓库存量代码有既有 lint 告警，**只准对本次新增/修改的文件跑 `uv run ruff check <changed.py>`**（行宽 100），严禁对整个仓库或子目录跑 `ruff check --fix` 或顺手格式化无关文件。新建 `.py` 文件保留顶部华为版权头。

## 3. 异构包布局、跨仓契约与内部耦合点

- **三种异构包布局（写路径与打包配置别搞混）**：
  - `agent_shield/`：**Flat 布局**（目录自身即 `agent_shield` 包，无 `src/`）；新增子包目录**必须手工追加**到 `agent_shield/pyproject.toml` 的 `[tool.setuptools] packages`。
  - `security_gateway/`：**`src/` 目录自身即 `security_gateway` 包**（`package-dir = {security_gateway = "src"}`）；新增子包同样必须手工追加到其 `pyproject.toml` 的 `packages`。
  - `jiuwenbox/`、`agent_ssas/`、`foundation/security-mask/`、`foundation/agent-security-dll/`：标准 `src/<pkg>/` 布局。
- **外部宿主（`jiuwenswarm` / `agent-core`）跨仓硬契约（不可随意改签名/字段）**：
  - 工具权限入口：`agent_shield.tool_permission` 导出的 `get_permission_manager`、`PermissionLevel`、`PermissionResult`、`register_meta_tool`（统一判定契约见 `docs/重构分工.md`）。
  - 沙箱集成契约：`jiuwenbox` 的 `/health`、`/api/v1/*`、`/mcp` 路由及 `jiuwenbox/src/jiuwenbox/configs/*.yaml` 内置策略文件名（`jiuwenswarm` 按文件名拼路径拉起）。
  - 态势感知接入：`agent_ssas.backend_client.openjiuwen:AgentSSASSecurityRail` 与 `agent_ssas/patches/*.patch`。
- **`foundation/agent-security-dll` 双下游耦合与 Editable 定位坑**：
  - 其产出的 `agent_security_guard.dll`（x64/x86，`PROTOCOL = 6`）与 `process_guard.exe` 同时被 **`agent_shield`**（`intercepts/native_call/` 的 `wrap` 与 `dll_guard`）和 **`jiuwenbox`**（`supervisor/win_softdelete.py` 软删除与 `win_dns_guard.py` Runner DNS Guard）消费，改 C/C++ IPC 帧或导出表需两边联测。
  - **源码定位陷阱**：`foundation/agent-security-dll/src/agent_security_dll/__init__.py:binary_directory()` 只要检测到同级存在 `scripts/build-windows.ps1`，就会返回 `foundation/agent-security-dll/build/` 而忽略随仓提交的 `src/agent_security_dll/bin/`。源码工作区未跑过 `build-windows.ps1` 时，`build/` 不存在会导致原生防护用例找不到 DLL 而 skip。
- **跨组件导入铁律（由 `agent_shield/tests/test_import_rules.py` AST 扫描强制拦截）**：
  - `agent_shield` 非测试代码严禁 import `jiuwenbox` 或 `agent_ssas`。
  - `jiuwenbox`、`agent_ssas` 调 `agent_shield` 时，**只准 import 到 `agent_shield.<submodule>` 根**或 `agent_shield.intercepts.{tool_call,native_call,tool_output}`，穿透任何内部模块都会直接挂单测。

## 4. 聚合打包校验与仓库潜规则

- **`setup.py` 构建同步强校验**：任一成员子包改动 `[project.scripts]`、`[tool.setuptools.package-data]` 的键、运行时 `dependencies`，或在 `foundation/` 新增组件时，**必须同步修改**根 `pyproject.toml` 与根 `setup.py`（`COMPONENTS` / `package_data`），并跑 `uvx --from build pyproject-build` 验证（漏同步在 `check_member_declarations_synced()` 直接抛 `RuntimeError`）。
- **非发行目录辨识**：
  - 根 `scripts/` 与 `eval/` 是规则语料采集、离线回放打分（消费 `~/.jiuwenswarm/.../check_record.jsonl`）与慢正则探测工具，不进 wheel。
  - `docs/` 下多版本图片/HTML 及根 `session-*.md`、`测试记录.md` 为过程留档；现行重构分工与接口约束以源码及 `docs/重构分工.md` 为准。
- **Gitleaks 白名单残留风险**：`.gitleaks.toml` 对 `tests/` 的路径白名单在当前 gitleaks 版本下实际放行全部规则，**严禁在 `tests/` 夹具中写任何真实 API Key / Token / 内网敏感地址**（统一用 `sk_fake_key`、`203.0.113.x` 等明显假值）。
