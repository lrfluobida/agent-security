# agent_shield 代码路标与硬约束

## 1. 三条并存裁决链与两个同名 `PermissionEngine`（改代码前先对号入座）

本包内并存三套动作裁决链路和一套内容检测链路，**注意存在两个不同职责的同名类 `PermissionEngine`，切勿改错文件**：

1. **宿主工具调用主链路（当前 `jiuwenswarm` 主用，位于 `tool_permission/`）**
   - 入口：`tool_permission/manager.py:get_permission_manager().check_permission()` → **`tool_permission/engine.py:PermissionEngine`**。
   - 流程：`_evaluate_expanded()`（按 `meta_tools.py` 展开转发类工具，深度封顶 `META_TOOL_MAX_DEPTH=2`）→ `routing.py` + `shell_structure.py` + `toolguard/command_canonicalize.py`（剥壳并用 tree-sitter AST 拆出 `ORIGINAL` / `UNWRAPPED` / `SUBCOMMAND` 候选）→ 顺序跑 `_build_components()` 注册的 11 个组件（`Injection`、`CommandAllowlist`、`DestructiveWarning`、`HighRiskCommand`、`TieredPolicy`、`HostGuard`、`FileGuard`、`DeletionGuard`、`ImmutableControlPlane`、`NetGuard`、`UndeterminedShellGuard`）→ 按 `deny > ask > undetermined > allow` 合并出 `PermissionResult`。
2. **Windows DLL 防护运行时引擎（位于 `tool_permission/runtime/` + `intercepts/native_call/dll_guard/`）**
   - `dll_guard/manager.py:RuntimeGuardManager` 依赖的是 **`tool_permission/runtime/engine.py:PermissionEngine`**（及 `HostPolicyAdapter`、`runtime/defaults.yaml`、`runtime/grants.py`），**不是**上面 `tool_permission/engine.py` 的那个类。外部通过懒加载属性 `agent_shield.tool_permission.runtime_policy` 访问。
3. **PDP 行为策略引擎与进程守卫（位于 `policy_engine/` + `intercepts/{tool_call,native_call}/`）**
   - 入口：`intercepts/tool_call` 或 `native_call/launch.py:wrap()`（驱动 `process_guard.exe` JSON `native-record/v1` 管道）构造 `agent-event/v1` → `policy_engine/evaluate.py:evaluate()`（或回环服务 `policy_engine/server/decide.py:Decide` / `agent-pdp` CLI）→ `core/orchestrator.py:orchestrate()` 匹配 `BehaviorRule` 与 `ObjectRule` → `core/adjudication.py:adjudicate()` 按四层十级优先级产出 `agent-decision/v1`（详参 `docs/agent_shield-design.md`）。
4. **内容检测独立链路（`detection/` + `intercepts/tool_output/`）**
   - `tool_output/inspect.py` 调 `detection/backends.py` 返回概率性 `GuardrailResult`，与动作裁决零交集。

## 2. 高频改动触点清单（Touchpoints）

- **新增/修改 `tool_permission` 内置命令正则规则**：
  - 改 `tool_permission/toolguard/builtin_rules.py` 的 `_RULES`。
  - **必防 ReDoS 回溯卡死**：该表复杂正则在超长输入上曾发生灾难性回溯；改完**必须跑** `uv run python scripts/probe_slow_rule.py`（有语料时再跑 `scripts/eval_builtin_rules.py`），并在 `tests/toolguard/` 补正反例。
- **新增/修改 `policy_engine`（PDP）内置行为规则**（4 处联动）：
  1. `policy_engine/builtin/catalog.py`：注册规则 ID 的 `DEFAULT_RISK`、`DISPLAY_NAME` 及引用的程序/路径目录表；
  2. `policy_engine/builtin/rules.py`：在 `_WHENS` 中**按风险从高到低**插入（同优先级平手时保留排在前面的规则原因）；
  3. 若新增 `when` 条件谓词，同步在 `policy_engine/core/behavior_schema.py` 加白名单校验、在 `policy_engine/matchers/behavior.py` 实现匹配；
  4. 跑 `tests/policy_engine/builtin/test_rules.py` 与 `test_policy.py`。
- **接入新工具名的分类与参数提取（`tool_permission`）**：
  - Shell 命令入口工具：改 `tool_permission/routing.py`（`_COMMAND_ENTRY_TOOLS` 及方言表）与 `fileguard/tool_categories.py`；若属 `bash -c` / `cmd /c` 类启动器剥壳，改 `toolguard/command_canonicalize.py`。
  - 文件读写工具：在 `tool_permission/fileguard/file_tool_specs.py:_bootstrap_builtin_specs()` 注册 `FileToolSpec(tool, arg, "read"|"write"|"exec")`，并同步 `routing.py:_FILE_TOOLS`。
  - 网络工具与 URL 参数：改 `tool_permission/routing.py:_NETWORK_TOOLS` 与 `tool_permission/netguard/component.py`（`_FETCH_TOOLS` / `_URL_ARG_KEYS`）；内置 URL 规则在 `netguard/builtin_rules.py`，敏感路径基线在 `runtime/defaults.yaml` 与 `fileguard/sensitive_paths.py`。
- **新增任何子包目录**：Flat 布局无自动发现，必须手动把 `agent_shield.<subpkg>` 加进 `agent_shield/pyproject.toml` 的 `[tool.setuptools] packages`；Windows 原生 C/C++ 代码去 `../foundation/agent-security-dll/native/windows/` 改。

## 3. 代码级硬约束与历史绕过防线（勿破坏）

- **`tests/test_import_rules.py` AST 硬拦截**：
  - `agent_shield/__init__.py` 零导出且 `import agent_shield` 不得加载任何子模块。
  - `tool_permission/` 与 `detection/` 内部**禁止绝对自导入**（必须用相对导入 `from .xxx import ...`）；跨子模块只能导入对方根。
  - 直接 `PermissionManager()` 必抛 `RuntimeError`（生产用 `get_permission_manager()`，测试隔离用 `new_permission_manager()`）；`PermissionEngine` 与各 `*GuardComponent` 严禁放进 `tool_permission.__all__`。
- **平行 API 同序展开防旁路（#6499）**：`tool_permission/engine.py` 中 `check_permission` 与 `evaluate_global_policy_directly` 必须共用 `_evaluate_expanded`（含 `register_meta_tool` 内层展开），仅差 `enabled` 短路；只改其一会漏开外层 `defaults` 放行旁路（见 `tests/tool_permission/test_permission_meta_tools.py`）。
- **跨方言命令位锚定防伪装（#6957）**：`toolguard/injection.py` 在 POSIX / CMD / UNKNOWN 方言下叠加了**命令位锚定**（行首 / `;` / `|` / `&` 后）的 PowerShell 规则，防止 `shell_type` 谎报或 Windows 执行侧语法嗅探改道 `powershell.exe`；切勿改成参数位整词匹配（会导致 `grep iex`、`git commit -m "...iex..."` 误报，见 `tests/tool_permission/toolguard/test_injection_cross_dialect.py`）。
- **URL 斜杠折叠单向性**：`netguard/net_urls.py` 中将 `//` 折叠为 `/` **只允许用于 `deny` 规则**（收紧拦截，且 glob 同时测折叠前原文防 `/a/*/b` 漏判），严禁对 `allow` 规则折叠（会意外放宽放行路径）。
- **两套授权数据不可混用**：`tool_permission` 的 `approval_overrides`（支持整命令、剥壳子命令、父目录、域名范围）与 `policy_engine` 的 `grants`（随 `DecisionRequest` 传入、仅精确资源 `allow`、十级优先级位置 4）完全独立。`undetermined` 在两套引擎中均不等于 `allow`。

## 4. 定向验证命令（在仓库根目录执行）

```powershell
# 1. 改过任何 import / __init__.py 必跑（秒级）
$env:PYTHONUTF8="1"; uv run pytest agent_shield/tests/test_import_rules.py -q

# 2. tool_permission 与各 Guard 全套回归
$env:PYTHONUTF8="1"; uv run pytest agent_shield/tests/tool_permission agent_shield/tests/toolguard agent_shield/tests/fileguard agent_shield/tests/netguard agent_shield/tests/hostguard -q

# 3. policy_engine (PDP) 与 Schema 回归
$env:PYTHONUTF8="1"; uv run pytest agent_shield/tests/policy_engine agent_shield/tests/schema -q

# 4. 改过 builtin_rules.py 正则后必跑慢正则回溯探测
$env:PYTHONUTF8="1"; uv run python scripts/probe_slow_rule.py
```
