# jiuwenbox（沙箱服务）代码路标与硬约束

## 1. 核心调用主链路与 4 套 Runtime 真相

请求入口链路：`server/launcher.py` → `server/app.py`（FastAPI 生命周期、`server/auth.py` 全端点 Bearer 鉴权、自定义大线程池 `_DEFAULT_IO_THREADS_FLOOR = 64`）→ `server/routes/{sandbox,policy,proxy,mcp}.py` → `server/sandbox_manager.py:SandboxManager` → `server/runtime/registry.py:resolve_runtime()` 按「请求 `sandbox_runtime` > `JIUWENBOX_RUNTIME_PROFILE` > 平台默认」懒加载以下 4 套后端之一：

1. **`bubblewrap`（Linux 默认，`server/runtime/process.py:BubblewrapRuntime`）**：
   每个沙箱起一个长寿命 `bwrap` 进程跑 `supervisor/sandbox_daemon.py`（含 `server/runtime/warm_pool.py` 预热池）；后续 `exec`、`exec_background`、文件读写与 `file-snapshot` 全走 `supervisor/daemon_ipc.py` 帧协议通信，不再按命令重复起 `bwrap`。策略翻译位于 `supervisor/{bwrap,landlock,seccomp,cgroup,network,filesystem}.py`。
2. **`windows`（Windows 默认，`server/runtime/windows/runtime.py:WindowsRuntime`）**：
   用本地 `jbx-sandbox` 账户做受限令牌两跳启动 suspended runner（`supervisor/win_exec.py`）+ Job Object（`win_job.py`）+ NTFS DACL 与账本回收（`win_acl.py` / `win_acl_ownership.py` / `win_acl_recovery.py`）+ WFP 按 SID 封禁直连并转发回环代理（`win_wfp.py` / `win_proxy.py`）+ Runner DNS Guard 命名管道（`win_dns_guard.py`）+ 可选软删除（`win_softdelete.py` / `win_recycle_broker.py`）。控制面复用 `daemon_ipc.py` 帧协议走本地回环随机 TCP 端口。
3. **`lite`（需显式指定，`server/runtime/lite.py:LiteRuntime` → `enclio/`）**：
   **不经过 `supervisor/`，也不保留常驻 daemon**。只有 `exec`、三个文件辅助方法与 `search` 这几条路径调用 `enclio/_engine.py:LiteSandboxEngine.run()`，每次起一次性隔离进程，仅宿主机工作目录跨调用保留。
4. **`conch`（`server/runtime/conch.py:ConchRuntime` + `server/conch_policy.py`）**：
   包装外部同步 Conch Python SDK（不支持 `stop()`，仅 `create`/`delete`）；环境未安装该 SDK 时显式指定必须直接报错，严禁退回本地运行时。

> 独立子系统：**推理隐私代理**（`server/proxy_manager.py` → `proxy/inference_privacy_proxy.py`）监听独立 TCP 端口，按 `path_prefix` 把沙箱内的占位 key 替换为真实 OpenAI/Anthropic Key。当 policy 顶层仅含 `version`/`name`/`inference_privacy_proxies` 且 `listen_port > 0` 时，`server/app.py` 进入 `_proxy_only_mode = True`（跳过 `SandboxManager` 初始化，沙箱路由一律返 `503`）。

## 2. 高频改动触点清单（Touchpoints）

- **给 Policy YAML 新增一个配置项（全链路 5 步）**：
  1. **Schema 与类型校验**：`src/jiuwenbox/models/policy.py`（`SecurityPolicy` 及子模型；注意整型/数值字段必须显式拦截 `isinstance(value, bool)`，防止 YAML `true` 被 Python 当作 `1`）。
  2. **加载、保留路径校验与合并**：注意**两处**加载逻辑——`src/jiuwenbox/policy/loader.py`（带 `schema_version` 校验）与 `src/jiuwenbox/server/policy_engine.py:PolicyEngine`（含 `load_policy_from_file`、`validate_policy` 及 `merge_policy` 的 `override` / `append` 合并，以及 `server/policy_update_store.py` 持久化）。
  3. **能力声明**（若各 runtime 支持度不同）：`src/jiuwenbox/server/runtime/capabilities.py` 与 `src/jiuwenbox/policy/capabilities.py`。
  4. **后端翻译落地**：Linux 常驻改 `runtime/process.py` + `supervisor/*.py`；Lite 改 `runtime/lite.py` + `enclio/_policy.py`；Windows 改 `runtime/windows/runtime.py` + `supervisor/win_*.py`。
  5. **内置策略样例**：按需同步 `src/jiuwenbox/configs/*.yaml`（如 `default-policy.yaml`、`code-agent-policy.yaml`、`windows-policy.yaml`）。
- **新增 Daemon IPC 操作类型**：
  `supervisor/daemon_ipc.py`（新增 `REQUEST_TYPE_*` 与帧负载）→ 沙箱内端 `supervisor/sandbox_daemon.py` 及 Windows runner `supervisor/win_exec.py` → 宿主端 `runtime/process.py` 与 `runtime/windows/runtime.py`（若 `lite` 支持则同步 `runtime/lite.py`）→ `server/sandbox_manager.py` → `server/routes/sandbox.py` 与 `cli/jiuwenbox.py`。

## 3. 代码级硬坑与安全边界（勿踩、勿误删）

- **跨平台懒导入铁律**：`server/runtime/process.py`、`enclio/_linux.py`、`supervisor/{posix_id,mount_helper,bwrap}.py` 顶层依赖 `grp` / `pwd` / `fcntl` / `os.O_CLOEXEC`。**严禁在 `server/app.py`、`sandbox_manager.py`、`runtime/registry.py` 等跨平台模块顶层直接 import 它们**（必须在函数内或 `sys.platform != "win32"` 分支下延迟导入，否则 Windows 上连 FastAPI app 都无法导入）。
- **沙箱内保留路径 `/jiuwenbox` 禁区**：`PolicyEngine._RESERVED_SANDBOX_PATHS = ("/jiuwenbox",)` 专供 bwrap 挂载沙箱内 launcher 与 `sandbox_daemon.py`。绝不允许用户 policy 的沙箱侧路径落入该子树——否则既会遮蔽 daemon 启动脚本，又会被 `supervisor/landlock.py` 自动塞进 Landlock 放行列表导致沙箱内代码读取运行时内部脚本。
- **两套“默认 Policy”不可混淆**：包内 `configs/default-policy.yaml`（含 `/bin` `/usr` 挂载、`/dev/null`、28 条 seccomp 黑名单）与策略文件缺失时降级的 `SecurityPolicy()` 代码空默认值（零挂载、无 `/dev/null`、无 seccomp、egress 全拒）完全不同；不得破坏 `JIUWENBOX_POLICY_STRICT=1` 在任何策略文件缺失时直接抛 `PolicyFileMissingError` 的语义（回归测试：`tests/unit/test_policy_fallback_regressions.py`）。
- **IPC 失败严禁盲目重放**：
  - `sandbox_manager.py:_is_daemon_ipc_exec_failure` **只准重试“命令执行前 daemon 通道不可用/连接超时”**；执行中途断开绝不能自动重试（可能已跑非幂等命令或触发 OOM）。
  - `supervisor/file_snapshot.py` 必须保持绝对路径校验并**拒绝符号链接与 Windows 重解析点（Junction / Reparse Point）**防宿主机文件逃逸；`compare_replace` 写入传输异常返回 `outcome_unknown` 时调用方不得重放。
- **阻塞 IPC 线程池下限不可改小**：所有对沙箱 daemon 的 IPC 均走 `loop.run_in_executor(None, ...)`；`server/app.py` 将默认线程池下限提到 `_DEFAULT_IO_THREADS_FLOOR = 64`（`JIUWENBOX_IO_THREADS`），改回 Python 默认值会在多沙箱并发时造成队列饥饿假死。
- **UDS 模式无 `host:port` & 默认零落盘**：
  - `JIUWENBOX_LISTEN=unix:///abs/path` 时管理面无 host/port，任何路由、CLI、测试 fixture 严禁无条件按 `:` 切分端点（参看 `tests/conftest.py:_is_uds_endpoint`）。
  - 未传 `--save-logs` / `JIUWENBOX_SAVE_LOGS_DIR` 时必须保持零审计日志文件落盘；Supervisor 输出重定向路径必须限制在 `JIUWENBOX_RUNTIME_LOG_DIR` 直接子项且为 `0600` 普通文件（拒软硬链接）。

## 4. 平台区分的测试验证姿势（实测避坑）

`tests/unit/` **并非全部跨平台**：其中 `test_daemon_ready_path.py`、`test_lite_runtime.py`、`test_mount_helper.py`、`test_runtime_output.py`、`test_warm_pool.py`、`test_bwrap_*.py`、`test_visible_proc.py`、`test_policy_engine_paths.py` 等强依赖 Linux `grp`/`fcntl`/POSIX `Path` 斜杠语义，在 Windows 本机直接跑整目录 `pytest jiuwenbox/tests/unit` 必然在收集或路径断言阶段报错！

- **在 Windows 开发机上验证（按改动模块定向跑）**：
  ```powershell
  # 策略加载降级、代理、限制器、通用契约等跨平台单测
  $env:PYTHONUTF8="1"; uv run pytest jiuwenbox/tests/unit/test_policy_fallback_regressions.py jiuwenbox/tests/unit/test_runtime_contract.py jiuwenbox/tests/unit/test_limits.py jiuwenbox/tests/unit/test_proxy_route_boundaries.py jiuwenbox/tests/unit/test_proxy_secret_masking.py -q

  # Windows 运行时、WFP、ACL 回收、软删除单测
  $env:PYTHONUTF8="1"; uv run pytest jiuwenbox/tests/unit/test_win_acl_recovery.py jiuwenbox/tests/unit/test_win_softdelete_env.py jiuwenbox/tests/unit/test_win_upstream.py jiuwenbox/tests/unit/test_sandbox_wfp_regressions.py jiuwenbox/tests/unit/test_required_workspace_acl.py -q
  ```
- **在 Linux / WSL / 容器内跑全量单测与集成测试**：
  ```bash
  PYTHONUTF8=1 uv run pytest jiuwenbox/tests/unit jiuwenbox/tests/enclio -q
  # 先起好对应策略的 jiuwenbox-server 后再跑集成套件（支持 http:// 与 unix:///）
  ./jiuwenbox/tests/test.sh default --server-endpoint=http://127.0.0.1:8321
  ```
- 接口契约与全部策略 YAML 字段细节查阅 `docs/jiuwenbox_server_api.md` 与 `README_CN.md`。
