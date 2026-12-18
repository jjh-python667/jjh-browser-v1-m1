# M1 Implementation Report — JJH Browser V1.0 (Rev.1.1 FINAL)

- **Workspace**: `D:\Codex\Workspace\jjh-browser-v1-m1`
- **Target Host**: Windows 11 Home (`10.0.26200 Build 26200`, DisplayVersion `25H2`, UBR `6899`, 64-bit, `31.84 GB` RAM)
- **Execution Privilege**: Non-admin standard user (`Mandatory Label\Medium Mandatory Level`, Administrators deny-only)
- **Toolchain**: `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`, `rustfmt 1.11.0-stable`, `clippy 0.1.100` (installed user-space on `D:\devtools\rust`)

## 1. Delivered 6-Crate Workspace & Components
1. `crates/jjh-domain` — Profile/Process state machine, `BrowserKind`, `ErrorCode`, IPC protocol, evidence data models (unit tests: 2/2 PASS).
2. `crates/jjh-platform-win` — Win32 RAII handles, Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), `CreateProcessW(CREATE_SUSPENDED)` + `AssignProcessToJobObject` -> `IsProcessInJob` -> `ResumeThread`, `ERROR_MORE_DATA` dynamic PID expansion, `EnumWindows` + `SendMessageTimeoutW(WM_CLOSE)`, kernel Token inspection (`TokenIntegrityLevel`, `TokenIsAppContainer`), `NtQueryInformationProcess(ProcessHandleInformation)` leak audit, `WinVerifyTrust`, `ExclusiveProfileLock`, owner-ACL Named Pipe (Win32 integration tests: 3/3 PASS).
3. `crates/jjh-network` — M1 direct-local network boundary stub keeping M2 proxy deferred (unit test: 1/1 PASS).
4. `crates/jjh-kernel` — `KernelAdapter` & `OfficialChromiumAdapter` with Authenticode trust check, SHA-256 hashing, non-sensitive preferences, mandatory `--no-first-run --no-default-browser-check`, hard rejection of `--no-sandbox` and CDP flags, and strict non-substitution between official Chrome/Chromium and Edge/third-party forks (unit test: 1/1 PASS).
5. `crates/jjh-storage` — SQLite (`rusqlite` bundled) profile metadata, audit trail with SHA-256 digest, and config integrity persistence (unit test: 1/1 PASS).
6. `crates/jjh-daemon` — `ProcessSupervisor`, `jjh-daemon.exe` IPC test supervisor, and independent external `jjh-m1-runner.exe` (unit test: 1/1 PASS).
7. `apps/desktop/README.md` — Minimal placeholder (no frontend/Tauri UI built in M1).

## 2. Mandatory M1 Section 15 Checklist Answers

1. **是否真正运行了 Google Chrome 或上游 Chromium？**  
   **否 — 宿主机未安装，状态明确标为 `BLOCKED`。**  
   实机探测结果（`docs/m1/evidence/environment.log`、`docs/m1/evidence/official-chromium-probe.log`）：宿主机无 Google Chrome（签名版 `chrome.exe`）且无官方上游 Chromium；`D:\指纹浏览器\NexBrowser-kernels\154\chrome.exe`（`154.0.8037.57`，`NotSigned`）属第三方指纹浏览器内核，已禁止冒充官方上游 Chromium。全套实机矩阵基于系统已安装并签名的 **Microsoft Edge `157.0.4341.60`** 执行 **兼容性实验（标注 `REAL (Edge Compat)`）**，且 `OfficialChromiumAdapter` 在默认 `--browser official` 模式下诚实拒绝替代并返回退出码 `3` (`BrowserNotInstalled` / `BLOCKED`)。
2. **是否使用 Windows Home 普通用户权限？**  
   **是 (`REAL`)。** 全程未提权，令牌为 `Medium Mandatory Level (S-1-16-8192)` 且 `S-1-5-32-544` 为 `Group used for deny only`。
3. **Chromium 是否保持原生沙箱？**  
   **是 (`REAL`)。** 严禁且在 `jjh-kernel` 单元测试与运行时硬拒绝 `--no-sandbox`；所有受测渲染进程实测处于 `Untrusted` (`S-1-16-0`) + `AppContainer=TRUE`。
4. **是否实现 `CREATE_SUSPENDED` 后再分配 Job？**  
   **是 (`REAL`)。** `spawn_suspended_and_bind_job` 以 `CREATE_SUSPENDED` 创建挂起进程后调用 `AssignProcessToJobObject` 并以 `IsProcessInJob` 核验为 `TRUE`，最后在 `ResumeThread` 时核对原挂起计数严格为 `1`。
5. **Job Object 嵌套是否实际成功？**  
   **是 (`REAL`)。** 启动环境实测外层进程已在 Job 中（`IsProcessInJob_CurrentShell=True`, `gle=0`），Daemon 创建内层 `KILL_ON_JOB_CLOSE` Job 并成功纳管全部 14 个 Edge 进程树成员；Browser 自身同时维护约 12 个内部沙箱 Job 供子进程使用。
6. **正常关闭是否真正使用 `WM_CLOSE`？**  
   **是 (`REAL`)。** 仅使用 `EnumWindows` + `GetWindowThreadProcessId` + `SendMessageTimeoutW(..., WM_CLOSE, ...)`，`10/10` 轮全部正常退出，零次使用 `TerminateJobObject` 冒充。
7. **20 次 Daemon 强杀是否全部完成？**  
   **是 (`REAL`)。** 由不持有 Job 句柄的独立进程 `jjh-m1-runner.exe` 分 `4×5` 批次调用 `TerminateProcess(daemon)` 强杀 `20/20` 次（每次均在进程树稳定满 2 秒后执行），5 秒内句柄等待与 `CreateToolhelp32Snapshot` `(PID, creation_time)` 双重交叉核验均零残留。
8. **是否取得真实 Renderer/Utility Token 证据？**  
   **是 (`REAL`)。** 通过最小权限 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `OpenProcessToken(TOKEN_QUERY)` + `GetTokenInformation` 在 `10/10` 轮采集到真实 `Untrusted (S-1-16-0, RID=0)` 与 `TokenIsAppContainer=true`（Renderer）及 `Untrusted`（Utility）。
9. **Profile 锁是否释放？**  
   **是 (`REAL`)。** `10/10` 轮在 `WM_CLOSE` 与 `TerminateProcess` 两种退出路径后均成功释放独占锁 `jjh.profile.lock`，运行期间二次独占打开全部被 Win32 `ERROR_SHARING_VIOLATION (32)` 拒绝。
10. **同一 Profile 是否成功重新启动？**  
    **是 (`REAL`)。** 锁释放后对同一 `user-data-dir` 二次启动 `10/10` 全部成功，产生全新受控 Browser PID 且存活稳定，未被转发至旧进程。
11. **是否存在任何未解决的 P0/P1？**  
    **存在环境阻塞项，无代码功能性 P0/P1：** 宿主机未安装官方 Google Chrome / 上游 Chromium，导致官方 Chrome 实机签收目前为 **`BLOCKED`（待宿主机安装官方 Chrome 后使用 `tools/run-m1-acceptance.ps1 -Browser official` 一键补测）**；本机全部 Windows 11 Home / Job / Sandbox / Close / Forced-Kill / Lock 机制已在 Edge `157.0.4341.60` 实机与 Win32 集成测试上全部验证通过。

## 3. Protected Baselines Verification
- `D:\Codex\Workspace\jjh-builds-platform-v261` (270 files) — Untouched.
- `D:\Codex\Workspace\2026-11-18\new-chat-7\work\jjh-builds-platform` (`SHA256SUMS.txt = 78A94EC6...`) — Untouched.
- `D:\Codex\Workspace\2026-11-18\new-chat-7-accept\work\jjh-builds-platform` (`SHA256SUMS.txt = 19F871A2...`) — Untouched.
- Git operations (`commit`, `push`, `merge`, `reset`, `clean`) — Zero executed.
