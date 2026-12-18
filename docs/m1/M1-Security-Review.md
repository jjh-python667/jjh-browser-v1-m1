# M1 Security Review — JJH Browser V1.0

## 1. Red-Line Compliance Audit
- **Privilege Level**: Standard non-admin user (`S-1-16-8192 Medium Mandatory Level`, Administrators group deny-only). Zero UAC elevation.
- **No Forbidden Mechanisms**:
  - Zero DLL injection, `CreateRemoteThread`, `SetWindowsHookEx`, `ReadProcessMemory` / cross-process memory modification, or kernel drivers.
  - Windows Defender & HVCI settings left untouched (read-only inspected in `environment.log`).
  - Zero `CREATE_BREAKAWAY_FROM_JOB`, zero `--no-sandbox`, zero `--remote-debugging-port` / CDP switches (rejected in `jjh-kernel` both statically and via unit test `forbids_no_sandbox_and_cdp_switches`).
  - Zero credentials/cookies/tokens passed via command line or logs.
  - Named Pipe IPC created with strict owner/SYSTEM DACL (`SDDL D:(A;;GA;;;OW)(A;;GA;;;SY)`).

## 2. Handle Inheritance & Job Leak Proof (`handle-inheritance.log`)
1. `child_bInheritHandles_FALSE` (PID `27404`): `bInheritHandles=FALSE` under Job -> inspected `44` handles, `inheritable_handles_count = 0`, `job_handles_count = 0`.
2. `child_STARTUPINFOEX_HANDLE_LIST_whitelist` (PID `55888`): `STARTUPINFOEXW` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (whitelisted NUL stdio only) -> `daemon_job_inheritable = false`, inspected `43` handles, `job_handles_count = 0`.
3. `live_browser_and_runner_audit`:
   - `jjh-m1-runner.exe` (PID `49912`): `runner_job_handles_count = 0` (confirms Test Runner never holds a Job Object handle).
   - Live `msedge.exe` Browser (PID `53924`): `2254` total handles, `12` Chromium internal sandbox Job handles, **`browser_leaked_managing_job_handles = 0`** (verified via `QueryInformationJobObject` that none manage `browser_pid`, proving Daemon's outer Job handle never entered Browser).

## 3. Native Sandbox Token Hard Evidence (`sandbox-token-10.log`)
Across `10/10` rounds on Edge `157.0.4341.60` child processes queried with `PROCESS_QUERY_LIMITED_INFORMATION` + `TOKEN_QUERY`:
- Every `Renderer` process (`9` per launch) verified with **`TokenIntegrityLevel = S-1-16-0` (`Untrusted`, `RID = 0`)** AND **`TokenIsAppContainer = true`**.
- Every `Utility` process verified with **`TokenIntegrityLevel = S-1-16-0` (`Untrusted`, `RID = 0`)**.
- Note: `NetworkService` runs at `Medium` (`S-1-16-8192`) in Edge `157` on Windows 11 Home (faithfully logged as `sandbox_verified: false` without altering or suppressing the record).
