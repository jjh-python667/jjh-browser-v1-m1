# M1 Architecture Notes — JJH Browser V1.0

## 1. Crate Dependency Topology
- `jjh-domain` -> `serde` (pure domain types, `ProfileState` / `ProcessState` state machine, `ErrorCode`, IPC schema)
- `jjh-platform-win` -> `jjh-domain`, `windows-sys` + `ntdll` (all Win32 unsafe FFI encapsulated here via RAII `OwnedHandle` and `JobObject`)
- `jjh-network` -> `jjh-domain` (`M1DirectNetworkStub` enforcing M2 proxy remains deferred in M1)
- `jjh-kernel` -> `jjh-domain`, `jjh-platform-win`, `sha2`, `serde`, `serde_json` (`KernelAdapter` & `OfficialChromiumAdapter`)
- `jjh-storage` -> `jjh-domain`, `rusqlite (bundled)`, `sha2`, `serde`, `serde_json` (SQLite persistence & audit SHA-256; M4 E2EE deferred)
- `jjh-daemon` -> all workspace crates (`ProcessSupervisor`, `jjh-daemon.exe`, `jjh-m1-runner.exe`)

## 2. Controlled Chromium Spawn Invariants
Executed in `jjh_platform_win::job::JobObject` + `jjh_platform_win::process::spawn_suspended_and_bind_job`:
1. Create anonymous Job Object via `CreateJobObjectW`.
2. Clear `HANDLE_FLAG_INHERIT` and verify `is_inheritable() == false`.
3. Configure `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` via `SetInformationJobObject(JobObjectExtendedLimitInformation)` and read back via `QueryInformationJobObject`.
4. Spawn browser via `CreateProcessW(..., CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT, bInheritHandles=FALSE)` (no `CREATE_BREAKAWAY_FROM_JOB`).
5. Call `AssignProcessToJobObject` while main thread is still suspended.
6. Verify `IsProcessInJob == TRUE` and `GetExitCodeProcess == STILL_ACTIVE`.
7. Call `ResumeThread` and assert `previous_suspend_count == 1`.
8. Poll `QueryInformationJobObject(JobObjectBasicProcessIdList)` with `ERROR_MORE_DATA` dynamic resizing every `100ms` until `Browser + Gpu + (Renderer|Utility)` stay continuously present for `>= 2000ms` (hard timeout `15000ms`).

## 3. Process Boundary Between Daemon & Test Runner
- `jjh-daemon.exe` exclusively owns the `JobObject` handle and `ExclusiveProfileLock` (`jjh.profile.lock`).
- Communication uses an owner-ACL Windows Named Pipe (`SDDL D:(A;;GA;;;OW)(A;;GA;;;SY)`).
- `jjh-m1-runner.exe` receives only PIDs, creation timestamps, roles, and sandbox reports—never a `JobObject` handle.
