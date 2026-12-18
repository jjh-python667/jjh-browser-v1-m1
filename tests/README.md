# M1 Integration Test Categories

Cargo workspace unit & Win32 integration tests live under `crates/*/src` and `crates/jjh-platform-win/tests/m1_win32_tests.rs`.
Real multi-process browser M1 acceptance suites are executed via `jjh-m1-runner.exe` (in short batches):

- `tests/process/` — Job Object `KILL_ON_JOB_CLOSE`, `CREATE_SUSPENDED` ordering, PID dynamic expansion, handle inheritance checks
- `tests/chromium/` — Browser binary discovery, Authenticode signature, SHA-256, `--no-sandbox` forbidden check, 10/10 launch & `WM_CLOSE`
- `tests/crash/` — Independent Test Runner external `TerminateProcess(daemon)` 20/20 clean termination verification
- `tests/sandbox/` — Real Win32 `TokenIntegrityLevel` & `TokenIsAppContainer` 10/10 verification on Renderer/Utility processes
- `tests/recovery/` — `jjh.profile.lock` + Chromium native lock separation & 10/10 same-directory second launch
