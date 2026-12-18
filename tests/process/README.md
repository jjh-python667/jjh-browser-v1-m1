# Process Lifecycle Tests (`tests/process`)
Covers Job Object `KILL_ON_JOB_CLOSE`, `CREATE_SUSPENDED` -> `AssignProcessToJobObject` -> `IsProcessInJob` -> `ResumeThread`, `ERROR_MORE_DATA` dynamic PID list expansion, and handle inheritance isolation.
Implemented in `crates/jjh-platform-win/tests/m1_win32_tests.rs` and `jjh-m1-runner.exe --suite job-pid-expansion | handle-inheritance`.
