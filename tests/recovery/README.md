# Profile Lock & Second Launch Recovery Tests (`tests/recovery`)
Covers `jjh.profile.lock` exclusive sharing denial during runtime, release on `WM_CLOSE` and `TerminateProcess`, separation from Chromium native locks, and 10/10 same-directory second launch producing a fresh Browser PID.
Implemented in `crates/jjh-platform-win/tests/m1_win32_tests.rs` and `jjh-m1-runner.exe --suite profile-lock-second-launch`.
