# M1 Profile Lock & Recovery Report — JJH Browser V1.0

## 1. Lock Separation Architecture (`jjh-platform-win/src/lock.rs`)
- **JJH Exclusive Lock**: `user-data-dir\jjh.profile.lock` opened exclusively via `CreateFileW` with `dwShareMode = 0` (`FILE_SHARE_NONE`) and non-inheritable handle held by `jjh-daemon.exe`.
- **Chromium Native Lock Audit**: Separately inspects Chromium/Edge native single-instance artifacts (`lockfile`, `Default\LOCK`, `SingletonLock`, `SingletonCookie`, `SingletonSocket`). Native lock status is never conflated with `jjh.profile.lock`.

## 2. Observed 10/10 Lock & Same-Directory Recovery Evidence (`profile-lock-10.log` & `second-launch.log`)
Across 10 consecutive rounds alternating clean close (`wm_close`, even rounds) and Daemon crash kill (`daemon_forced_kill`, odd rounds):
1. While running: second `CreateFileW(dwShareMode=0)` open on `jjh.profile.lock` failed in **10/10** rounds (`ERROR_SHARING_VIOLATION`, `running_second_open_rejected: true`), while native Edge `lockfile` & `Default\LOCK` were observed active (`native_active_lock_during: true`).
2. After exit (`WM_CLOSE` or `TerminateProcess`): `jjh.profile.lock` re-opened exclusively in **10/10** rounds (`jjh_lock_released_between: true`, `chromium_native_active_lock: false`).
3. Same-directory second launch: all **10/10** rounds started a fresh controlled Browser process (`distinct_browser_process: true`, e.g. `pid_1=35564 -> pid_2=39272` on round 0 via `wm_close`; `pid_1=46596 -> pid_2=4876` on round 1 via `daemon_forced_kill`) without process forwarding or profile corruption.
