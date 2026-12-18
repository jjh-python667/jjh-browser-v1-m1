# M1 Process Tree & Job Cleanup Evidence — JJH Browser V1.0

## 1. Observed Multi-Process Tree Sample (`chromium-launch.log`, index=0)
- `daemon_pid`: `47124` (`outer_job_present: true`, `inner_job_active: true`)
- `browser_pid`: `59688` (`msedge.exe 157.0.4341.60`, `Browser`)
- Controlled Job members (`14` processes total, all `in_job: true`):
  - `59688:Browser`, `48556:Crashpad`, `50860:Gpu`, `54688:NetworkService`, `61444:Utility`, and `9` `Renderer` processes (`12896`, `61676`, `57540`, `55264`, `55316`, `50304`, `54752`, `63152`, `63284`).

## 2. Dynamic PID Buffer Expansion (`job-pid-expansion.log`)
- **Synthetic 12-process test**: Initial buffer `initial_capacity=2` triggered `ERROR_MORE_DATA` -> expanded dynamically (`expansion_events: [16]`), returned all `12/12` assigned PIDs, and Job drop terminated all 12 processes.
- **Live Edge 14-process test**: Initial buffer `initial_capacity=2` triggered `ERROR_MORE_DATA` -> expanded dynamically (`expansion_events: [9]` during stabilization polling, followed by full `14` process capture).

## 3. External `TerminateProcess(daemon)` Strong-Kill Cleanup (`forced-kill-20.log` & `job-membership.log`)
- Executed across **20/20** consecutive iterations in 4 independent 5-round batches (`index 0..19`).
- Example batch 0 (`index=0`, `daemon_pid=54724`, `browser_pid=61580`): after waiting `>= 2000ms` continuous `Browser + Gpu + Renderer/Utility` stability, external `jjh-m1-runner.exe` acquired sync handles to all `14` PIDs, terminated Daemon via `TerminateProcess`, verified all `14` handles exited within `5000ms`, cross-checked `CreateToolhelp32Snapshot` `(PID, creation_time_100ns)` with **0 survivors**, and confirmed `jjh.profile.lock` released (`20/20 PASS`).
