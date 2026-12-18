# M1 Test Report — JJH Browser V1.0

All outputs below were collected on `Windows 11 Home 10.0.26200.6899` under standard non-admin user privileges. Logs live under `docs/m1/evidence/`.

## 1. Static & Cargo Workspace Gate

| Check | Command | Exit Code | Result | Classification | Log Path |
|---|---|---:|---|---|---|
| Format Check | `cargo fmt --check` | `0` | Passed (0 diffs) | `REAL` | `docs/m1/evidence/build.log` |
| Workspace Compile | `cargo check --workspace --tests --bins` | `0` | 6 crates clean | `REAL` | `docs/m1/evidence/build.log` |
| Binaries Build | `cargo build --workspace --bins` | `0` | Built `jjh-daemon.exe`, `jjh-m1-runner.exe` | `REAL` | `docs/m1/evidence/build.log` |
| Workspace Tests | `cargo test --workspace` | `0` | 13 passed / 0 failed across 6 crates (post-hardening) | `REAL` | `docs/m1/evidence/cargo-test.log` |
| Clippy Lint | `cargo clippy --workspace --all-targets -- -D warnings` | `0` | 0 warnings | `REAL` | `docs/m1/evidence/clippy.log` |

## 2. Browser Target Selection Matrix

| Target | Command / Probe | Outcome | Classification | Log Path |
|---|---|---|---|---|
| Official Google Chrome / Upstream Chromium | `jjh-m1-runner.exe --suite launch --browser official` & `winget install Google.Chrome --scope user` | Not installed; user-scope non-elevated install unsupported (winget exit `-1978335216`) | `BLOCKED` | `docs/m1/evidence/official-chromium-probe.log` |
| Microsoft Edge (`157.0.4341.60`, Signed Microsoft Corp) | `jjh-m1-runner.exe --browser edge-compat` | Full M1 + post-hardening regression passed | `REAL` (Edge Compat) | See Section 3 & `docs/m1/evidence/m1-hardening-verify.log` |

## 3. Real-Machine Acceptance Matrix (`MicrosoftEdge 157.0.4341.60`)

> Explicit classification: Every row below ran real processes on Windows 11 Home with `msedge.exe` (`--browser edge-compat`). They verify Windows Job/Token/Lock/WM_CLOSE mechanisms end-to-end and **are NOT claimed as Google Chrome PASS**.

| Acceptance Item | Batches | Passed / Req | Exit Codes | Classification | Log Path |
|---|---|---|---|---|---|
| Normal Launch | 2 × 5 | `10 / 10` | `0, 0` | `REAL` | `docs/m1/evidence/chromium-launch.log` |
| Normal Close (`WM_CLOSE`) | 2 × 5 | `10 / 10` | `0, 0` | `REAL` | `docs/m1/evidence/normal-close-10.log` |
| Daemon Forced Kill (`TerminateProcess`) | 4 × 5 | `20 / 20` | `0, 0, 0, 0` | `REAL` | `docs/m1/evidence/forced-kill-20.log` |
| Job Membership Verification | Paired 4 × 5 | `20 / 20` (`all_in_job: true`) | `0` | `REAL` | `docs/m1/evidence/job-membership.log` |
| Native Sandbox Token Evidence | 2 × 5 | `10 / 10` | `0, 0` | `REAL` | `docs/m1/evidence/sandbox-token-10.log` |
| Profile Lock Release (`jjh.profile.lock`) | 2 × 5 | `10 / 10` | `0, 0` | `REAL` | `docs/m1/evidence/profile-lock-10.log` |
| Same-Dir Second Launch (Fresh PID) | Paired 2 × 5 | `10 / 10` | `0, 0` | `REAL` | `docs/m1/evidence/second-launch.log` |
| Job PID List Dynamic Expansion (`ERROR_MORE_DATA`) | 1 × 2 cases | `2 / 2` | `0` | `REAL` | `docs/m1/evidence/job-pid-expansion.log` |
| Handle Inheritance Isolation Audit | 1 × 3 cases | `3 / 3` | `0` | `REAL` | `docs/m1/evidence/handle-inheritance.log` |
