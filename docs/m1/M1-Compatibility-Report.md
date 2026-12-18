# M1 Compatibility Report — JJH Browser V1.0

## 1. Host & OS Matrix (`environment.log`)
- **OS**: Microsoft Windows 11 家庭版 (`10.0.26200 Build 26200`, `25H2`, `UBR 6899`, 64-bit)
- **CPU / RAM**: Intel Core i7-10750H (6C/12T), `31.84 GB` RAM
- **VBS / Defender (Read-Only)**: `VBSStatus = 2`, `Defender_AntivirusEnabled = False`

## 2. Nested Job Object Verification
- Agent parent shell runs inside an existing outer Windows Job (`IsProcessInJob_CurrentShell=True, api_ok=True, gle=0`).
- Inside `jjh-daemon.exe`, creating a child `JobObject` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, calling `AssignProcessToJobObject` on `CREATE_SUSPENDED` `msedge.exe`, resuming execution, spawning `14` child processes, and permitting Chromium's own `12` internal sandbox sub-Jobs all succeeded cleanly across `100%` of trials (`outer_job_present: true`, `inner_job_active: true`).

## 3. Browser Binary Audit & Honesty Boundary

| Browser | Path | Version | Authenticode Signature | SHA-256 | M1 Role / Status |
|---|---|---|---|---|---|
| Google Chrome | — | `NOT_INSTALLED` | — | — | Primary M1 Target -> **`BLOCKED (NOT_INSTALLED)`** |
| Upstream Chromium | — | `NOT_INSTALLED` | — | — | Primary M1 Target -> **`BLOCKED (NOT_INSTALLED)`** |
| Microsoft Edge | `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` | `157.0.4341.60` | `Valid` (`Microsoft Corporation`) | `2497874639116D8EDC3DE34B3FD83F72FA099112A5D2A426E1F08FCF39A99612` | **`REAL` Edge Compatibility Experiment** (`10/10`, `20/20`, `10/10`, `10/10`) |
| NexBrowser Kernel | `D:\指纹浏览器\NexBrowser-kernels\154\chrome.exe` | `154.0.8037.57` | `NotSigned` (`TRUST_E_NOSIGNATURE`) | `9B0DD9D2A24E03A42B2D3622DE6346774B493D9AB748F9EC8A016F7D47B0767C` | Third-party fork; excluded from official selection |
