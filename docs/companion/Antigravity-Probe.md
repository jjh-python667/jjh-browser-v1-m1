# Stage 0 — Antigravity Companion & `jjhbuilds` Compatibility Probe

**Date:** 2026-11-19  
**Host OS:** Windows 11 Home (Standard User `S-1-16-8192`, zero UAC)  
**Workspace:** `D:\Codex\Workspace\jjh-browser-v1-m1`

---

## 1. `jjhbuilds` Host Controller Compatibility Contract (Read-Only Audit)

- Checked `D:\Codex\Workspace\2026-11-18\new-chat-*\work\jjh-builds-platform` and `D:\Codex\Workspace\jjh-builds-platform*` strictly read-only (`v40_browser.py`, `v40_control_plane.py`, `d_runtime.py`). No files in `jjhbuilds` or `new-chat-7-accept` were modified.
- Audited `crates/jjh-app/src/main.rs` to lock 100% backward compatibility:
  - CLI flags preserved: `--version`, `--data-dir <path>`, `--port <u16>`, `--browser <official-only|compat>`, `--no-open`, `--ready-file <path>`.
  - Strict loopback binding preserved: `127.0.0.1:<port>` (never `0.0.0.0`).
  - Ready JSON schema (printed to stdout and written to `--ready-file`) preserved:
    `ok`, `bind_host`, `port`, `base_url`, `auth_url`, `token`, `data_dir`, `allow_edge_compat`.
  - Auth & CSRF protection preserved: `Authorization: Bearer <token>` + `Origin`/`Host` loopback check on `/api/*`.
  - Existing V1 / V1.5 / V2 REST routes and `ProfileManager` SQLite schema remain backward compatible via additive `ALTER TABLE` / `#[serde(default)]`.

---

## 2. Antigravity Binary Discovery & Signature Inspection

- **Auto-discovered executable:** `D:\devtools\Antigravity\Antigravity.exe`
- **Fallback discovery paths:** Start Menu shortcut `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Antigravity.lnk`, `%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe`.
- **PE Version Info (`Get-Item ...VersionInfo`):**
  - `ProductName`: `Antigravity`
  - `CompanyName`: `Google`
  - `FileVersion`: `2.29.0` (`2.29.0.0`)
- **Authenticode (`Get-AuthenticodeSignature`):**
  - `Status`: `NotSigned` (`The file D:\devtools\Antigravity\Antigravity.exe is not digitally signed`)
- **Trust Policy Design:**
  - **Browsers (`msedge.exe`, `chrome.exe`, `camoufox.exe`):** remain 100% strict (`TrustedAuthenticode` or `PinnedOpenSource` SHA-256). Zero relaxation.
  - **Companion (`Antigravity.exe`):** runs `inspect_binary_version_and_trust` (`WinVerifyTrust`) + PE `ProductName == "Antigravity"` + `CompanyName == "Google"` + SHA-256 computation. If `WinVerifyTrust` is valid -> `TrustedAuthenticode`; if `NotSigned` (as observed on local `2.29.0`) -> allowed under explicit `LocalBinaryPinned` (`UNVERIFIED_UNSIGNED_LOCAL_PINNED`, SHA-256 pinned & surfaced in diagnostics) rather than falsely claiming Authenticode validity. Unrelated binaries are rejected.

---

## 3. Empirical Launch, Proxy & Isolation Probe (`task-4695`, `task-4696`)

### Key CLI & Environment Findings
1. **Flag syntax & inherited env hygiene:**
   - Launching `Antigravity.exe` from an Antigravity-hosted environment without stripping inherited `ANTIGRAVITY_*` / `CHROME_DEVTOOLS_MCP_JS` variables and using space-separated `--user-data-dir <path>` failed with:
     `process_singleton_win.cc:318: Lock file can not be created (0x20)`.
   - Using `=` flag syntax (`--user-data-dir="<path>" --extensions-dir="<path>" --no-first-run --new-window`) **and** stripping inherited `ANTIGRAVITY_AGENT`, `ANTIGRAVITY_AGENTAPI_EXE`, `ANTIGRAVITY_APP_DATA_DIR`, `ANTIGRAVITY_CONVERSATION_ID`, `ANTIGRAVITY_CSRF_TOKEN`, `ANTIGRAVITY_LS_ADDRESS`, `ANTIGRAVITY_LS_VERSION`, `ANTIGRAVITY_PROJECT_ID`, `ANTIGRAVITY_SOURCE_METADATA`, `ANTIGRAVITY_TRAJECTORY_ID`, `CHROME_DEVTOOLS_MCP_JS` cleanly launched a completely isolated 4-process Antigravity tree (`app_storage.json`, `lockfile`, `logs/main.log`, `logs/language_server.log`, `Cache/*` written strictly inside `<profile>/companions/antigravity/user-data`).
   - Setting `ANTIGRAVITY_APP_DATA_DIR=<profile>/companions/antigravity/gemini-data` further prevents collision with the host session's `.gemini/antigravity` directory.
2. **Proxy Routing (`--proxy-server=http://127.0.0.1:<port>` + `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`):**
   - Observed `PROXY_HITS=27` real HTTPS `CONNECT` requests through the local loopback proxy stub within 9 seconds:
     - `CONNECT redirector.gvt1.com:443 HTTP/1.1`
     - `CONNECT www.googleapis.com:443 HTTP/1.1`
     - `CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1`
   - `NO_PROXY=127.0.0.1,localhost` and `--proxy-bypass-list=127.0.0.1;localhost` keep local loopback IPC/UI unaffected.
3. **Host Process Safety:**
   - Host `Antigravity.exe` had 7 active PIDs (`48260,48932,49496,52928,53488,54544,58768`) before probe.
   - Closing only the probe's Job/descendant PIDs left `HOST_PIDS_UNCHANGED=True` (all 7 host PIDs intact).

---

## 4. Honest Isolation Matrix

| Resource / Surface | Classification | Observed Evidence |
| --- | --- | --- |
| Electron `user-data` (`app_storage.json`, `lockfile`, `Cache`, `logs\main.log`, `logs\language_server.log`) | **REAL** | Written exclusively under `--user-data-dir="<profile>\companions\antigravity\user-data"`. |
| Extensions (`--extensions-dir`) | **REAL** | Isolated under `<profile>\companions\antigravity\extensions`. |
| Host `%APPDATA%\Antigravity` | **REAL** | Timestamp unchanged before/after probe (`2026-11-18T08:57:00.8733127Z`). |
| Host `%USERPROFILE%\.gemini\antigravity` | **REAL** | Timestamp unchanged before/after probe when `ANTIGRAVITY_*` stripped & `ANTIGRAVITY_APP_DATA_DIR` redirected. |
| Windows Credential Manager (`cmdkey /list`) | **REAL** | `CMDKEY_DELTA=0`. |
| HTTP/HTTPS Proxy Routing | **REAL** | `PROXY_HITS=27` (`googleapis.com`, `gvt1.com`) routed through `127.0.0.1:<port>` without plaintext credentials in CLI/env. |
| `%USERPROFILE%\.gemini\antigravity-ide` & Dev Toolchain (`USERPROFILE`, `D:\devtools\rust`) | **OS_SHARED** | `USERPROFILE` is intentionally preserved so `cargo`/`rustup` and user dev tools remain usable inside the isolated Antigravity workspace. |
