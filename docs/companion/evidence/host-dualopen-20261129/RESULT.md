# Host-open Antigravity A/B dual-instance acceptance

- Result: **PASS** (isolation)
- Observed at: 2026-11-29 13:43:36 Asia/Shanghai (UTC+8)
- Machine: <REDACTED_HOST> (<REDACTED_MACHINE_GUID>)
- Binary: `D:\devtools\Antigravity\Antigravity.exe`
- Test root: `D:\Codex\Workspace\jjh-browser-v1-m1\data\host-dualopen-20261129`

## 1) Local-exec allow root

**Not added.** Grok Bot file tools use a single root: env `SAND_LOCAL_EXEC_ROOT`, else `SAND_AGENT_PROJECT_DIR`, else the user homedir. Both env vars are unset, so the live root is `<USERPROFILE>`. Settings -> Computer -> 本地执行 (anchor `local-execution`) is the always/ask/never permission control, already `always` in `.grokbot\settings.json`. There is no official multi-root allow list / API. Changing the single root to `D:\Codex\Workspace\jjh-browser-v1-m1` would lock Read/file tools out of the home directory, so it was not changed.

Verification:
- Read on `D:\Codex\Workspace\jjh-browser-v1-m1\README.md`: refused (outside allowed local-exec root)
- Shell on that tree: OK (Test-Path / Get-ChildItem / Get-Content)
- This report is also copied under `<USERPROFILE>\.grokbot\jjh-browser-host-dualopen-20261129\` so Read can open it

## 2) Host-open A/B acceptance

Host was not already running; this task started it at 13:38:54 Asia/Shanghai (UTC+8) with default profile and Machine+User env, no `--user-data-dir`, no inherited `ANTIGRAVITY_*`. Host stayed running while A and B were launched.

| Instance | Launch | Root PID | Observed PIDs | user-data-dir | 0x20 | Landed on host |
|---|---|---|---|---|---|---|
| Host | default exe, no custom user-data-dir | 40560 | 40560, 49008, 33808, 52368 | `<USERPROFILE>\AppData\Roaming\Antigravity` | no | n/a (host) |
| A | quoted `--user-data-dir=` / `--extensions-dir=`, stripped `ANTIGRAVITY_*` and `CHROME_DEVTOOLS_MCP_JS`, `ANTIGRAVITY_APP_DATA_DIR` redirected | 38572 | 38572, 50272, 46252, 50748 | `...\A\user-data` | no | no |
| B | same method as A | 50352 | 50352, 38880, 43664, 47792 | `...\B\user-data` | no | no |

- Host PIDs at script baseline (13:39:15) and after A/B (13:41:51) were identical: 40560 / 49008 / 33808 / 52368. Host root PID 40560 kept.
- Host `app_storage.json` mtime stayed 2026-11-28 20:31:17; A/B wrote their own 40-byte `app_storage.json` and lockfiles under dedicated test dirs.
- No `process_singleton_win.cc` / `Lock file can not be created (0x20)` hits in host/A/B logs or redirected stdio.
- Production code was not changed. Real host login state was not used for A/B. Edge processes from the other task were not touched. Host was not force-killed.

### Caveat (not 0x20)

Host, A, and B all logged: `Failed to start host bridge server: listen UNKNOWN: unknown error 127.0.0.1`. Host still formed a 4-process tree with a lockfile; A and B did likewise in isolated directories. This is recorded honestly and is separate from singleton-lock collision.

## Evidence paths

- `D:\Codex\Workspace\jjh-browser-v1-m1\data\host-dualopen-20261129\evidence\`
- `D:\Codex\Workspace\jjh-browser-v1-m1\docs\companion\evidence\host-dualopen-20261129\`
- `<USERPROFILE>\.grokbot\jjh-browser-host-dualopen-20261129\` (inside the live local-exec root)
