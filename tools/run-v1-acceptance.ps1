$ErrorActionPreference = "Stop"
Set-Location 'D:\Codex\Workspace\jjh-browser-v1-m1'

$env:RUSTUP_HOME = 'D:\devtools\rust\.rustup'
$env:CARGO_HOME = 'D:\devtools\rust\.cargo'
$env:Path = "D:\devtools\rust\.cargo\bin;$env:Path"

$evDir = 'docs\v1\evidence'
New-Item -ItemType Directory -Force -Path $evDir | Out-Null
Remove-Item "$evDir\*.log","$evDir\*.json" -Force -ErrorAction SilentlyContinue

$edgeBefore = (Get-Process -Name 'msedge' -ErrorAction SilentlyContinue | Measure-Object).Count

cmd /c "cargo fmt --check > $evDir\fmt-check.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "cargo fmt --check failed" }
cmd /c "cargo clippy --all-targets -- -D warnings > $evDir\clippy.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
cmd /c "cargo test --workspace > $evDir\cargo-test.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }
cmd /c "cargo build --workspace --bins > $evDir\build-debug.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "cargo build debug failed" }
cmd /c "cargo build --release --bin jjh-app --bin jjh-daemon > $evDir\build-release.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "cargo build release failed" }

cmd /c "target\debug\jjh-m1-runner.exe --suite discover > $evDir\discover.json 2>&1"

$tmpWork = "$evDir\_work"
if (Test-Path $tmpWork) { Remove-Item $tmpWork -Recurse -Force }
foreach ($s in @('normal-close','forced-kill','profile-lock-second-launch')) {
    cmd /c "target\debug\jjh-m1-runner.exe --suite $s --batch 2 --browser edge-compat --work-dir $tmpWork --append-log $evDir\m1-core.log >> $evDir\m1-stdout.log 2>&1"
    if ($LASTEXITCODE -ne 0) { throw "M1 suite $s failed" }
}
cmd /c "target\debug\jjh-m1-runner.exe --suite handle-inheritance --browser edge-compat --work-dir $tmpWork --append-log $evDir\m1-core.log >> $evDir\m1-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "M1 handle-inheritance failed" }
cmd /c "target\debug\jjh-m1-runner.exe --suite m2-proxy --browser edge-compat --work-dir $tmpWork --append-log $evDir\m2-proxy.log > $evDir\m2-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "M2 m2-proxy failed" }
cmd /c "target\debug\jjh-m1-runner.exe --suite m3-fingerprint --browser edge-compat --work-dir $tmpWork --append-log $evDir\m3-fingerprint.log > $evDir\m3-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "M3 m3-fingerprint failed" }
cmd /c "target\debug\jjh-m4-runner.exe --browser edge-compat --work-dir $tmpWork --append-log $evDir\m4-concurrency.log > $evDir\m4-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "M4 m4-concurrency failed" }
if (Test-Path $tmpWork) { Remove-Item $tmpWork -Recurse -Force -ErrorAction SilentlyContinue }

# Real M5 Release jjh-app.exe + Web UI API + 2 Concurrent Edge Windows E2E Smoke
cmd /c "py -3 -X utf8 -B tools\m5-e2e-smoke.py target\release\jjh-app.exe $evDir\_m5_tmp $evDir\m5-webui-e2e.json > $evDir\m5-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "M5 E2E smoke failed" }

$edgeAfter = (Get-Process -Name 'msedge' -ErrorAction SilentlyContinue | Measure-Object).Count
$daemonAfter = (Get-Process -Name 'jjh-daemon','jjh-app' -ErrorAction SilentlyContinue | Measure-Object).Count

# Verify protected baseline new-chat-7-accept (299/299)
Push-Location 'D:\Codex\Workspace\2026-11-18\new-chat-7-accept\work\jjh-builds-platform'
cmd /c "py -3 -X utf8 -B tools\verify_delivery_manifest.py --check > D:\Codex\Workspace\jjh-browser-v1-m1\$evDir\new-chat-7-accept-verify.log 2>&1"
$manifestExit = $LASTEXITCODE
Pop-Location
if ($manifestExit -ne 0) { throw "new-chat-7-accept manifest check failed" }

Write-Output "V1_ACCEPTANCE=PASS EDGE=$edgeBefore->$edgeAfter DAEMON_OR_APP_AFTER=$daemonAfter MANIFEST=0"
