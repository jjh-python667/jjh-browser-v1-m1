$ErrorActionPreference = "Stop"
Set-Location 'D:\Codex\Workspace\jjh-browser-v1-m1'

$env:RUSTUP_HOME = 'D:\devtools\rust\.rustup'
$env:CARGO_HOME = 'D:\devtools\rust\.cargo'
$env:Path = "D:\devtools\rust\.cargo\bin;D:\devtools\rust\bin;$env:Path"

$evDir = 'docs\v1.5\evidence'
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

# Full V1.0 M1-M5 real-machine regression checks (without touching new-chat-7-accept)
$v1Work = "$evDir\_v1_work"
if (Test-Path $v1Work) { Remove-Item $v1Work -Recurse -Force -ErrorAction SilentlyContinue }
foreach ($s in @('normal-close','forced-kill','profile-lock-second-launch')) {
    cmd /c "target\debug\jjh-m1-runner.exe --suite $s --batch 2 --browser edge-compat --work-dir $v1Work --append-log $evDir\v1-m1-core.log >> $evDir\v1-m1-stdout.log 2>&1"
    if ($LASTEXITCODE -ne 0) { throw "V1 M1 suite $s failed" }
}
cmd /c "target\debug\jjh-m1-runner.exe --suite handle-inheritance --browser edge-compat --work-dir $v1Work --append-log $evDir\v1-m1-core.log >> $evDir\v1-m1-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "V1 M1 handle-inheritance failed" }
cmd /c "target\debug\jjh-m1-runner.exe --suite m2-proxy --browser edge-compat --work-dir $v1Work --append-log $evDir\v1-m2-proxy.log > $evDir\v1-m2-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "V1 M2 m2-proxy failed" }
cmd /c "target\debug\jjh-m1-runner.exe --suite m3-fingerprint --browser edge-compat --work-dir $v1Work --append-log $evDir\v1-m3-fingerprint.log > $evDir\v1-m3-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "V1 M3 m3-fingerprint failed" }
cmd /c "target\debug\jjh-m4-runner.exe --browser edge-compat --work-dir $v1Work --append-log $evDir\v1-m4-concurrency.log > $evDir\v1-m4-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "V1 M4 m4-concurrency failed" }
if (Test-Path $v1Work) { Remove-Item $v1Work -Recurse -Force -ErrorAction SilentlyContinue }

$v1UiTmp = "$evDir\_v1_m5_tmp"
cmd /c "py -3 -X utf8 -B tools\m5-e2e-smoke.py target\release\jjh-app.exe $v1UiTmp $evDir\v1-m5-webui-e2e.json > $evDir\v1-m5-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "V1 M5 WebUI E2E failed" }
if (Test-Path $v1UiTmp) { Remove-Item $v1UiTmp -Recurse -Force -ErrorAction SilentlyContinue }

# V1.5 Real 5-Module Edge Acceptance Runner
$v15Work = "$evDir\_v15_work"
if (Test-Path $v15Work) { Remove-Item $v15Work -Recurse -Force -ErrorAction SilentlyContinue }
cmd /c "target\debug\jjh-v15-runner.exe --browser edge-compat --work-dir $v15Work --append-log $evDir\v15-real-acceptance.json > $evDir\v15-runner-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "jjh-v15-runner failed" }
if (Test-Path $v15Work) { Remove-Item $v15Work -Recurse -Force -ErrorAction SilentlyContinue }

# V1.5 Release jjh-app.exe Web UI API + GeoIP + Sync + Backup/Restore E2E Smoke
$v15UiTmp = "$evDir\_v15_webui_tmp"
cmd /c "py -3 -X utf8 -B tools\v15-webui-e2e.py target\release\jjh-app.exe $v15UiTmp $evDir\v15-webui-e2e.json > $evDir\v15-webui-stdout.log 2>&1"
if ($LASTEXITCODE -ne 0) { throw "v15-webui-e2e failed" }
if (Test-Path $v15UiTmp) { Remove-Item $v15UiTmp -Recurse -Force -ErrorAction SilentlyContinue }

$edgeAfter = (Get-Process -Name 'msedge' -ErrorAction SilentlyContinue | Measure-Object).Count
$daemonAfter = (Get-Process -Name 'jjh-daemon','jjh-app' -ErrorAction SilentlyContinue | Measure-Object).Count
$edgeDelta = [Math]::Max(0, $edgeAfter - $edgeBefore)

if ($daemonAfter -ne 0 -or $edgeDelta -ne 0) { throw "Stray processes detected: edgeDelta=$edgeDelta daemonAfter=$daemonAfter" }

# Protected baseline new-chat-7-accept check (strictly unweakened)
Push-Location 'D:\Codex\Workspace\2026-11-18\new-chat-7-accept\work\jjh-builds-platform'
cmd /c "py -3 -X utf8 -B tools\verify_delivery_manifest.py --check > D:\Codex\Workspace\jjh-browser-v1-m1\$evDir\new-chat-7-accept-verify.log 2>&1"
$manifestExit = $LASTEXITCODE
Pop-Location

Write-Output "V15_SUITES=PASS EDGE=$edgeBefore->$edgeAfter EDGE_DELTA=$edgeDelta DAEMON_OR_APP_AFTER=$daemonAfter BASELINE_MANIFEST_EXIT=$manifestExit"
if ($manifestExit -ne 0) {
    throw "new-chat-7-accept baseline manifest check returned exit $manifestExit (see $evDir\new-chat-7-accept-verify.log)"
}
