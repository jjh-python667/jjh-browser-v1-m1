param(
  [ValidateSet("official", "edge-compat")]
  [string]$Browser = "edge-compat",
  [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$ws = Split-Path -Parent $PSScriptRoot
$ev = Join-Path $ws "docs\m1\evidence"
$work = Join-Path $ev "_runner_work"
New-Item -ItemType Directory -Force -Path $ev, $work | Out-Null

$env:RUSTUP_HOME = "D:\devtools\rust\.rustup"
$env:CARGO_HOME = "D:\devtools\rust\.cargo"
$env:Path = "D:\devtools\rust\.cargo\bin;$env:Path"

Set-Location $ws

if (-not $SkipBuild) {
  cmd /c "cargo fmt --check > `"$ev\build.log`" 2>&1"
  if ($LASTEXITCODE -ne 0) { throw "cargo fmt --check failed" }
  cmd /c "cargo check --workspace --tests --bins >> `"$ev\build.log`" 2>&1"
  if ($LASTEXITCODE -ne 0) { throw "cargo check failed" }
  cmd /c "cargo build --workspace --bins >> `"$ev\build.log`" 2>&1"
  if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
  cmd /c "cargo test --workspace > `"$ev\cargo-test.log`" 2>&1"
  if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }
  cmd /c "cargo clippy --workspace -- -D warnings > `"$ev\clippy.log`" 2>&1"
  if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
}

$runner = Join-Path $ws "target\debug\jjh-m1-runner.exe"
if (-not (Test-Path $runner)) {
  throw "Runner binary not found: $runner"
}

Write-Host "[1/8] Discover installed browsers"
& $runner --suite discover

Write-Host "[2/8] Check official Chrome/Upstream Chromium target"
$offOut = & $runner --suite launch --batch 1 --start-index 0 --browser official --work-dir $work --append-log (Join-Path $ev "official-chromium-probe.log")
Write-Host $offOut

Write-Host "[3/8] Launch 10/10 (2x5) -> $Browser"
& $runner --suite launch --batch 5 --start-index 0 --browser $Browser --work-dir $work --append-log (Join-Path $ev "chromium-launch.log")
& $runner --suite launch --batch 5 --start-index 5 --browser $Browser --work-dir $work --append-log (Join-Path $ev "chromium-launch.log")

Write-Host "[4/8] WM_CLOSE normal close 10/10 (2x5) -> $Browser"
& $runner --suite normal-close --batch 5 --start-index 0 --browser $Browser --work-dir $work --append-log (Join-Path $ev "normal-close-10.log")
& $runner --suite normal-close --batch 5 --start-index 5 --browser $Browser --work-dir $work --append-log (Join-Path $ev "normal-close-10.log")

Write-Host "[5/8] Daemon forced-kill 20/20 & Job membership 20/20 (4x5) -> $Browser"
for ($s = 0; $s -lt 20; $s += 5) {
  & $runner --suite forced-kill --batch 5 --start-index $s --browser $Browser --work-dir $work --append-log (Join-Path $ev "forced-kill-20.log") --job-membership-log (Join-Path $ev "job-membership.log")
}

Write-Host "[6/8] Sandbox Token 10/10 (2x5) -> $Browser"
& $runner --suite sandbox-token --batch 5 --start-index 0 --browser $Browser --work-dir $work --append-log (Join-Path $ev "sandbox-token-10.log")
& $runner --suite sandbox-token --batch 5 --start-index 5 --browser $Browser --work-dir $work --append-log (Join-Path $ev "sandbox-token-10.log")

Write-Host "[7/8] Profile lock 10/10 & second launch 10/10 (2x5) -> $Browser"
& $runner --suite profile-lock-second-launch --batch 5 --start-index 0 --browser $Browser --work-dir $work --append-log (Join-Path $ev "profile-lock-10.log") --second-launch-log (Join-Path $ev "second-launch.log")
& $runner --suite profile-lock-second-launch --batch 5 --start-index 5 --browser $Browser --work-dir $work --append-log (Join-Path $ev "profile-lock-10.log") --second-launch-log (Join-Path $ev "second-launch.log")

Write-Host "[8/8] Job PID dynamic expansion & Handle inheritance audit"
& $runner --suite job-pid-expansion --browser $Browser --work-dir $work --append-log (Join-Path $ev "job-pid-expansion.log")
& $runner --suite handle-inheritance --browser $Browser --work-dir $work --append-log (Join-Path $ev "handle-inheritance.log")
