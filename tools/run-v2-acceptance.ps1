param(
    [string]$RepoRoot = "D:\Codex\Workspace\jjh-browser-v1-m1",
    [int]$Rounds = 2,
    [string]$ReportPath = "D:\Codex\Workspace\jjh-browser-v1-m1\docs\v2\evidence\v2-real-acceptance.json"
)
# Each jjh-v2-runner round performs >=6 real WM_CLOSE shutdowns of Camoufox (never TerminateJobObject),
# plus force-kill (<5s, process tree gone), cookie persistence and .jjhbak migration checks.
$ErrorActionPreference = "Stop"
$runner = Join-Path $RepoRoot "target\release\jjh-v2-runner.exe"
$daemon = Join-Path $RepoRoot "target\release\jjh-daemon.exe"
if (-not (Test-Path $runner) -or -not (Test-Path $daemon)) {
    throw "Missing release binaries: cargo build --release --bin jjh-app --bin jjh-daemon --bin jjh-v2-runner"
}
Remove-Item $ReportPath -Force -ErrorAction SilentlyContinue
$beforeAg = @(Get-Process -Name Antigravity -ErrorAction SilentlyContinue | Sort-Object Id | ForEach-Object { $_.Id })
$pass = 0; $timeouts = 0
for ($i = 1; $i -le $Rounds; $i++) {
    $out = & $runner --append-log $ReportPath | Select-Object -Last 1
    $code = $LASTEXITCODE
    if ($out -match "WindowCloseTimeout") { $timeouts++ }
    if ($code -eq 0) { $pass++ }
    Write-Output "round $i/$Rounds exit=$code"
}
$afterAg = @(Get-Process -Name Antigravity -ErrorAction SilentlyContinue | Sort-Object Id | ForEach-Object { $_.Id })
$stray = @(Get-Process -Name jjh-daemon, jjh-app, camoufox -ErrorAction SilentlyContinue).Count
$summary = [ordered]@{
    suite = "v2-acceptance-wrapper"
    rounds = $Rounds
    passed = $pass
    window_close_timeouts = $timeouts
    host_antigravity_unchanged = (($beforeAg -join ",") -eq ($afterAg -join ","))
    stray_procs = $stray
}
$summary | ConvertTo-Json
if ($pass -ne $Rounds -or $timeouts -ne 0 -or $stray -ne 0) { exit 1 }
