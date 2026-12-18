param(
    [string]$RepoRoot = "D:\Codex\Workspace\jjh-browser-v1-m1",
    [string]$ReportPath = "D:\Codex\Workspace\jjh-browser-v1-m1\docs\companion\evidence\companion-acceptance.json"
)

$ErrorActionPreference = "Stop"
$appExe = Join-Path $RepoRoot "target\release\jjh-app.exe"
$daemonExe = Join-Path $RepoRoot "target\release\jjh-daemon.exe"
if (-not (Test-Path $appExe) -or -not (Test-Path $daemonExe)) {
    throw "Release binaries missing: run cargo build --release --bin jjh-app --bin jjh-daemon first"
}

$workDir = Join-Path $RepoRoot "docs\companion\evidence\_acc_work"
Remove-Item $workDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $workDir -Force | Out-Null
New-Item -ItemType Directory -Path (Split-Path $ReportPath -Parent) -Force | Out-Null

# 1. Record host Antigravity PIDs & host %USERPROFILE%\.gemini snapshot BEFORE (NEVER globally kill Antigravity.exe!)
$beforeAg = @(Get-Process -Name Antigravity -ErrorAction SilentlyContinue | Sort-Object Id | ForEach-Object { "$($_.Id):$($_.StartTime.Ticks)" })
$hostGeminiRoot = Join-Path $env:USERPROFILE ".gemini"
$activeHostConvId = $env:ANTIGRAVITY_CONVERSATION_ID

function Get-HostGeminiSnapshot {
    $map = @{}
    if (Test-Path $hostGeminiRoot) {
        Get-ChildItem -Path $hostGeminiRoot -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $rel = $_.FullName.Substring($hostGeminiRoot.Length + 1)
            $map[$rel] = "$($_.Length)|$($_.LastWriteTimeUtc.Ticks)"
        }
    }
    return $map
}

function Compare-HostGeminiSnapshots($before, $after) {
    $added = @()
    $modified = @()
    $ignoredHostActive = @()
    $hostActiveMeta = @(
        "antigravity\agyhub_summaries_proto.pb",
        "antigravity\conversation_summaries.db",
        "antigravity\conversation_summaries.db-wal",
        "antigravity\conversation_summaries.db-shm"
    )
    foreach ($k in $after.Keys) {
        $isChanged = (-not $before.ContainsKey($k)) -or ($before[$k] -ne $after[$k])
        if (-not $isChanged) { continue }
        if ($activeHostConvId -and (($k -like "*$activeHostConvId*") -or ($hostActiveMeta -contains $k))) {
            $ignoredHostActive += $k
            continue
        }
        if (-not $before.ContainsKey($k)) {
            $added += $k
        } else {
            $modified += $k
        }
    }
    return @{
        Added = @($added | Sort-Object)
        Modified = @($modified | Sort-Object)
        IgnoredHostActive = @($ignoredHostActive | Sort-Object)
    }
}

$geminiSnapBefore = Get-HostGeminiSnapshot

# Start two tiny loopback HTTP echo/proxy stubs using background PowerShell jobs
# Actually, let's start a tiny HTTP/CONNECT proxy stub via .NET TcpListener in a background runspace
function Start-LoopbackProxyStub {
    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $state = [hashtable]::Synchronized(@{ Stop = $false; Hits = 0; Listener = $listener })
    $null = $ps.AddScript({
        param($st)
        while (-not $st.Stop) {
            if ($st.Listener.Pending()) {
                $c = $st.Listener.AcceptTcpClient()
                $st.Hits++
                try {
                    $s = $c.GetStream()
                    $s.ReadTimeout = 300
                    $buf = New-Object byte[] 512
                    $n = $s.Read($buf, 0, $buf.Length)
                    $txt = [System.Text.Encoding]::ASCII.GetString($buf, 0, $n)
                    if ($txt.StartsWith("CONNECT ")) {
                        $resp = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 502 Stub Tunnel`r`nConnection: close`r`n`r`n")
                        $s.Write($resp, 0, $resp.Length)
                    } else {
                        $body = "JJH_COMPANION_OK"
                        $resp = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body")
                        $s.Write($resp, 0, $resp.Length)
                    }
                } catch {}
                $c.Close()
            } else {
                Start-Sleep -Milliseconds 30
            }
        }
        $st.Listener.Stop()
    }).AddArgument($state)
    $handle = $ps.BeginInvoke()
    return @{ Port = $port; State = $state; Ps = $ps; Rs = $rs; Handle = $handle }
}

$stubA = Start-LoopbackProxyStub
$stubB = Start-LoopbackProxyStub
$readyFile = Join-Path $workDir "ready.json"
$dataDir = Join-Path $workDir "data"
$wsDirA = Join-Path $workDir "ws_a"
$wsDirB = Join-Path $workDir "ws_b"
New-Item -ItemType Directory -Path $wsDirA, $wsDirB -Force | Out-Null

$appProc = $null
$results = [ordered]@{}

try {
    # 2. Launch Release jjh-app.exe with non-default --data-dir & random --port 0
    $appProc = Start-Process -FilePath $appExe -ArgumentList "--data-dir", $dataDir, "--port", "0", "--no-open", "--ready-file", $readyFile -PassThru -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(15)
    while (-not (Test-Path $readyFile) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 100 }
    if (-not (Test-Path $readyFile)) { throw "jjh-app.exe did not write ready-file within 15s" }
    $ready = Get-Content $readyFile -Raw | ConvertFrom-Json
    $baseUrl = $ready.base_url
    $token = $ready.token
    $headers = @{ "Authorization" = "Bearer $token"; "Content-Type" = "application/json" }

    # Check HTML UI + Auth 401
    $html = (Invoke-WebRequest -Uri "$baseUrl/" -UseBasicParsing).Content
    $uiOk = $html.Contains("JJH Browser") -and $html.Contains("workspace/start") -and $html.Contains("open-url") -and $html.Contains("workspace/stop")
    $unauthStatus = 0
    try { $null = Invoke-WebRequest -Uri "$baseUrl/api/profiles" -UseBasicParsing } catch { $unauthStatus = [int]$_.Exception.Response.StatusCode }
    $results["ui_and_auth"] = @{ ui_ok = $uiOk; unauth_status = $unauthStatus }
    if (-not $uiOk -or $unauthStatus -ne 401) { throw "UI or Auth 401 check failed" }

    # 3. Companion auto-discovery
    $disc = Invoke-RestMethod -Uri "$baseUrl/api/companion/discover" -Headers $headers -Method Get
    $results["companion_discover"] = $disc.antigravity
    if (-not $disc.antigravity.installed -or -not $disc.antigravity.trust_verified) {
        throw "Antigravity discovery/trust failed: $($disc.antigravity.detail)"
    }

    # 4. Proxy parse-and-test + secret redaction + fail-closed
    $parseRes = Invoke-RestMethod -Uri "$baseUrl/api/proxy/parse-and-test" -Headers $headers -Method Post -Body (@{
        proxy_line = "127.0.0.1:$($stubA.Port):userA:TopSecretPass999"
        test_preflight = $false
    } | ConvertTo-Json)
    $parseJson = $parseRes | ConvertTo-Json -Depth 5
    if ($parseJson.Contains("TopSecretPass999")) { throw "Proxy parse leaked plaintext password!" }

    # 5. Create Profile A & Profile B (distinct proxy ports & workspace dirs)
    $null = Invoke-RestMethod -Uri "$baseUrl/api/profiles" -Headers $headers -Method Post -Body (@{
        profile_id = "acct-a"
        name = "Acct-A-Test"
        workspace_path = $wsDirA
        kernel_choice = "edge-compat"
        proxy = @{ scheme = "http"; host = "127.0.0.1"; port = $stubA.Port; fail_closed = $false; remote_dns = $true }
    } | ConvertTo-Json -Depth 5)
    $null = Invoke-RestMethod -Uri "$baseUrl/api/profiles" -Headers $headers -Method Post -Body (@{
        profile_id = "acct-b"
        name = "Acct-B-Test"
        workspace_path = $wsDirB
        kernel_choice = "edge-compat"
        proxy = @{ scheme = "http"; host = "127.0.0.1"; port = $stubB.Port; fail_closed = $false; remote_dns = $true }
    } | ConvertTo-Json -Depth 5)

    # 6. Start BOTH workspaces concurrently
    $wsA = (Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-a/workspace/start" -Headers $headers -Method Post).workspace
    $wsB = (Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-b/workspace/start" -Headers $headers -Method Post).workspace

    $udA = Join-Path $dataDir "profiles\acct-a\companions\antigravity\user-data"
    $udB = Join-Path $dataDir "profiles\acct-b\companions\antigravity\user-data"
    $homeA = Join-Path $dataDir "profiles\acct-a\companions\antigravity\home"
    $homeB = Join-Path $dataDir "profiles\acct-b\companions\antigravity\home"

    # Wait up to 15s for both isolated Antigravity instances to finish Electron + language_server boot and populate home\.gemini
    $isoDeadline = (Get-Date).AddSeconds(15)
    $profileAGeminiFiles = @()
    $profileBGeminiFiles = @()
    while ((Get-Date) -lt $isoDeadline) {
        $profileAGeminiFiles = @(Get-ChildItem (Join-Path $homeA ".gemini") -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
        $profileBGeminiFiles = @(Get-ChildItem (Join-Path $homeB ".gemini") -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
        if ($profileAGeminiFiles.Count -ge 3 -and $profileBGeminiFiles.Count -ge 3) { break }
        Start-Sleep -Milliseconds 500
    }
    $isoDirsOk = (Test-Path $udA) -and (Test-Path $udB) -and ($udA -ne $udB) -and (Test-Path $homeA) -and (Test-Path $homeB)
    $sharedProxyDiffOk = ($wsA.shared_proxy_port -gt 0) -and ($wsB.shared_proxy_port -gt 0) -and ($wsA.shared_proxy_port -ne $wsB.shared_proxy_port)

    # Verify Rust toolchain works cleanly inside redirected USERPROFILE/HOME with preserved CARGO_HOME/RUSTUP_HOME/PATH
    $rustPsi = New-Object System.Diagnostics.ProcessStartInfo
    $rustPsi.FileName = "cmd.exe"
    $rustPsi.Arguments = "/c cargo --version && rustc --version"
    $rustPsi.UseShellExecute = $false
    $rustPsi.RedirectStandardOutput = $true
    $rustPsi.RedirectStandardError = $true
    $rustPsi.EnvironmentVariables["USERPROFILE"] = $homeA
    $rustPsi.EnvironmentVariables["HOME"] = $homeA
    if (Test-Path "D:\devtools\rust\.cargo") { $rustPsi.EnvironmentVariables["CARGO_HOME"] = "D:\devtools\rust\.cargo" }
    if (Test-Path "D:\devtools\rust\.rustup") { $rustPsi.EnvironmentVariables["RUSTUP_HOME"] = "D:\devtools\rust\.rustup" }
    if (Test-Path "D:\devtools\rust\.cargo\bin") { $rustPsi.EnvironmentVariables["PATH"] = "D:\devtools\rust\.cargo\bin;$($rustPsi.EnvironmentVariables['PATH'])" }
    $rustProc = [System.Diagnostics.Process]::Start($rustPsi)
    $rustOut = $rustProc.StandardOutput.ReadToEnd().Trim()
    $rustProc.WaitForExit()
    $rustToolchainOk = ($rustProc.ExitCode -eq 0) -and $rustOut.Contains("cargo ") -and $rustOut.Contains("rustc ")

    # Verify zero plaintext password in spawned Antigravity command lines
    $agCmds = @(Get-CimInstance Win32_Process -Filter "Name='Antigravity.exe'" | Where-Object { $_.CommandLine -like "*_acc_work*" } | Select-Object -ExpandProperty CommandLine)
    $cmdLeak = ($agCmds -join "`n").Contains("TopSecretPass999")

    # 7. Running delete guard -> 409 Conflict
    $delConflictStatus = 0
    try { $null = Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-a" -Headers $headers -Method Delete } catch { $delConflictStatus = [int]$_.Exception.Response.StatusCode }

    # 8. open-url into Profile A's running browser
    $openUrlRes = Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-a/open-url" -Headers $headers -Method Post -Body (@{ url = "http://127.0.0.1:$($stubA.Port)/oauth-test" } | ConvertTo-Json)

    # 9. Stop ONLY Antigravity on Profile A -> Browser & shared proxy port MUST stay alive!
    $null = Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-a/antigravity/stop" -Headers $headers -Method Post
    $wsAfterAgStop = (Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-a/workspace/status" -Headers $headers -Method Get).workspace
    $sharedStillAlive = $wsAfterAgStop.browser_running -and (-not $wsAfterAgStop.antigravity_running) -and ($wsAfterAgStop.shared_proxy_port -eq $wsA.shared_proxy_port)

    # Now stop Browser on Profile A -> shared proxy port MUST close!
    $null = Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-a/stop" -Headers $headers -Method Post
    $wsAfterBothStop = (Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-a/workspace/status" -Headers $headers -Method Get).workspace
    $bothStoppedOk = (-not $wsAfterBothStop.browser_running) -and (-not $wsAfterBothStop.antigravity_running) -and ($null -eq $wsAfterBothStop.shared_proxy_port)

    # 10. Force-kill Profile B -> <5s cleanup + delete succeeds
    $t0 = Get-Date
    $wsBKill = (Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-b/workspace/force-kill" -Headers $headers -Method Post).workspace
    $killMs = [int]((Get-Date) - $t0).TotalMilliseconds
    $delBOk = (Invoke-RestMethod -Uri "$baseUrl/api/profiles/acct-b" -Headers $headers -Method Delete).ok

    $results["companion_ab"] = @{
        ws_a = $wsA
        ws_b = $wsB
        iso_dirs_ok = $isoDirsOk
        profile_a_gemini_files_count = $profileAGeminiFiles.Count
        profile_b_gemini_files_count = $profileBGeminiFiles.Count
        profile_a_gemini_sample = @($profileAGeminiFiles | Select-Object -First 6 | ForEach-Object { $_.Substring($homeA.Length + 1) })
        profile_b_gemini_sample = @($profileBGeminiFiles | Select-Object -First 6 | ForEach-Object { $_.Substring($homeB.Length + 1) })
        rust_toolchain_in_iso_home_ok = $rustToolchainOk
        rust_toolchain_output = $rustOut
        shared_proxy_diff_ok = $sharedProxyDiffOk
        cmd_secret_leak = $cmdLeak
        delete_running_status = $delConflictStatus
        open_url_ok = $openUrlRes.ok
        shared_proxy_kept_when_only_ag_stopped = $sharedStillAlive
        shared_proxy_released_when_both_stopped = $bothStoppedOk
        force_kill_ms = $killMs
        force_kill_clean = (-not $wsBKill.browser_running) -and (-not $wsBKill.antigravity_running)
        delete_after_kill_ok = $delBOk
        stub_a_hits = $stubA.State.Hits
        stub_b_hits = $stubB.State.Hits
    }
} finally {
    if ($appProc -and -not $appProc.HasExited) {
        Stop-Process -Id $appProc.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
    $stubA.State.Stop = $true
    $stubB.State.Stop = $true
    Start-Sleep -Milliseconds 200
    $stubA.Ps.Dispose(); $stubA.Rs.Dispose()
    $stubB.Ps.Dispose(); $stubB.Rs.Dispose()
    Remove-Item $workDir -Recurse -Force -ErrorAction SilentlyContinue
}

# Verify host Antigravity PIDs & host %USERPROFILE%\.gemini untouched
Start-Sleep -Milliseconds 500
$afterAg = @(Get-Process -Name Antigravity -ErrorAction SilentlyContinue | Sort-Object Id | ForEach-Object { "$($_.Id):$($_.StartTime.Ticks)" })
$hostAgUnchanged = ($beforeAg -join ",") -eq ($afterAg -join ",")
$strayDaemon = @(Get-Process -Name jjh-daemon, jjh-app -ErrorAction SilentlyContinue).Count

$geminiSnapAfter = Get-HostGeminiSnapshot
$geminiDiff = Compare-HostGeminiSnapshots $geminiSnapBefore $geminiSnapAfter
$hostGeminiUnchanged = ($geminiDiff.Added.Count -eq 0) -and ($geminiDiff.Modified.Count -eq 0)
$ideChanged = @($geminiDiff.Added + $geminiDiff.Modified | Where-Object { $_ -like "antigravity-ide*" })
$hostGeminiIdeUnchanged = ($ideChanged.Count -eq 0)

$results["hygiene"] = @{
    before_host_antigravity_count = $beforeAg.Count
    after_host_antigravity_count = $afterAg.Count
    host_antigravity_unchanged = $hostAgUnchanged
    host_gemini_unchanged = $hostGeminiUnchanged
    host_gemini_ide_unchanged = $hostGeminiIdeUnchanged
    host_gemini_added = $geminiDiff.Added
    host_gemini_modified = $geminiDiff.Modified
    host_active_session_ignored = $geminiDiff.IgnoredHostActive
    stray_jjh_procs = $strayDaemon
}

$allOk = $results.ui_and_auth.ui_ok -and
    ($results.ui_and_auth.unauth_status -eq 401) -and
    $results.companion_ab.iso_dirs_ok -and
    ($results.companion_ab.profile_a_gemini_files_count -gt 0) -and
    ($results.companion_ab.profile_b_gemini_files_count -gt 0) -and
    $results.companion_ab.rust_toolchain_in_iso_home_ok -and
    $results.companion_ab.shared_proxy_diff_ok -and
    (-not $results.companion_ab.cmd_secret_leak) -and
    ($results.companion_ab.delete_running_status -eq 409) -and
    $results.companion_ab.open_url_ok -and
    $results.companion_ab.shared_proxy_kept_when_only_ag_stopped -and
    $results.companion_ab.shared_proxy_released_when_both_stopped -and
    $results.companion_ab.force_kill_clean -and
    ($results.companion_ab.force_kill_ms -le 5000) -and
    $results.companion_ab.delete_after_kill_ok -and
    $hostAgUnchanged -and
    $hostGeminiUnchanged -and
    $hostGeminiIdeUnchanged -and
    ($strayDaemon -eq 0)

$outObj = [ordered]@{
    suite = "companion-antigravity-acceptance"
    ok = $allOk
    timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
    results = $results
}
$outObj | ConvertTo-Json -Depth 8 | Set-Content $ReportPath -Encoding UTF8
$outObj | ConvertTo-Json -Depth 8
if (-not $allOk) { exit 1 }

