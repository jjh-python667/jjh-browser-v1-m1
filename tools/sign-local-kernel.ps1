<#
.SYNOPSIS
    Optional standard-user script to create a local Authenticode code-signing certificate
    and sign the unpacked Camoufox binaries (updating kernel-trust.lock.json).

.DESCRIPTION
    Runs strictly under standard Windows user privilege (zero UAC).
    By default, generates the certificate in Cert:\CurrentUser\My and signs camoufox.exe + DLLs
    WITHOUT modifying Cert:\CurrentUser\Root, avoiding interactive Windows modal security dialogs
    in automated/unattended runs.
    Pass -TrustInCurrentUserRoot ONLY in an interactive desktop session if you want
    WinVerifyTrust / Windows Explorer to display trusted Authenticode green status (click "Yes").
#>
param(
    [string]$KernelDir = 'D:\Codex\Workspace\jjh-browser-v1-m1\data\kernels\camoufox',
    [switch]$TrustInCurrentUserRoot
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path "$KernelDir\camoufox.exe")) {
    throw "Camoufox executable not found at $KernelDir\camoufox.exe"
}

$subject = 'CN=JJH Browser Local Kernel Signer (Standard User)'
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date).AddDays(7) } |
    Select-Object -First 1

if (-not $cert) {
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $subject `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -NotAfter (Get-Date).AddYears(3)
    Write-Output "Created local CodeSigning certificate: $($cert.Thumbprint)"
} else {
    Write-Output "Reusing existing local CodeSigning certificate: $($cert.Thumbprint)"
}

if ($TrustInCurrentUserRoot) {
    Write-Output "Importing public cert into Cert:\CurrentUser\Root (confirm the Windows prompt if shown)..."
    $cerTmp = Join-Path $env:TEMP "jjh_local_codesign_$($cert.Thumbprint).cer"
    Export-Certificate -Cert $cert -FilePath $cerTmp -Force | Out-Null
    Import-Certificate -FilePath $cerTmp -CertStoreLocation 'Cert:\CurrentUser\Root' | Out-Null
    Remove-Item $cerTmp -Force -ErrorAction SilentlyContinue
} else {
    Write-Output "Skipped Cert:\CurrentUser\Root import (non-interactive safe mode). Re-run with -TrustInCurrentUserRoot interactively if WinVerifyTrust root trust is desired."
}

$targets = @(Get-ChildItem $KernelDir -File | Where-Object { $_.Extension -in '.exe','.dll' })
foreach ($f in $targets) {
    $res = Set-AuthenticodeSignature -FilePath $f.FullName -Certificate $cert -HashAlgorithm SHA256
    if ($res.Status -eq 'UnknownError') {
        throw "Signing failed for $($f.Name): $($res.StatusMessage)"
    }
}
Write-Output "Signed $($targets.Count) binaries in $KernelDir."

# Refresh kernel-trust.lock.json so PinnedOpenSource SHA-256 verification stays consistent
$lockPath = Join-Path $KernelDir 'kernel-trust.lock.json'
if (Test-Path $lockPath) {
    $lock = Get-Content $lockPath -Raw | ConvertFrom-Json
    foreach ($entry in $lock.files) {
        $fp = Join-Path $KernelDir $entry.relative_path
        if (Test-Path $fp) {
            $entry.size_bytes = (Get-Item $fp).Length
            $entry.sha256 = (Get-FileHash $fp -Algorithm SHA256).Hash.ToUpper()
        }
    }
    $lock | ConvertTo-Json -Depth 6 | Set-Content -Path $lockPath -Encoding UTF8
    Write-Output "Updated pinned SHA-256 hashes in $lockPath"
}
