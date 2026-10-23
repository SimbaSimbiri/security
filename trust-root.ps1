# Import/remove ONLY the locally-generated lab root, from CurrentUser (no admin needed).
param([Parameter(Mandatory = $true)][ValidateSet('Install','Remove','Check')][string]$Action)
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot 'certs\lab-root-ca.crt'
if (-not (Test-Path $path)) { throw 'First run: python generate_certs.py' }
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($path)
$storePath = "Cert:\CurrentUser\Root\$($cert.Thumbprint)"
if ($Action -eq 'Install') {
    Write-Host 'WARNING: A trusted local CA can issue certs that this Windows user may trust.'
    Write-Host 'This lab CA private key is stored in certs/; never commit or share it.'
    $answer = Read-Host 'Trust this CA temporarily for the lab? Type YES to proceed'
    if ($answer -cne 'YES') { throw 'No changes made.' }
    Import-Certificate -FilePath $path -CertStoreLocation 'Cert:\CurrentUser\Root' | Out-Null
    Write-Host "Installed lab CA into CurrentUser Root. Thumbprint: $($cert.Thumbprint)"
} elseif ($Action -eq 'Remove') {
    if (Test-Path $storePath) {
        Remove-Item $storePath
        Write-Host 'Removed lab CA from trusted roots.'
    } else { Write-Host 'Lab CA is not in CurrentUser trusted roots.' }
} else {
    if (Test-Path $storePath) { Write-Host "TRUSTED: $($cert.Thumbprint)" }
    else { Write-Host 'NOT TRUSTED' }
}
