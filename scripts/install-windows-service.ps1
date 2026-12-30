#Requires -Version 7.2
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs or updates SecureVault as a Windows service.

.DESCRIPTION
    Creates the data folders, the settings file and any missing keys, then registers the
    service under its own virtual account, NT SERVICE\SecureVault. Safe to run again: existing
    keys and settings are kept, and the service picks up changed settings.

    The service listens on http://127.0.0.1:8080. install-iis-site.ps1 puts HTTPS in front.

.PARAMETER HostName
    The name people will use, for example vault.example.com. Needed the first time.

.PARAMETER SqlServer
    The SQL Server to use when creating the settings file. On another computer, it needs a
    certificate that this server trusts.
#>
[CmdletBinding()]
param(
    [string]$HostName,
    [string]$SqlServer   = 'localhost',
    [string]$ServiceName = 'SecureVault',
    [string]$InstallDir  = 'C:\Program Files\SecureVault',
    [string]$DataDir     = 'C:\ProgramData\SecureVault'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    $output = & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program $($Arguments[0]) failed ($LASTEXITCODE): $output" }
}

$dll     = Join-Path $InstallDir 'SecureVault.Api.dll'
$envFile = Join-Path $DataDir 'securevault.env'
$secrets = Join-Path $DataDir 'secrets'
$account = "NT SERVICE\$ServiceName"
$dotnet  = (Get-Command dotnet).Source
if (-not (Test-Path -LiteralPath $dll)) { throw "$dll not found. Copy the published application there first." }

# --- 1. Folders and settings ----------------------------------------------------
foreach ($name in 'secrets', 'logs', 'backups') {
    New-Item -ItemType Directory -Force -Path (Join-Path $DataDir $name) | Out-Null
}
# Before anything secret is written there
Invoke-Checked icacls.exe @($DataDir, '/inheritance:r', '/grant:r', 'BUILTIN\Administrators:(OI)(CI)F', 'NT AUTHORITY\SYSTEM:(OI)(CI)F')

if (-not (Test-Path -LiteralPath $envFile)) {
    if (-not $HostName) { throw 'Give -HostName the first time, for example -HostName vault.example.com' }
    $settings = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'securevault.env.example') -Raw).
        Replace('vault.example.com', $HostName).
        Replace('Server=localhost;', "Server=$SqlServer;").
        Replace('SECUREVAULT_DB_SERVER=localhost', "SECUREVAULT_DB_SERVER=$SqlServer")
    # Without its instance name or port
    $sqlHost = $SqlServer -replace '^tcp:' -replace '[\\,].*$'
    if ($sqlHost -notin 'localhost', '.', '(local)', '127.0.0.1', '::1', $env:COMPUTERNAME) {
        # Across a network, encryption without checking the certificate would not stop an impostor
        $settings = $settings.Replace('TrustServerCertificate=True;', '')
    }
    Set-Content -LiteralPath $envFile -Value $settings -NoNewline
    Write-Host "Created $envFile"
}

# --- 2. Keys. Existing ones are never replaced. ---------------------------------
$mek = Join-Path $secrets 'securevault-mek.bin'
if (-not (Test-Path -LiteralPath $mek)) {
    [IO.File]::WriteAllBytes($mek, [Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    Write-Host "Created $mek"
}
$jwt = Join-Path $secrets 'jwt-signing.pem'
if (-not (Test-Path -LiteralPath $jwt)) {
    $rsa = [Security.Cryptography.RSA]::Create(3072)
    [IO.File]::WriteAllText($jwt, [string]::new([Security.Cryptography.PemEncoding]::Write('PRIVATE KEY', $rsa.ExportPkcs8PrivateKey())))
    Write-Host "Created $jwt"
}
$passphrase = Join-Path $secrets 'backup-passphrase.txt'
if (-not (Test-Path -LiteralPath $passphrase)) {
    [IO.File]::WriteAllText($passphrase, [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))
    Write-Warning "Created $passphrase. Backups cannot be restored without it: keep a copy somewhere other than this server."
}

# --- 3. Service -----------------------------------------------------------------
$command = "`"$dotnet`" `"$dll`""
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName
    Invoke-Checked sc.exe @('config', $ServiceName, 'binPath=', $command, 'start=', 'delayed-auto', 'obj=', $account)
} else {
    Invoke-Checked sc.exe @('create', $ServiceName, 'binPath=', $command, 'start=', 'delayed-auto', 'obj=', $account, 'DisplayName=', 'SecureVault')
}
Invoke-Checked sc.exe @('description', $ServiceName, 'SecureVault secrets management')
Invoke-Checked sc.exe @('failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/10000/restart/30000')

$settings = @(Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^\s*[^#\s].*=' })
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name Environment -PropertyType MultiString -Value $settings -Force | Out-Null

# --- 4. Permissions. The account exists only once the service does. --------------
Invoke-Checked icacls.exe @($InstallDir, '/inheritance:r', '/grant:r', 'BUILTIN\Administrators:(OI)(CI)F', 'NT AUTHORITY\SYSTEM:(OI)(CI)F', "${account}:(OI)(CI)RX")
Invoke-Checked icacls.exe @($secrets, '/grant:r', "${account}:(OI)(CI)R")
Invoke-Checked icacls.exe @((Join-Path $DataDir 'logs'), '/grant:r', "${account}:(OI)(CI)M")
# The service has no use for this one
Invoke-Checked icacls.exe @($passphrase, '/inheritance:r', '/grant:r', 'BUILTIN\Administrators:F', 'NT AUTHORITY\SYSTEM:F')

Write-Host "Service '$ServiceName' installed. Set up the database, then: Start-Service $ServiceName"
