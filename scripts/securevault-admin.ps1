#Requires -Version 7.2
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Creates or updates the database, or replaces the master key.

.DESCRIPTION
    migrate     Creates the database if needed, brings it up to date, and gives the service's
                Windows account the access it needs (db-setup.sql). Run it on install and on
                every update.
    rotate-key  Replaces the master key. Stops the service while it works. Take a backup first.
                If it is interrupted, run it again: it finishes the job.

    Both connect as you, unless the settings file names a SQL login.

.PARAMETER AdminConnection
    For migrate: a connection string to use instead of the one in the settings file. Needed if
    that one uses a SQL login, which cannot change the database structure.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)][ValidateSet('migrate', 'rotate-key')][string]$Command,
    [string]$AdminConnection,
    [string]$ServiceName = 'SecureVault',
    [string]$InstallDir  = 'C:\Program Files\SecureVault',
    [string]$EnvFile     = 'C:\ProgramData\SecureVault\securevault.env'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

foreach ($line in Get-Content -LiteralPath $EnvFile) {
    if ($line -match '^\s*([^#=\s][^=]*)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2]) }
}
if ($AdminConnection) { $env:SECUREVAULT_ADMIN_CONNECTION = $AdminConnection }

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$wasRunning = $service -and $service.Status -eq 'Running'
if ($wasRunning) { Stop-Service -Name $ServiceName }

& dotnet (Join-Path $InstallDir 'SecureVault.Api.dll') $Command
if ($LASTEXITCODE -ne 0) { throw "$Command failed. The service was left stopped." }

if ($Command -eq 'migrate') {
    $connection = [Data.Common.DbConnectionStringBuilder]::new()
    $connection.set_ConnectionString([Environment]::GetEnvironmentVariable('ConnectionStrings__Default'))
    if ($connection.ContainsKey('Integrated Security')) {
        # Passed as environment variables, because the space in the name defeats sqlcmd -v
        $env:DbName = $connection['Database']
        $env:AppLogin = "NT SERVICE\$ServiceName"
        $env:AppPassword = 'unused'
        & sqlcmd -S $connection['Server'] -E -C -b -i (Join-Path $PSScriptRoot 'db-setup.sql')
        if ($LASTEXITCODE -ne 0) { throw 'Could not give the service access to the database. It was left stopped.' }
    } else {
        Write-Warning 'The settings file uses a SQL login. Run db-setup.sql for it, as INSTALL.md describes.'
    }
}

if ($wasRunning) { Start-Service -Name $ServiceName }
if ($Command -eq 'rotate-key') {
    Write-Host 'Check that you can sign in and reveal a secret, and take a new backup. Then delete the old key file.'
}
