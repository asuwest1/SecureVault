#Requires -Version 7.2
<#
.SYNOPSIS
    Restores a backup made by backup.ps1, replacing the current database and master key.

.DESCRIPTION
    Checks the whole backup before changing anything. Stop the service first. The current master
    key is kept next to the restored one as securevault-mek.bin.before-restore-<time>.

    Run as a user who is a SQL Server administrator. On a new server, install SecureVault first,
    copy the passphrase file over, restore, then run db-setup.sql again.

.PARAMETER VerifyOnly
    Check the backup without restoring it.

.PARAMETER Force
    Do not ask for confirmation.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BackupFile,
    [string]$MekDest        = $env:SECUREVAULT_KEY_FILE          ?? 'C:\ProgramData\SecureVault\secrets\securevault-mek.bin',
    [string]$PassphraseFile = $env:SECUREVAULT_BACKUP_PASSPHRASE ?? 'C:\ProgramData\SecureVault\secrets\backup-passphrase.txt',
    [string]$SqlServer      = $env:SECUREVAULT_DB_SERVER         ?? 'localhost',
    [string]$Database       = $env:SECUREVAULT_DB_NAME           ?? 'securevault',
    [string]$ServiceName    = 'SecureVault',
    [switch]$VerifyOnly,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Write-Stamp([string]$Message) { Write-Host ('[{0:HH:mm:ss}] {1}' -f [DateTime]::UtcNow, $Message) }

function Invoke-Sql([string]$Query) {
    $output = & sqlcmd -S $SqlServer -E -C -b -h -1 -W -w 8000 -s '|' -Q "SET NOCOUNT ON; $Query"
    if ($LASTEXITCODE -ne 0) { throw "SQL Server refused: $output" }
    return $output
}

if ($Database -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { throw "Invalid database name: $Database" }

# --- 1. Decrypt and check --------------------------------------------------------
$bytes = [IO.File]::ReadAllBytes($BackupFile)
$header = 53
if ($bytes.Length -le $header -or [Text.Encoding]::ASCII.GetString($bytes, 0, 4) -ne 'SVBK') { throw 'This is not a SecureVault backup.' }
if ($bytes[4] -ne 1) { throw "Unsupported backup format version: $($bytes[4])" }
function Read-Part([int]$Offset, [int]$Length) {
    $part = [byte[]]::new($Length)
    [Array]::Copy($bytes, $Offset, $part, 0, $Length)
    return , $part
}
$count = Read-Part 5 4
[Array]::Reverse($count)
$iterations = [BitConverter]::ToInt32($count, 0)
$salt   = Read-Part 9 16
$nonce  = Read-Part 25 12
$tag    = Read-Part 37 16
$cipher = Read-Part $header ($bytes.Length - $header)

$passphrase = [IO.File]::ReadAllText($PassphraseFile).Trim()
$key   = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($passphrase, $salt, $iterations, [Security.Cryptography.HashAlgorithmName]::SHA256, 32)
$plain = [byte[]]::new($cipher.Length)
$gcm   = [Security.Cryptography.AesGcm]::new($key)
try { $gcm.Decrypt($nonce, $cipher, $tag, $plain) }
catch { throw 'Could not decrypt the backup: wrong passphrase, or the file was changed.' }
finally { $gcm.Dispose(); [Array]::Clear($key) }

$workDir = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $BackupFile)) ('.restore-' + [guid]::NewGuid())
$bakFile = $null
try {
    New-Item -ItemType Directory -Path $workDir | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $workDir 'bundle.zip'), $plain)
    [IO.Compression.ZipFile]::ExtractToDirectory((Join-Path $workDir 'bundle.zip'), $workDir)
    $database_bak = Join-Path $workDir 'database.bak'
    $mek          = Join-Path $workDir 'securevault-mek.bin'
    $manifest     = Get-Content -LiteralPath (Join-Path $workDir 'manifest.json') -Raw | ConvertFrom-Json
    if ((Get-FileHash -LiteralPath $database_bak).Hash -ne $manifest.db_checksum_sha256 -or
        (Get-FileHash -LiteralPath $mek).Hash -ne $manifest.mek_checksum_sha256) { throw 'The backup contents do not match their checksums.' }
    Write-Stamp "Backup is intact: $($manifest.backup_name)"
    if ($VerifyOnly) { return }

    # --- 2. Confirm --------------------------------------------------------------
    if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)?.Status -eq 'Running') { throw "Stop the service first: Stop-Service $ServiceName" }
    if (-not $Force -and (Read-Host "This replaces database '$Database' on $SqlServer and the master key. Type YES to continue") -cne 'YES') {
        Write-Host 'Nothing was changed.'
        return
    }

    # --- 3. Database -------------------------------------------------------------
    $paths = (Invoke-Sql "SELECT CAST(SERVERPROPERTY('InstanceDefaultBackupPath') AS nvarchar(260)), CAST(SERVERPROPERTY('InstanceDefaultDataPath') AS nvarchar(260))").Split('|')
    $bakFile = Join-Path $paths[0].Trim() "securevault-restore-$([guid]::NewGuid()).bak"
    Copy-Item -LiteralPath $database_bak -Destination $bakFile

    # Another server may keep its data files somewhere else
    $moves = foreach ($line in Invoke-Sql "RESTORE FILELISTONLY FROM DISK = N'$bakFile';") {
        $logical, $physical = $line.Split('|')[0, 1]
        if (-not (Test-Path -LiteralPath (Split-Path -Parent $physical))) {
            ", MOVE N'$($logical.Replace("'", "''"))' TO N'$(Join-Path $paths[1].Trim() (Split-Path -Leaf $physical))'"
        }
    }
    Write-Stamp "Restoring database $Database"
    Invoke-Sql "IF DB_ID(N'$Database') IS NOT NULL ALTER DATABASE [$Database] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;" | Out-Null
    try { Invoke-Sql "RESTORE DATABASE [$Database] FROM DISK = N'$bakFile' WITH REPLACE, CHECKSUM$(-join $moves);" | Out-Null }
    finally { Invoke-Sql "IF DB_ID(N'$Database') IS NOT NULL ALTER DATABASE [$Database] SET MULTI_USER;" | Out-Null }

    # --- 4. Master key -------------------------------------------------------------
    # Written over the existing file, so that its permissions stay as they are
    if (Test-Path -LiteralPath $MekDest) {
        Copy-Item -LiteralPath $MekDest -Destination "$MekDest.before-restore-$([DateTime]::UtcNow.ToString('yyyyMMddHHmmss'))"
    }
    [IO.File]::WriteAllBytes($MekDest, [IO.File]::ReadAllBytes($mek))
    Write-Stamp "Restore complete. Start the service: Start-Service $ServiceName"
}
finally {
    if ($bakFile) { Remove-Item -LiteralPath $bakFile -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
