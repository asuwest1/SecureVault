#Requires -Version 7.2
<#
.SYNOPSIS
    Creates an encrypted backup of the SecureVault database and master key.

.DESCRIPTION
    Bundles a SQL Server backup with the master key and encrypts both with AES-256-GCM, using a
    key derived from the backup passphrase. Reads the result back to check it, then deletes
    backups older than -RetentionDays.

    SQL Server must be on this computer. Run as an administrator or as SYSTEM.

    Keep the passphrase, and copies of the backups, somewhere other than this server.

.EXAMPLE
    .\backup.ps1 -BackupDir 'D:\Backups\SecureVault' -RetentionDays 90
#>
[CmdletBinding()]
param(
    [string]$BackupDir      = $env:SECUREVAULT_BACKUP_DIR        ?? 'C:\ProgramData\SecureVault\backups',
    [string]$MekFile        = $env:SECUREVAULT_KEY_FILE          ?? 'C:\ProgramData\SecureVault\secrets\securevault-mek.bin',
    [string]$PassphraseFile = $env:SECUREVAULT_BACKUP_PASSPHRASE ?? 'C:\ProgramData\SecureVault\secrets\backup-passphrase.txt',
    [string]$SqlServer      = $env:SECUREVAULT_DB_SERVER         ?? 'localhost',
    [string]$Database       = $env:SECUREVAULT_DB_NAME           ?? 'securevault',
    [int]$RetentionDays     = [int]($env:SECUREVAULT_BACKUP_RETENTION_DAYS ?? 30)
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Write-Stamp([string]$Message) { Write-Host ('[{0:HH:mm:ss}] {1}' -f [DateTime]::UtcNow, $Message) }

function Invoke-Sql([string]$Query) {
    $output = & sqlcmd -S $SqlServer -E -C -b -h -1 -W -w 8000 -Q "SET NOCOUNT ON; $Query"
    if ($LASTEXITCODE -ne 0) { throw "SQL Server refused: $output" }
    return $output
}

if ($Database -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { throw "Invalid database name: $Database" }
$mek = [IO.File]::ReadAllBytes($MekFile)
if ($mek.Length -ne 32) { throw "$MekFile must be exactly 32 bytes, found $($mek.Length)" }
$passphrase = [IO.File]::ReadAllText($PassphraseFile).Trim()
if ($passphrase.Length -lt 16) { throw "The passphrase in $PassphraseFile is too short." }

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$name    = 'securevault-backup-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$workDir = Join-Path $BackupDir ('.work-' + [guid]::NewGuid())   # Inherits the folder's permissions, unlike TEMP
# SQL Server writes this file itself, so it has to be somewhere its own account can write
$bakFile = Join-Path (Invoke-Sql "SELECT CAST(SERVERPROPERTY('InstanceDefaultBackupPath') AS nvarchar(260))").Trim() "$name.bak"

try {
    $bundle = New-Item -ItemType Directory -Force -Path (Join-Path $workDir 'bundle')
    Write-Stamp "Backing up database $Database"
    # No COMPRESSION: SQL Server Express does not have it, and the bundle is zipped anyway
    Invoke-Sql "BACKUP DATABASE [$Database] TO DISK = N'$bakFile' WITH COPY_ONLY, CHECKSUM, INIT, FORMAT;" | Out-Null
    Move-Item -LiteralPath $bakFile -Destination (Join-Path $bundle 'database.bak')
    [IO.File]::WriteAllBytes((Join-Path $bundle 'securevault-mek.bin'), $mek)
    [ordered]@{
        backup_name         = $name
        created_at          = [DateTime]::UtcNow.ToString('o')
        db_checksum_sha256  = (Get-FileHash -LiteralPath (Join-Path $bundle 'database.bak')).Hash
        mek_checksum_sha256 = (Get-FileHash -LiteralPath (Join-Path $bundle 'securevault-mek.bin')).Hash
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $bundle 'manifest.json')

    $zip = Join-Path $workDir 'bundle.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($bundle, $zip)
    if ((Get-Item -LiteralPath $zip).Length -gt 2000000000) { throw 'The backup is larger than 2 GB, which this format cannot hold.' }

    # Container: "SVBK" | version 1 | iterations (4, big-endian) | salt (16) | nonce (12) | tag (16) | ciphertext
    Write-Stamp 'Encrypting'
    $iterations = 600000
    $plain  = [IO.File]::ReadAllBytes($zip)
    $salt   = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
    $nonce  = [Security.Cryptography.RandomNumberGenerator]::GetBytes(12)
    $tag    = [byte[]]::new(16)
    $cipher = [byte[]]::new($plain.Length)
    $key    = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($passphrase, $salt, $iterations, [Security.Cryptography.HashAlgorithmName]::SHA256, 32)
    $gcm    = [Security.Cryptography.AesGcm]::new($key)
    try { $gcm.Encrypt($nonce, $plain, $cipher, $tag) } finally { $gcm.Dispose(); [Array]::Clear($key) }

    $count = [BitConverter]::GetBytes([int]$iterations)
    [Array]::Reverse($count)
    $partial = Join-Path $workDir "$name.svbk"
    $stream = [IO.File]::Create($partial)
    try {
        foreach ($part in [Text.Encoding]::ASCII.GetBytes('SVBK'), [byte[]]@(1), $count, $salt, $nonce, $tag, $cipher) {
            $stream.Write([byte[]]$part, 0, $part.Length)
        }
        $stream.Flush($true)
    } finally { $stream.Dispose() }

    Write-Stamp 'Checking'
    & (Join-Path $PSScriptRoot 'restore.ps1') -BackupFile $partial -PassphraseFile $PassphraseFile -VerifyOnly
    $backupFile = Join-Path $BackupDir "$name.svbk"
    Move-Item -LiteralPath $partial -Destination $backupFile

    Get-ChildItem -LiteralPath $BackupDir -Filter 'securevault-backup-*.svbk' |
        Where-Object LastWriteTimeUtc -LT ([DateTime]::UtcNow.AddDays(-$RetentionDays)) | Remove-Item -Force
    Write-Stamp "Backup complete: $backupFile"
}
finally {
    [Array]::Clear($mek)
    Remove-Item -LiteralPath $bakFile -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
