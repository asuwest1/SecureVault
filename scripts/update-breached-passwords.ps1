#Requires -Version 7.2
<#
.SYNOPSIS
    Development only: rebuilds the list of leaked passwords that SecureVault refuses.

.DESCRIPTION
    Reads plain-text password lists, one password per line, and keeps the passwords that meet
    the other rules in PasswordPolicy.cs, ignoring upper and lower case. Only hashes are
    written, because leaked passwords can contain names and email addresses.

    The current list was made from these files in https://github.com/danielmiessler/SecLists
    (MIT License), folder Passwords/Common-Credentials:
        Pwdb_top-10000000.txt
        xato-net-10-million-passwords-1000000.txt
        100k-most-used-passwords-NCSC.txt

.PARAMETER Path
    The password lists.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$Path,
    [string]$OutputFile = (Join-Path $PSScriptRoot '../src/SecureVault.Core/Security/breached-passwords.txt')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$hashes = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
foreach ($file in $Path) {
    foreach ($line in [IO.File]::ReadLines((Resolve-Path -LiteralPath $file).Path)) {
        if ($line.Length -lt 12 -or $line.Length -gt 256) { continue }
        # A letter, a digit and something else. Case is ignored, so it is not checked.
        if ($line -notmatch '\p{L}' -or $line -notmatch '\d' -or $line -notmatch '[^\p{L}\d]') { continue }
        $hash = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($line.ToLowerInvariant()))
        [void]$hashes.Add([Convert]::ToHexString($hash, 0, 8))
    }
}
if ($hashes.Count -eq 0) { throw 'No passwords found.' }

$header = @(
    '# Common leaked passwords: the first 64 bits of the SHA-256 of each, in lower case.'
    '# Made by scripts/update-breached-passwords.ps1 from SecLists,'
    '# https://github.com/danielmiessler/SecLists, Copyright (c) 2018 Daniel Miessler, MIT License.'
)
[IO.File]::WriteAllText($OutputFile, (($header + @($hashes)) -join "`n") + "`n")
Write-Host "$($hashes.Count) passwords"
