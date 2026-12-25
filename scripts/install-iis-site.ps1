#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Creates the IIS site that puts HTTPS in front of SecureVault.

.DESCRIPTION
    Install these once on the server first:
      - The IIS role: Install-WindowsFeature Web-Server -IncludeManagementTools
      - URL Rewrite: https://www.iis.net/downloads/microsoft/url-rewrite
      - Application Request Routing 3.0: https://www.iis.net/downloads/microsoft/application-request-routing

    The site forwards every request to http://127.0.0.1:8080 and adds the security headers in
    iis-web.config. Safe to run again, for example with a new certificate.

.PARAMETER CertThumbprint
    Thumbprint of the TLS certificate, which must be in LocalMachine\My.

.PARAMETER HostName
    The name people will use, for example vault.example.com.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$CertThumbprint,
    [Parameter(Mandatory = $true)][string]$HostName,
    [string]$SiteName = 'SecureVault',
    [string]$SitePath = 'C:\inetpub\SecureVault'
)

$ErrorActionPreference = 'Stop'

# The IIS module only works properly in Windows PowerShell
if ($PSVersionTable.PSEdition -eq 'Core') {
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath `
        -CertThumbprint $CertThumbprint -HostName $HostName -SiteName $SiteName -SitePath $SitePath
    if ($LASTEXITCODE -ne 0) { throw 'The IIS site was not installed. See the message above.' }
    return
}

Set-StrictMode -Version Latest
Import-Module WebAdministration
$server = 'MACHINE/WEBROOT/APPHOST'

if (-not (Get-WebGlobalModule -Name 'RewriteModule')) { throw 'URL Rewrite is not installed.' }
if (-not (Get-WebGlobalModule -Name 'ApplicationRequestRouting')) { throw 'Application Request Routing is not installed.' }
if (-not (Test-Path "Cert:\LocalMachine\My\$CertThumbprint")) { throw "Certificate $CertThumbprint is not in LocalMachine\My." }

# --- 1. Settings that IIS only accepts for the whole server ----------------------
Set-WebConfigurationProperty -PSPath $server -Filter 'system.webServer/proxy' -Name 'enabled' -Value 'True'
Set-WebConfigurationProperty -PSPath $server -Filter 'system.webServer/proxy' -Name 'preserveHostHeader' -Value 'True'
foreach ($name in 'HTTP_X_FORWARDED_PROTO', 'HTTP_X_FORWARDED_FOR') {
    $filter = 'system.webServer/rewrite/allowedServerVariables'
    if (-not (Get-WebConfigurationProperty -PSPath $server -Filter "$filter/add[@name='$name']" -Name 'name')) {
        Add-WebConfigurationProperty -PSPath $server -Filter $filter -Name '.' -Value @{ name = $name }
    }
}

# --- 2. Site ---------------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $SitePath | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'iis-web.config') -Destination (Join-Path $SitePath 'web.config') -Force
& icacls.exe $SitePath /grant:r 'BUILTIN\IIS_IUSRS:(OI)(CI)RX' | Out-Null

if (Get-Website -Name $SiteName) { Remove-Website -Name $SiteName }
if (Test-Path "IIS:\AppPools\$SiteName") { Remove-WebAppPool -Name $SiteName }
New-WebAppPool -Name $SiteName | Out-Null
Set-ItemProperty "IIS:\AppPools\$SiteName" -Name managedRuntimeVersion -Value ''
Set-ItemProperty "IIS:\AppPools\$SiteName" -Name startMode -Value AlwaysRunning

New-Website -Name $SiteName -PhysicalPath $SitePath -ApplicationPool $SiteName -HostHeader $HostName -Port 443 -Ssl -SslFlags 1 | Out-Null
(Get-WebBinding -Name $SiteName -Protocol https).AddSslCertificate($CertThumbprint, 'My')
New-WebBinding -Name $SiteName -Protocol http -Port 80 -HostHeader $HostName   # Redirects to HTTPS
Start-Website -Name $SiteName

Write-Host "IIS site '$SiteName' is at https://$HostName"
