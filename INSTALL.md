# SecureVault Installation Guide

A fresh install on Windows Server, with SQL Server and IIS. The *Windows Install* check in
GitHub Actions follows these same steps on Windows Server 2022 for every change.

---

## 1. What you need

| On the server | Notes |
|---|---|
| Windows Server 2022 | |
| SQL Server 2019 or 2022 | Express is enough. On the same server, unless you follow [section 9](#9-sql-server-on-another-computer). |
| ASP.NET Core 10 Hosting Bundle | From Microsoft's .NET 10 download page. Keep it updated: it gets security fixes monthly, until November 2028. |
| PowerShell 7.2 or later | The scripts don't run in Windows PowerShell 5.1 |
| `sqlcmd` | Comes with SQL Server's tools |
| IIS, URL Rewrite and Application Request Routing 3.0 | `Install-WindowsFeature Web-Server -IncludeManagementTools`, then the two add-ons from iis.net |
| A TLS certificate for the vault's name | In `LocalMachine\My` |

Only port 443 (and 80, which redirects to it) needs to be reachable. SecureVault itself listens on
`127.0.0.1:8080`.

---

## 2. Get the application

Download **securevault-release** from the latest *CI* run on `main` in GitHub Actions, and unzip it
to `C:\Program Files\SecureVault`. It includes the scripts used below.

Or build it, with the .NET 10 SDK and Node.js 20:

```powershell
dotnet publish src\SecureVault.Api\SecureVault.Api.csproj -c Release -o publish
New-Item -ItemType Directory -Force publish\wwwroot
Copy-Item -Recurse -Force frontend\dist\* publish\wwwroot\
Copy-Item -Recurse scripts publish\scripts
```

---

## 3. Install the service and database

In PowerShell 7, as an administrator who is also a SQL Server administrator:

```powershell
cd 'C:\Program Files\SecureVault\scripts'
.\install-windows-service.ps1 -HostName vault.example.com
.\securevault-admin.ps1 migrate
Start-Service SecureVault
Invoke-RestMethod http://localhost:8080/api/v1/setup/status    # initialized: False
```

This creates the settings file, the master key, the sign-in key and a backup passphrase, the
database, and a Windows account for the service (`NT SERVICE\SecureVault`) with only the access it needs.

> **Copy `C:\ProgramData\SecureVault\secrets\backup-passphrase.txt` somewhere safe, away from this
> server, now.** Without it, no backup can be restored.

Settings are in `C:\ProgramData\SecureVault\securevault.env`. After changing one, run
`install-windows-service.ps1` again and start the service.

---

## 4. Turn on HTTPS

```powershell
.\install-iis-site.ps1 -CertThumbprint 'A1B2C3...' -HostName vault.example.com
```

Run it again when you renew the certificate.

---

## 5. Create the first administrator

Open `https://vault.example.com` and fill in the form. **Do this before opening the firewall to other
people**: whoever gets there first becomes the administrator.

Then:

1. Turn on MFA for yourself under **Account security**.
2. Create a second Super Admin. An administrator can't reset their own MFA.
3. Create folders and roles, then users, or [connect Active Directory](#8-active-directory-sign-in-optional).
4. Bring in existing passwords under **Admin → Import**.

---

## 6. Backups

Schedule a nightly backup:

```powershell
$action = New-ScheduledTaskAction -Execute (Get-Command pwsh).Source `
    -Argument '-NoProfile -File "C:\Program Files\SecureVault\scripts\backup.ps1"'
Register-ScheduledTask -TaskName 'SecureVault backup' -Action $action `
    -Trigger (New-ScheduledTaskTrigger -Daily -At 2am) -User 'SYSTEM' -RunLevel Highest
Start-ScheduledTask -TaskName 'SecureVault backup'    # Try it now
```

Backups go to `C:\ProgramData\SecureVault\backups` and are deleted after 30 days. Each holds the
database and the master key, encrypted with the passphrase. **Copy them to another machine**, and
don't keep the passphrase with them.

To restore:

```powershell
Stop-Service SecureVault
.\restore.ps1 -BackupFile 'C:\ProgramData\SecureVault\backups\securevault-backup-....svbk'
Start-Service SecureVault
```

To restore on a **new server**, follow sections 1 to 3 there first, replace its
`backup-passphrase.txt` with your saved copy, restore, then run `.\securevault-admin.ps1 migrate`.
Test this before you rely on it.

---

## 7. Looking after it

**Updating.** Take a backup, then:

```powershell
Stop-Service SecureVault
# Unzip the new version over C:\Program Files\SecureVault
.\install-windows-service.ps1
.\securevault-admin.ps1 migrate
Start-Service SecureVault
```

**Replacing the master key**, for example after an administrator leaves:

```powershell
.\backup.ps1
.\securevault-admin.ps1 rotate-key
.\backup.ps1
```

The service stops while it runs. If it is interrupted, run it again. Once you've checked that secrets
can be revealed, delete the `securevault-mek.bin.old-...` file. Older backups still open: each contains
the key it needs. Rotation protects against someone who copied the key file. If they may also have had
the database or a backup, change the passwords in the vault too.

**Logs** are in `C:\ProgramData\SecureVault\logs`, kept for 90 days. If the service doesn't start and
there is no log, look in the Windows Application event log.

**Audit log.** Every night SecureVault checks the audit log for tampering, then removes entries older
than `Logging__AuditRetentionDays` (at least 365). If the check fails, nothing is removed and the
service log has a line marked `FTL`. Send the audit log to a syslog server as well (`Syslog__Host`):
each entry carries its hash, which is the only way to notice the whole database being put back to an
earlier state. While the syslog server is down, up to 10,000 entries wait and are sent when it is back.
If any are lost, because more were waiting or the service was stopped, the service log says how many;
export those from **Admin → Audit Log**.

**API tokens** last at most `Auth__ApiTokenMaxDays` (365).

---

## 8. Active Directory sign-in (optional)

To turn on AD sign-in:

1. **Create a service account** in AD: an ordinary domain user with no extra rights. It must be
   able to read users' `userAccountControl` and group membership, which domain users can by default.
2. **Save its password** on the SecureVault server, readable only by the service:

   ```powershell
   $file = 'C:\ProgramData\SecureVault\secrets\ldap-password.txt'
   $password = Read-Host 'Service account password' -AsSecureString
   [IO.File]::WriteAllText($file, [Net.NetworkCredential]::new('', $password).Password)
   icacls $file /inheritance:r /grant 'NT SERVICE\SecureVault:R' 'BUILTIN\Administrators:F'
   ```

3. **Configure it** in `securevault.env`, then run `install-windows-service.ps1` again and start the service:

   ```
   Auth__Mode=ldap
   Auth__Ldap__Host=dc1.example.com
   Auth__Ldap__BaseDn=DC=example,DC=com
   Auth__Ldap__BindDn=securevault-svc@example.com
   Auth__Ldap__BindPasswordFile=C:\ProgramData\SecureVault\secrets\ldap-password.txt
   ```

   The connection is always LDAPS on port 636. `Host` must be a name in the domain controller's
   certificate. If this server is not joined to the domain, export the issuing CA's certificate
   and set `Auth__Ldap__CaCertificateFile`. The service won't start if a setting is missing.

4. **Link groups to roles.** Sign in with a local Super Admin and open **Admin → Sign-in settings**.
   Nobody can sign in with AD until a group is linked.

**Check before relying on it:** a member of a linked group can sign in; a non-member can't; a member
through a nested group can; and disabling a test account in AD ends its session within 15 minutes.
If sign-in says the directory is unavailable, the service log has the reason.

Keep at least one local Super Admin for when AD is unavailable.

---

## 9. SQL Server on another computer

`backup.ps1` and `restore.ps1` only work with SQL Server on the same computer. With a separate one, use
SQL Server's own backups, and back up `securevault-mek.bin` separately: the two are useless apart.

SQL Server needs a certificate that the SecureVault server trusts and that names `dbserver`. The
installer leaves `TrustServerCertificate=True` out for another computer, so without one the service
cannot connect. Adding it back would let anyone who can intercept that traffic pose as the database.

The service's Windows account only exists on its own server, so use a SQL login:

1. Run `install-windows-service.ps1` with `-HostName` and `-SqlServer dbserver`.
2. In `securevault.env`, replace `Integrated Security=True` with
   `User Id=securevault_app;Password=...`. **Any user who can sign in to the SecureVault server can read this
   password** from the service's settings.
3. Create the database, then the login, as a SQL Server administrator:

   ```powershell
   .\securevault-admin.ps1 migrate -AdminConnection 'Server=dbserver;Database=securevault;Integrated Security=True;Encrypt=True'
   sqlcmd -S dbserver -E -N -b -i db-setup.sql -v DbName=securevault AppLogin=securevault_app AppPassword=...
   ```

4. Run `install-windows-service.ps1` again, and start the service.

This setup is not covered by the automated check.
