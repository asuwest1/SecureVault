# SecureVault Installation Guide — Windows Server + SQL Server

This guide walks through a fresh install of SecureVault on Windows Server with
Microsoft SQL Server as the database and IIS as the TLS-terminating reverse
proxy in front of the .NET 8 Kestrel backend.

---

## 1. Prerequisites

| Component | Required Version |
|-----------|------------------|
| Windows Server | 2019 or 2022 (x64) |
| .NET 8 Hosting Bundle | 8.0.x (includes ASP.NET Core runtime + IIS module) |
| .NET SDK | 8.0.404 (build host only — pinned in `global.json`) |
| Node.js | 20 LTS (build host only) |
| Microsoft SQL Server | 2019 or 2022 — Express, Standard, or Enterprise |
| sqlcmd / sqlpackage | Bundled with SQL Server tools |
| IIS | With **URL Rewrite** + **Application Request Routing (ARR) 3.0** |
| PowerShell | 5.1 or PowerShell 7+ |

Open ports:
- **443/tcp** (IIS, public)
- **80/tcp** (IIS, optional HTTP→HTTPS redirect)
- **1433/tcp** (SQL Server, localhost only by default)

The Kestrel backend listens on **127.0.0.1:8080** and must NOT be exposed.

---

## 2. Install SQL Server

Install SQL Server with Database Engine Services and enable **Mixed-Mode**
authentication if you plan to use a SQL login (the default in this guide).
Alternatively, use **Windows Authentication** with the virtual service account
created by `install-windows-service.ps1` — see the env-file template for both
connection-string forms.

After installation, confirm the instance is reachable:

```powershell
sqlcmd -S localhost -E -Q "SELECT @@VERSION"
```

---

## 3. Build the application (developer workstation)

```powershell
# Frontend bundle
cd frontend
npm ci
npm run build
cd ..

# Backend publish (creates .\publish with all required DLLs + wwwroot)
dotnet publish src\SecureVault.Api\SecureVault.Api.csproj -c Release -o .\publish
Copy-Item -Recurse frontend\dist\* .\publish\wwwroot\
```

Copy `.\publish\*` to the server at `C:\Program Files\SecureVault\`.

---

## 4. Lay out the data directory and ACLs

`install-windows-service.ps1` performs this automatically, but the layout for
reference:

```
C:\ProgramData\SecureVault\
  ├── secrets\                     (ACL: NT SERVICE\SecureVault read-only)
  │     ├── securevault-mek.bin    (32 bytes, AES-256 MEK)
  │     ├── jwt-signing.pem        (RSA private key for JWT RS256)
  │     └── backup-passphrase.txt  (passphrase for backup.ps1)
  ├── keyring\                     (DataProtection key ring, modify)
  ├── logs\                        (structured logs, modify)
  ├── backups\                     (PowerShell backup output, modify)
  └── securevault.env              (service environment block)
```

### Generate the MEK and JWT key

```powershell
$mek = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Fill($mek)
[System.IO.File]::WriteAllBytes('C:\ProgramData\SecureVault\secrets\securevault-mek.bin', $mek)

# JWT RSA key (2048-bit, PKCS#8 PEM)
$rsa = [System.Security.Cryptography.RSA]::Create(2048)
$pem = "-----BEGIN PRIVATE KEY-----`n" +
       [Convert]::ToBase64String($rsa.ExportPkcs8PrivateKey(), 'InsertLineBreaks') +
       "`n-----END PRIVATE KEY-----"
Set-Content -LiteralPath 'C:\ProgramData\SecureVault\secrets\jwt-signing.pem' -Value $pem -Encoding ASCII

# Backup passphrase (CSPRNG — store on a different volume in production)
$bytes = New-Object byte[] 48
[System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
[Convert]::ToBase64String($bytes) | Set-Content `
    -LiteralPath 'C:\ProgramData\SecureVault\secrets\backup-passphrase.txt' -Encoding ASCII
```

---

## 5. Provision the database

```powershell
# 1) Apply schema via EF Core (run from the source tree on the build host).
dotnet ef database update `
    --project src\SecureVault.Infrastructure `
    --startup-project src\SecureVault.Api `
    --connection "Server=<db-host>;Database=securevault;User Id=sa;Password=<sa_pwd>;TrustServerCertificate=True"

# 2) Create the application login + least-privilege grants + DENY UPDATE/DELETE
#    on audit_log. Run from the build host or directly on the server.
sqlcmd -S localhost -U sa -P <sa_pwd> -i scripts\db-setup.sql `
       -v DbName="securevault" AppLogin="securevault_app" AppPassword="<app_pwd>"
```

The EF Core migration installs `INSTEAD OF UPDATE` and `INSTEAD OF DELETE`
triggers on `dbo.audit_log` to enforce append-only semantics; `db-setup.sql`
additionally `DENY`s those permissions to the app login for defense in depth.

---

## 6. Install the Windows Service

From an elevated PowerShell prompt on the server:

```powershell
# Fill in C:\ProgramData\SecureVault\securevault.env from the template first.
Copy-Item scripts\securevault.env.example C:\ProgramData\SecureVault\securevault.env
notepad   C:\ProgramData\SecureVault\securevault.env

# Then install + start the service.
.\scripts\install-windows-service.ps1
Start-Service SecureVault

# Verify Kestrel is up on 127.0.0.1:8080
Invoke-WebRequest http://127.0.0.1:8080/api/v1/setup/status -UseBasicParsing
```

The service runs under the **virtual service account** `NT SERVICE\SecureVault`,
which is created automatically and isolated from interactive logins.

---

## 7. Install the IIS reverse proxy

Install the IIS role + URL Rewrite + ARR 3.0 (the script verifies, doesn't
install, those prerequisites). Bind a TLS certificate in `LocalMachine\My`,
then:

```powershell
.\scripts\install-iis-site.ps1 `
    -CertThumbprint 'A1B2C3...' `
    -HostName       'vault.example.com'
```

The site listens on `https://vault.example.com`, forwards to
`http://127.0.0.1:8080`, and injects HSTS, CSP, X-Frame-Options,
Referrer-Policy, and X-Content-Type-Options on every response.

HTTPS-side response compression is disabled (CRIME/BREACH mitigation).

---

## 8. First-run wizard

Browse to `https://vault.example.com/`. The SPA detects the un-initialised
state and prompts for the Super Admin credentials. Submit; the API:

1. Validates password strength (12 chars, mixed case, digit, symbol).
2. Creates the Super Admin user with an Argon2id-hashed password.
3. Creates the root folder.
4. Writes an `audit_log` row with `action = SystemInitialized`.

After completion, `GET /api/v1/setup/status` returns `{ "initialized": true }`, while `POST /api/v1/setup/initialize` returns `410 Gone` and the wizard
is permanently disabled.

---

## 9. Scheduled backups

`scripts/backup.ps1` is idempotent and self-verifying. Schedule it via Task
Scheduler:

```powershell
$action    = New-ScheduledTaskAction -Execute 'pwsh.exe' `
              -Argument '-NoProfile -File "C:\Program Files\SecureVault\scripts\backup.ps1"'
$trigger   = New-ScheduledTaskTrigger -Daily -At 2am
$principal = New-ScheduledTaskPrincipal -UserId 'NT SERVICE\SecureVault' -LogonType ServiceAccount
Register-ScheduledTask -TaskName 'SecureVault Nightly Backup' `
    -Action $action -Trigger $trigger -Principal $principal -RunLevel Highest
```

To restore:

```powershell
Stop-Service SecureVault
.\scripts\restore.ps1 -BackupFile 'C:\ProgramData\SecureVault\backups\securevault-backup-...svbk'
Start-Service SecureVault
```

---

## 10. Operational notes

- **Service logs:** Serilog writes to `C:\ProgramData\SecureVault\logs\` and to
  the Windows Event Log (`Application` → source `SecureVault`).
- **TLS cert renewal:** rebind via `New-WebBinding` and `AddSslCertificate`; no
  service restart required.
- **SQL Server backup vs application backup:** they cover different surfaces.
  The app backup script bundles the MEK with the database — restoring one
  without the other leaves all ciphertext unreadable.
- **Audit-log retention:** `RetentionCleanupJob` runs in-process and DELETEs
  rows older than `Logging:AuditRetentionDays`. The DELETE trigger permits this
  only when the executing principal is a member of `db_owner`. Grant the app
  login `db_owner` *only* if you want in-process retention; otherwise schedule
  a SQL Agent job under a `db_owner` user.
- **Migrations on upgrade:** generate new migrations with
  `dotnet ef migrations add <Name>` — the model snapshot is regenerated
  automatically. Apply on the server with `dotnet ef database update`.

---

## 11. Verifying the install

```powershell
# 1. Service is Running, Delayed Auto Start
Get-Service SecureVault | Select Name, Status, StartType

# 2. Kestrel listening on loopback only
Get-NetTCPConnection -LocalPort 8080 | Select LocalAddress, State

# 3. IIS binding present
Get-WebBinding -Name SecureVault

# 4. Database reachable and migrations applied
sqlcmd -S localhost -d securevault -E -Q "SELECT TOP 5 name FROM sys.tables"

# 5. End-to-end probe
Invoke-WebRequest "https://vault.example.com/api/v1/setup/status" -UseBasicParsing
```


## Security update migration (September 2026)

1. Back up the database and encryption/signing keys; stop every SecureVault service instance.
2. Check `dbo.__EFMigrationsHistory`. For an existing vault it must contain
   `20240101000000_InitialSchema`. This release adds the EF discovery attributes
   missing from the original migration. If tables were created manually and this
   history entry is absent, compare the deployed schema with the initial migration
   and establish an EF baseline before running the update. Do not run the initial
   CREATE TABLE migration over an existing schema, or remove existing tables.
3. From this source checkout, install the .NET 8 EF tool if necessary:
   `dotnet tool install --global dotnet-ef --version 8.0.10`.
   Apply the checked-in migrations using the `dotnet ef database update` command
   in section 5, with an administrator connection. Do not generate a new migration
   as part of deployment. The new migration is `20260905000000_SecurityState`.
4. Confirm `system_state` contains row 1 with `is_initialized = 1` for an existing
   vault; confirm both `users` and `refresh_tokens` have `security_version` columns.
   Existing refresh tokens are revoked by the migration. Fresh databases start
   with `is_initialized = 0` and complete the setup wizard once.
5. Deploy the application and restart it. All existing browser sessions must sign
   in again. Verify administrator login, a restricted user's access, secret
   reveal/auditing, and the Account security page before reopening general access.

The application does not migrate the database at runtime. Its database account
continues to require only the existing runtime grants. Schema changes require
an operator connection. API tokens continue to use current account status and
roles on every request; review/revoke any existing token whose origin is uncertain.

Audit writes now fail closed. A failed audit insert rolls back the corresponding
secret/user/ACL mutation and prevents secret disclosure. Monitor database errors
when deploying; do not bypass the audit requirement to resolve an outage.

Rollback requires restoring a matching application/database backup while all
instances are stopped. Do not downgrade to code that accepts MFA challenges as
access tokens. Prefer fixing forward after the new migration.

## Strict secret permissions (December 2026)

A permission set on a secret now restricts it to the roles listed there. Earlier versions
left other roles with the access they had through the folder, so some users may lose access.

**Before** deploying, list who is affected. The script only reads:

```powershell
sqlcmd -S localhost -d securevault -E -W -s "," -i scripts\report-secret-acl-impact.sql -o impact.csv
```

No rows means nobody is affected. To keep someone's access, add one of their roles to the
secret first. No database migration is needed for this change.

Viewing version history now needs Change permission; it previously needed only View.

## Accounts and MFA (December 2026)

Back up, then apply the `AccountSecurity` migration with `dotnet ef database update` before
starting the new version. It adds two columns to `users` and the `mfa_recovery_codes` table.

Users who already have MFA keep it, but have no recovery codes. Ask them to create some under
**Account security**. Keep at least two Super Admins: an administrator cannot reset their own MFA.

## Active Directory sign-in (optional)

Back up, then apply the `DirectorySignIn` migration with `dotnet ef database update` before
starting the new version. This is needed whether or not you use AD.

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

3. **Configure it** in `securevault.env`, then re-run `install-windows-service.ps1` and restart the service:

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

## Encrypted notes (December 2026)

Notes on secrets used to be stored as readable text. They are now encrypted like secret values.
Existing notes, including those of secrets in the trash, are encrypted when the new version first
starts. The vault stays usable meanwhile.

1. **Test a backup first.** Run `scripts\backup.ps1`, then restore it on a **test server** and check
   that secrets and notes can be read. This change cannot be undone by reverting the migration; going
   back means restoring that backup.
2. Stop the service, apply the `EncryptedNotes` migration with `dotnet ef database update`, deploy, and
   start the service.
3. **Confirm it finished.** This should return 0. If it doesn't within a few minutes, check the service log.

   ```sql
   SELECT COUNT(*) FROM secrets WHERE notes IS NOT NULL;
   ```

   The audit log also shows a `SystemNotesEncrypted` entry with the number converted, if there were any.
4. **Clear leftovers.** SQL Server can keep old text in freed space inside the database file. As a
   `sysadmin`, in a quiet period:

   ```sql
   EXEC sp_clean_db_free_space @dbname = N'securevault';
   ```

5. **Retire old backups.** Backups made before this step, and transaction log backups that span it, still
   contain readable notes. `backup.ps1` files are themselves encrypted; SQL Server's own backups may not
   be. Once a new backup is made and tested, delete the old ones when your retention rules allow.
