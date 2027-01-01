# CLAUDE.md — SecureVault Development Guide

SecureVault is an on-premises, role-based secrets management application. It provides AES-256 encrypted storage, RBAC with secret-level permissions, MFA (TOTP), LDAP/AD integration, and comprehensive append-only audit logging.

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | ASP.NET Core 10.0 (C# 14) |
| Frontend | React 18 + TypeScript 5 + Vite |
| Database | Microsoft SQL Server 2019/2022 + Entity Framework Core 10 |
| Auth | JWT Bearer + Argon2id password hashing |
| Reverse Proxy | IIS (URL Rewrite + ARR 3.0) — TLS termination, security headers |
| Testing | xUnit + Moq + FluentAssertions + Testcontainers (MSSQL) |
| Deployment | Native Windows Service on Windows Server — no Docker |

---

## Project Structure

```
src/
  SecureVault.Api/           # ASP.NET Core API (controllers, middleware, services)
  SecureVault.Core/          # Domain layer (entities, enums, interfaces)
  SecureVault.Infrastructure/ # EF Core, migrations, encryption, LDAP services
  SecureVault.Tests/         # Unit/, Integration/, Security/ test suites
frontend/
  src/
    api/        # API client code
    components/ # React components
    pages/      # Page-level components
    stores/     # Zustand state management
    hooks/      # Custom React hooks
    utils/      # Utility functions
scripts/        # backup.ps1, restore.ps1, db-setup.sql (T-SQL), securevault-admin.ps1,
                # install-windows-service.ps1, install-iis-site.ps1,
                # iis-web.config, securevault.env.example
.github/workflows/  # ci.yml, security-scan.yml
```

---

## Build & Run

### Prerequisites
- .NET 10 SDK (pinned in `global.json`) — build time
- ASP.NET Core 10 Hosting Bundle — production host (includes IIS module)
- Node.js 20 — build time
- Microsoft SQL Server 2019 or 2022 — installed on the production host or a
  reachable database server (LocalDB / SQL Server Express are fine for dev)
- IIS with **URL Rewrite** + **Application Request Routing (ARR) 3.0** — TLS
  termination + reverse proxy in front of Kestrel

### Local Development

```powershell
# Backend (uses (localdb)\MSSQLLocalDB by default in appsettings.Development.json)
dotnet restore --use-lock-file
dotnet build --configuration Release
dotnet run --project src\SecureVault.Api\SecureVault.Api.csproj

# Frontend
cd frontend
npm ci
npm run dev   # Vite dev server at http://localhost:5173
```

### Production Deploy (no Docker)

See `INSTALL.md`. The `windows-install.yml` workflow follows it on a real Windows Server; keep the two in step.

The published app has two maintenance commands, run through `scripts/securevault-admin.ps1`:
`migrate` (database) and `rotate-key` (master key).

---

## Testing

```bash
# Unit tests only (no Docker needed)
dotnet test src/SecureVault.Tests/SecureVault.Tests.csproj \
  --filter "Category!=Integration&Category!=Security" \
  --collect:"XPlat Code Coverage"

# Integration + security tests (requires Docker for Testcontainers)
dotnet test src/SecureVault.Tests/SecureVault.Tests.csproj \
  --filter "Category=Integration|Category=Security"

# Frontend type checking
cd frontend && npm run type-check

# Frontend linting (zero-warning policy)
cd frontend && npm run lint

# Functional tests in a browser (Playwright). Needs Docker and the .NET SDK: starts its own
# empty vault and removes it afterwards. First time: npx playwright install chromium
cd frontend && npm run e2e
```

The report and the API's log are in `frontend/e2e/.tmp/`. Playwright tests create their own users,
folders and secrets through the `vault` fixture, so they can run side by side.

**Schema changes:** after changing an entity or its configuration, add a migration.
CI fails if the model and the migration snapshot disagree.

```bash
dotnet ef migrations add <Name> --output-dir Data/Migrations \
  --project src/SecureVault.Infrastructure --startup-project src/SecureVault.Api
```

**Coverage requirement:** Minimum 15% line coverage enforced in CI.

---

## Code Standards

### Backend (C#)
- Nullable reference types enabled; treat all warnings as errors
- Use Fluent configuration for EF Core entity mappings (no data annotations)
- snake_case for database column names (EFCore.NamingConventions)
- Never log sensitive data (secrets, keys, passwords)
- Generic error messages to users; detailed errors to structured logs only

### Frontend (TypeScript)
- Strict mode enabled; zero ESLint/TypeScript warnings allowed
- State management via Zustand stores
- Dark mode only. Use the shared classes in `src/index.css` (`btn`, `field`, `panel`, `rows`, ...) and wrap signed-in pages in `Page`
- Lock files (`package-lock.json`) must be committed

### Security Requirements
- Passwords hashed with **Argon2id**
- Secrets encrypted with AES-256-GCM (two-tier: MEK + per-secret DEK)
- TLS 1.2+ enforced; TLS 1.3 preferred
- All auth events logged to the append-only audit trail
- Clipboard auto-clears after 30 seconds for revealed secrets
- Account lockout: 5 failed logins; session timeout: 15 minutes idle

---

## Architecture Decisions

- **Two-Tier Encryption:** Master Encryption Key (MEK) stored as a host file at `C:\ProgramData\SecureVault\secrets\securevault-mek.bin`, NTFS-ACLed to `NT SERVICE\SecureVault` read-only and `BUILTIN\Administrators` full. Never stored in DB. Each secret has its own Data Encryption Key (DEK) encrypted by the MEK.
- **Append-Only Audit Log:** `INSTEAD OF UPDATE/DELETE` triggers on `dbo.audit_log` block modification by the application principal; `db-setup.sql` additionally `DENY`s those permissions to the app login for defense in depth.
- **JWT + httpOnly Cookies:** Stateless API auth; tokens stored in httpOnly secure cookies.
- **LDAP/AD in v1.0:** Enabled with `Auth__Mode=ldap`. `LdapServiceTests` runs against a real Samba AD domain in Docker.
- **HTTPS response compression disabled:** Mitigation for CRIME/BREACH attacks (`urlCompression`/`httpCompression` cleared in `scripts/iis-web.config`).
- **Tags column:** SQL Server has no native array type, so `Secret.Tags` is serialized via an EF Core `ValueConverter` to a U+001F-delimited `nvarchar(2048)`. Tag values may not contain U+001F.
- **Full-text search:** SQL Server's full-text catalog is optional and not always installed; the application performs LIKE-based search on `name`/`username` instead. Notes are encrypted, so they are decrypted and searched in memory.
- **Secret notes:** Encrypted with their own DEK (`notes_enc`, `notes_dek_enc`). Always go through `SecretNotes`.
- **Audit chain:** Never add to `AuditLogs` directly; use `IAuditService`, or `AuditChain` where there is no request. Each entry is hashed together with the one before it, so an entry added any other way reads as tampering. In a transaction, write the audit entry last: it takes a vault-wide lock.
- **API token scopes:** Enforced in `ApiTokenAuthMiddleware` by path and method. Read and ReadWrite tokens only reach `/secrets` and `/folders`, so new endpoints are closed to them by default.
- **Leaked passwords:** `PasswordPolicy` refuses the ones in `breached-passwords.txt`, an embedded list of hashes made by `scripts/update-breached-passwords.ps1`. No request leaves the server.
- **CSP:** `style-src 'self'`, so no `<style>` elements or `style` attributes in HTML. React's `style` prop is fine. Radix dialogs, selects and similar add `<style>` elements and would break.
- **Anything wrapped by the MEK** must also be re-wrapped in `MasterKeyRotation`.
- **Recursive ACL CTE:** SQL Server doesn't support the `WITH RECURSIVE` keyword. `PermissionService` uses the standard T-SQL recursive CTE form and inlines role-id parameters as `IN (@p1, @p2, ...)` since EF Core's `SqlQueryRaw` cannot expand collections.

---

## CI/CD (GitHub Actions)

**`ci.yml`** — Runs on push to `main`, `develop`, `feature/*`, `hotfix/*` and on PRs:
1. Frontend: `npm ci` → type-check → build → `npm audit`
2. Backend: restore → build → unit tests → vulnerability scan
3. Integration tests (Testcontainers + Microsoft SQL Server 2022)
4. Browser tests (Playwright); the report is uploaded if they fail
5. Trivy filesystem scan (fails on CRITICAL/HIGH CVEs)

> Note: there is no production Docker image. The Testcontainers-based
> integration test suite still requires a Docker daemon on the CI runner
> because it spins up the `mcr.microsoft.com/mssql/server:2022-latest`
> container for tests; production runs natively as a Windows Service.

**`windows-install.yml`** — Installs on Windows Server with SQL Server Express and IIS, then backs up, restores and rotates the key.

**`security-scan.yml`** — Weekly (Mondays 02:00 UTC):
- CodeQL SAST (C# + JavaScript)
- Dependency audit: npm and NuGet (fails on HIGH severity)

---

## Useful References

- `SecureVault_PRD.md` — Product requirements and feature specifications
- `SecureVault_TechSpec.md` — Technical architecture and design decisions
- `CODE_REVIEW.md` — Security code review findings with severity ratings
- `INSTALL.md` — Step-by-step Windows Server + SQL Server installation guide
- `.env.example` — Variables for shell scripts (backup/restore, db setup)
- `scripts/securevault.env.example` — App env vars loaded into the service's `Environment` registry block
- `scripts/install-windows-service.ps1` — Folders, keys, settings file, permissions and the Windows service; safe to repeat
- `scripts/install-iis-site.ps1` + `scripts/iis-web.config` — IIS site + URL Rewrite / ARR reverse-proxy config
- `scripts/backup.ps1` / `scripts/restore.ps1` — AES-256-GCM-encrypted backups bundling the DB + MEK
- `scripts/db-setup.sql` — T-SQL: application login with least privilege; `securevault-admin.ps1 migrate` runs it
