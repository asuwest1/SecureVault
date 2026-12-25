-- SecureVault Database Setup (Microsoft SQL Server)
-- Run as a sysadmin login (e.g. sa) against the SecureVault database.
--
-- Expects three sqlcmd variables. AppPassword is only used for a SQL login; give
-- it any value for a Windows account.
--
-- securevault-admin.ps1 migrate runs this for the service's own Windows account.
-- Example for a SQL login:
--   sqlcmd -S dbserver -E -C -b -i db-setup.sql -v DbName=securevault AppLogin=securevault_app AppPassword=...
--
-- NOTE: Run AFTER `securevault-admin.ps1 migrate` has created the schema —
-- the audit-log immutability triggers are created by the EF migration; this
-- script only manages the SQL login/user and least-privilege grants.

SET NOCOUNT ON;
SET XACT_ABORT ON;

:on error exit

-- ─────────────────────────────────────────────────────────────────────────────
-- 1. Ensure database exists. (For production, create with the proper data/log
--    file paths and recovery model beforehand; this is a safety net for dev.)
-- ─────────────────────────────────────────────────────────────────────────────
IF DB_ID(N'$(DbName)') IS NULL
BEGIN
    DECLARE @createDb nvarchar(max) = N'CREATE DATABASE ' + QUOTENAME(N'$(DbName)');
    EXEC (@createDb);
END
GO

USE [$(DbName)];
GO

-- ─────────────────────────────────────────────────────────────────────────────
-- 2. Create the server login (idempotent). A name like NT SERVICE\SecureVault or
--    DOMAIN\account is a Windows account and has no password here.
-- ─────────────────────────────────────────────────────────────────────────────
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$(AppLogin)')
BEGIN
    DECLARE @createLogin nvarchar(max) = N'CREATE LOGIN ' + QUOTENAME(N'$(AppLogin)') +
        CASE WHEN N'$(AppLogin)' LIKE N'%\%' THEN N' FROM WINDOWS'
             ELSE N' WITH PASSWORD = ' + QUOTENAME(N'$(AppPassword)', '''') + N', CHECK_POLICY = ON' END;
    EXEC (@createLogin);
END
GO

-- ─────────────────────────────────────────────────────────────────────────────
-- 3. Map login to a database user with least privilege. After restoring onto
--    another server the user exists but belongs to the old server's login.
-- ─────────────────────────────────────────────────────────────────────────────
DECLARE @mapUser nvarchar(max) =
    CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$(AppLogin)')
         THEN N'ALTER USER ' + QUOTENAME(N'$(AppLogin)') + N' WITH LOGIN = ' + QUOTENAME(N'$(AppLogin)')
         ELSE N'CREATE USER ' + QUOTENAME(N'$(AppLogin)') + N' FOR LOGIN ' + QUOTENAME(N'$(AppLogin)') END;
EXEC (@mapUser);
GO

-- Required runtime grants
EXEC sp_addrolemember N'db_datareader', N'$(AppLogin)';
EXEC sp_addrolemember N'db_datawriter', N'$(AppLogin)';
GO

-- Lets the nightly backup task run as SYSTEM
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'NT AUTHORITY\SYSTEM')
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'NT AUTHORITY\SYSTEM')
        CREATE USER [NT AUTHORITY\SYSTEM] FOR LOGIN [NT AUTHORITY\SYSTEM];
    EXEC sp_addrolemember N'db_backupoperator', N'NT AUTHORITY\SYSTEM';
END
GO

-- Lets the application remove audit entries more than a year old, and nothing newer
DECLARE @grantTrim nvarchar(max) =
    N'GRANT EXECUTE ON dbo.trim_audit_log TO ' + QUOTENAME(N'$(AppLogin)');
EXEC (@grantTrim);
GO

-- ─────────────────────────────────────────────────────────────────────────────
-- 4. Audit-log append-only enforcement
-- The EF Core initial migration installs INSTEAD OF UPDATE/DELETE triggers
-- on dbo.audit_log. They block all UPDATEs and allow DELETE only to db_owner,
-- which dbo.trim_audit_log runs as (used by the retention job).
-- Verify the triggers exist:
-- ─────────────────────────────────────────────────────────────────────────────
IF OBJECT_ID(N'dbo.audit_log', N'U') IS NULL
BEGIN
    RAISERROR('audit_log table not found — run "securevault-admin.ps1 migrate" first, then re-run this script.', 10, 1) WITH NOWAIT;
END
ELSE
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sys.triggers WHERE name = N'trg_audit_log_no_update')
        RAISERROR('WARNING: trg_audit_log_no_update missing on audit_log.', 10, 1) WITH NOWAIT;
    IF NOT EXISTS (SELECT 1 FROM sys.triggers WHERE name = N'trg_audit_log_no_delete')
        RAISERROR('WARNING: trg_audit_log_no_delete missing on audit_log.', 10, 1) WITH NOWAIT;

    -- Belt-and-braces: explicitly DENY UPDATE/DELETE on audit_log to the app user.
    -- (INSTEAD OF triggers already block, but DENY makes intent explicit and
    -- protects against the triggers being dropped accidentally.)
    DECLARE @denySql nvarchar(max) =
        N'DENY UPDATE, DELETE ON dbo.audit_log TO ' + QUOTENAME(N'$(AppLogin)');
    EXEC (@denySql);
END
GO

PRINT 'SecureVault database setup complete.';
GO
