# SecureVault — User Guide

SecureVault is a role-based secrets management application. It stores credentials, API keys, certificates, and other sensitive data in AES-256 encrypted vaults with granular per-secret access control and a tamper-evident audit log.

---

## Table of Contents

1. [Concepts](#1-concepts)
2. [Logging In](#2-logging-in)
3. [Multi-Factor Authentication (MFA)](#3-multi-factor-authentication-mfa)
4. [The Vault Interface](#4-the-vault-interface)
5. [Managing Secrets](#5-managing-secrets)
6. [Folders](#6-folders)
7. [Roles and Permissions](#7-roles-and-permissions)
8. [Viewing Secrets Securely](#8-viewing-secrets-securely)
9. [Version History](#9-version-history)
10. [API Tokens](#10-api-tokens)
11. [User Management (Administrators)](#11-user-management-administrators)
12. [Audit Log](#12-audit-log)
13. [Session Security](#13-session-security)
14. [Security Best Practices](#14-security-best-practices)

---

## 1. Concepts

Understanding these terms will help you use SecureVault effectively.

| Term | Description |
|------|-------------|
| **Secret** | Any sensitive item: password, API key, certificate, SSH key, or free-form note. |
| **Folder** | A container used to organize secrets hierarchically. Permissions can be set at the folder level. |
| **Role** | A named group of permissions. Users are assigned roles; roles are granted access to secrets or folders. |
| **Permission** | One of: **View**, **Add**, **Change**, or **Delete** — granted per secret or folder to a role. |
| **Super Admin** | A built-in administrator account that can manage users, roles, and the audit log. Cannot be locked out. |
| **MEK** | Master Encryption Key — a server-side key used to protect per-secret encryption keys. Never leaves the server. |
| **DEK** | Data Encryption Key — a unique key generated for each secret, encrypted by the MEK. |
| **Audit Log** | An append-only record of every significant action in the system. Cannot be altered or deleted. |

---

## 2. Logging In

1. Navigate to your SecureVault URL (e.g., `https://vault.example.com`).
2. Enter your **username** and **password**. If your organization uses directory sign-in, use your Windows username (without the domain or an email address) and Windows password.
3. Click **Sign In**.

### Account Lockout

After **5 consecutive failed login attempts** your account is locked for **15 minutes**. Contact your administrator to unlock it sooner.

### Changing Your Password

Open **Account security** from the vault sidebar and use **Change password**. New passwords need at least 12 characters, with upper and lower case letters, a digit and a special character, and must not be in lists of leaked passwords. Your other sessions are signed out.

If an administrator resets your password, sign in with the temporary one they give you. You must choose your own before you can do anything else.

### First-Time Setup

If SecureVault has not yet been initialized you will be redirected to the **First Run Setup** page. Fill in the super-admin credentials to initialize the vault. This page is only available once.

---

## 3. Multi-Factor Authentication (MFA)

SecureVault supports TOTP-based MFA (compatible with Google Authenticator, Authy, 1Password, and any RFC 6238 authenticator).

### Completing an MFA Prompt

If your account has MFA enabled:

1. After entering your password, you will be shown a **verification code** prompt.
2. Open your authenticator app and enter the current 6-digit code.
3. Click **Verify**.

Each code works once. If you have just used one, wait for the next.

If you don't have your authenticator, enter one of your recovery codes instead. If you have neither, ask an administrator to reset your MFA.

### Enrolling MFA (if not yet enabled)

1. Open **Account security** from the vault sidebar.
2. Select **Set up MFA**.
3. Scan the QR code with your authenticator, or add a time-based account manually using the setup key.
4. Enter its current six-digit code and select **Enable MFA**.
5. Download your 10 recovery codes. They are shown only once.

The current session remains signed in; other browser sessions are invalidated.
MFA is enabled only after the code is verified.

If your organization requires MFA, you are taken to this setup when you sign in, and can't do anything else until it is done.

### Recovery Codes

Each recovery code signs you in once. Store them securely outside SecureVault. **Account security** shows how many are left. To replace them all, enter a current code from your authenticator there. Accounts that enabled MFA before recovery codes existed have none until they do this.

---

## 4. The Vault Interface

After login you land on the **Vault** page, which is divided into three areas:

```
+------------------+----------------------------------------+
|   Folder Tree    |            Secret List                 |
|                  |  [Search...]   [+ New Secret]          |
|  > My Folder     |  ----------------------------------------|
|    > Sub-folder  |  Name         Type     Folder   Actions |
|                  |  api-key-prod  API Key  Prod     ...    |
|                  |  db-password   Password Prod     ...    |
+------------------+----------------------------------------+
```

### Navigation

- **Folder tree** (left) — Click a folder to filter the secret list. Click the root to show all accessible secrets.
- **Search bar** — Full-text search across secret names and descriptions.
- **Type filter** — Filter secrets by type (Password, API Key, Certificate, SSH Key, Note).
- **+ New Secret** — Opens the secret creation form.

---

## 5. Managing Secrets

### Create a Secret

1. Click **+ New Secret**.
2. Fill in the fields:

   | Field | Required | Description |
   |-------|----------|-------------|
   | Name | Yes | Human-readable identifier (e.g., `prod-db-password`) |
   | Type | Yes | Password / API Key / Certificate / SSH Key / Note |
   | Value | Yes | The sensitive data to store |
   | Folder | No | The folder this secret belongs to |
   | Description | No | Context about what this secret is for |
   | Tags | No | Comma-separated labels for filtering |
   | Expiry Date | No | Optional expiry date; expired secrets are flagged in the UI |

3. Click **Save**. The value is encrypted client-side before being sent to the server.

### Edit a Secret

1. Locate the secret in the list.
2. Click the **...** (actions) menu and select **Edit**, or click the secret name to open its detail page, then click **Edit**.
3. Modify the fields and click **Save**.

Changing the value keeps the old one as a version. Up to 20 previous versions are retained (see [Version History](#9-version-history)).

### Delete a Secret

1. Open the secret's actions menu and select **Delete**.
2. Confirm the deletion in the dialog.

Deleted secrets are kept in the **Trash** for 30 days, then removed for good. Open **Trash** from the sidebar and click **Restore** to bring one back. You see the secrets you have **Change** permission on.

### Import Secrets (Administrators)

**Admin → Import** brings in a CSV file or a KeePass export (in KeePass: **File → Export → KeePass XML (2.x)**).

1. Choose the file and the folder to import into, and click **Check file**. Nothing is changed yet.
2. Look through what will be imported and what can't be, then click **Import**.
3. Check a few secrets, then **delete the file**: it contains readable passwords.

A CSV file needs a first line naming its columns. `name` and `password` are required; `username`, `url`, `notes`, `folder` and `tags` are optional. Folders can be nested: `Network/Switches`.

Entries whose name and username already exist in the folder are left alone, so importing a file twice is safe. KeePass custom fields go into the notes. Attachments, old versions and the KeePass recycle bin are not imported.

### Search and Filter

- Type in the **Search** field to filter by name or description.
- Use the **Type** dropdown to show only secrets of a specific type.
- Click a folder in the tree to scope results to that folder.
- Filters can be combined.

---

## 6. Folders

Folders organize secrets hierarchically (up to 10 levels deep).

### Create a Folder

Super Admins manage folders under **Admin → Folders**. Enter a name under **New top-level folder**, or select a folder and use **New subfolder**. The same page renames and deletes folders. A folder can be deleted once it has no subfolders and no secrets, including secrets in the trash.

### Move a Secret to a Folder

Edit the secret and change the **Folder** field.

### Folder Permissions

Select a folder in **Admin → Folders**, choose a role and click **Add with View**, then tick what else the role may do. Changes are saved straight away, and apply to every secret in the folder and its subfolders.

---

## 7. Roles and Permissions

Roles are named groups of permissions. A user can have multiple roles.

### Permission Types

| Permission | What it allows |
|------------|---------------|
| **View** | Read the secret's metadata; reveal its value |
| **Add** | Create new secrets in the folder or vault |
| **Change** | Update an existing secret's value or metadata |
| **Delete** | Soft-delete a secret |

### Folder and Secret Permissions

Permissions set on a folder apply to every secret in it and its subfolders. Setting a permission on a **secret** restricts that secret: only roles listed on it have access, and folder permissions no longer count. Super Admins always have access.

Removing the last role from a secret lifts the restriction, and folder permissions apply again.

### Create a Role (Administrators)

Go to **Admin → Roles**, fill in **New role** and click **Create role**.

### Assign Permissions to a Role

For a whole folder, use **Admin → Folders** (see [Folders](#6-folders)).

To restrict a single secret, open it and use the **Access** section at the bottom. Adding the first role restricts the secret to the roles listed there. Removing the last one lifts the restriction.

### Delete a Role

Deleting a role removes it from its users, folders and secrets. A role cannot be deleted while a secret is restricted to that role alone, because the secret would open up to everyone with folder access. **Delete role** in **Admin → Roles** shows what would be affected before you confirm.

### Add or Remove Members

Select the role in **Admin → Roles**. Under **Members**, choose a user and click **Add member**, or click **Remove** next to one. Roles given through a directory group can only be changed in the directory. Changing someone's roles signs them out.

---

## 8. Viewing Secrets Securely

Secret values are never displayed automatically. You must explicitly reveal them.

### Reveal a Value

1. Navigate to the secret's detail page.
2. Click the **eye icon** (Reveal) button next to the value field.
3. The decrypted value is shown for 30 seconds, then hidden automatically.

### Copy to Clipboard

1. Click the **copy icon** next to the value field (or after revealing it).
2. The value is copied to your clipboard.
3. The clipboard is automatically cleared after **30 seconds**.

> **Note:** Always use the built-in copy feature rather than manually selecting and copying text. This ensures the clipboard is cleared promptly.

---

## 9. Version History

SecureVault keeps up to **20 previous versions** of each secret value.

You need **Change** permission on the secret. Open it and scroll to **Previous values**:

- **Reveal** shows an old value for 30 seconds. This is recorded in the audit log.
- **Restore** makes it the current value. The value it replaces is kept as a version, so you can undo this.

---

## 10. API Tokens

API tokens let scripts and build pipelines use SecureVault. A token never has more access than its owner.

### Create an API Token

1. Open **Account security → API tokens** from the vault sidebar.
2. Enter a name and an expiry date. A token can last up to a year; the date defaults to 90 days from now.
3. Choose what it can do:
   - **Read secrets**
   - **Read and change secrets**: also create, delete and restore them
   - **Do everything, including administration** (Super Admins only). Avoid this where you can.
4. Click **Create token** and copy it. It is shown only once.

Tokens work without MFA, and can't create other tokens.

### Use an API Token

Pass the token in the `X-Api-Token` header:

```bash
curl -H "X-Api-Token: <your-token>" \
     https://vault.example.com/api/v1/secrets
```

### Revoke an API Token

1. Open **Account security → API tokens** from the vault sidebar.
2. Click **Revoke** next to the token.

> **Security note:** Treat API tokens like passwords. Store them in your CI/CD platform's secrets store, not in source code.

---

## 11. User Management (Administrators)

Only users with the **Super Admin** flag can access the User Management section.

### Create a User

1. Go to **Admin → Users**.
2. Click **+ New User**.
3. Fill in:

   | Field | Required | Description |
   |-------|----------|-------------|
   | Username | Yes | Unique login identifier |
   | Email | Yes | Contact address |
   | Password | Yes | Must meet complexity requirements |
   | Super Admin | No | Grants full administrative access |

4. Click **Create**. The user can log in immediately.

### Edit a User

1. Open the user in **Admin → Users**.
2. Modify the **email**, **active status**, or **super admin** flag.
3. Click **Save**.

### Deactivate a User

1. Open the user in **Admin → Users**.
2. Toggle **Active** to off.
3. Click **Save**.

Deactivated accounts cannot log in but are retained for audit trail completeness. They are never permanently deleted.

> **Tip:** Deactivate accounts immediately when an employee leaves the organization.

### Require MFA

Go to **Admin → Sign-in settings** and select **Require MFA for everyone**. You must have MFA yourself first. People already signed in without it are asked to set it up within 15 minutes. To require it for one person only, click **Require MFA** next to them in **Admin → Users**.

API tokens are not affected by MFA.

### Directory (Active Directory) Users

Once directory sign-in is set up on the server (see INSTALL.md), go to **Admin → Sign-in settings** and link each directory group to a role. Members can then sign in; their account is created the first time. Someone in no linked group cannot sign in.

- **Roles follow the groups.** They are updated at each sign-in and every 15 minutes. You can add extra roles by hand; those are kept, but don't replace group membership.
- **Leavers:** disabling an account in the directory, or removing it from every linked group, ends that person's sessions and API tokens within 15 minutes.
- **Super Admin** is never granted by a group. Turn it on per user.
- **Deactivating** a user in SecureVault always wins, whatever the directory says.

Keep at least one local Super Admin, so you can still get in when the directory is unavailable.

### Unlock a Locked Account

If a user is locked out after 5 failed login attempts:

1. Go to **Admin → Users**. The account shows a **Locked** badge.
2. Click **Unlock** next to it.

The lockout clears and the user can log in again immediately.

### Reset a Password

Click **Reset password** next to the user. SecureVault shows a temporary password once; give it to the user securely. They are signed out, and must choose a new password when they next sign in. Their API tokens keep working. Directory (LDAP) accounts are managed in the directory instead.

### Reset MFA

If a user has lost both their authenticator and recovery codes, click **Reset MFA** next to them. This removes their MFA, signs them out and revokes their API tokens. Confirm who is asking first.

You cannot reset your own password or MFA here. Another administrator must reset your MFA, so keep at least two.

---

## 12. Audit Log

Every significant action in SecureVault is recorded in an audit log, which nobody can change or delete from within SecureVault. Entries are kept for at least a year.

### Events That Are Logged

- Login attempts (successful and failed), lockouts. For a username that does not exist, only the address it came from is recorded, in case someone typed their password there
- MFA verification attempts, recovery code use and MFA resets
- Password changes, password resets and account unlocks
- Sign-in setting changes and access removed by the directory sync
- Secret creation, retrieval (value revealed), update, and deletion
- Role and permission changes
- User creation, deactivation, and role assignments
- API token creation and revocation
- Imports, permanent removal of deleted secrets, and master key changes

### Viewing the Audit Log

Super Admins can open **Admin → Audit Log**. Entries are shown newest first.

### Check for Tampering

Click **Check for tampering**. SecureVault checks every entry against a chain of signatures, which shows whether anyone changed, added or removed entries directly in the database. It also does this every night.

If it finds a problem, it shows the first entry affected. Entries before that one are intact. Leave the database and its backups as they are, and compare them with your syslog server.

### Export the Audit Log

Click **Export CSV** to download every entry, with its time, action, user, target and IP address.

---

## 13. Session Security

SecureVault enforces several automatic security controls on your session.

### Automatic Logout

Your session expires automatically after **15 minutes of inactivity**. A warning appears at the 14-minute mark. Any mouse movement, keypress, or click resets the idle timer.

When the session expires you are redirected to the login page. Unsaved changes may be lost.

### Token Refresh

Authentication tokens are short-lived and refreshed silently in the background. If a refresh fails (e.g., server restart) you will be redirected to login.

### Clipboard Auto-Clear

When you copy a secret value using the built-in copy button, the clipboard is cleared after **30 seconds**. You will see a countdown indicator. To clear the clipboard immediately, copy any non-sensitive text.

### httpOnly Cookies

Authentication tokens are stored in `httpOnly` cookies, not in browser storage. They are not accessible to JavaScript and are protected against XSS-based token theft.

---

## 14. Security Best Practices

Follow these guidelines to use SecureVault safely:

**Accounts and Passwords**
- Use a strong, unique password for your SecureVault account (16+ characters, mixed character types).
- Enable MFA on your account and store your recovery codes securely.
- Never share your credentials with colleagues; create separate accounts for each person.

**Secrets**
- Use the built-in copy button rather than manually selecting text.
- Set expiry dates on secrets that rotate periodically (e.g., 90-day API keys).
- Use descriptive names and descriptions to avoid confusion.
- Organize secrets in folders and use roles to apply least-privilege access.

**API Tokens**
- Create separate API tokens for each integration (one token per pipeline/service).
- Give each token the least access and the shortest life that works.
- Revoke tokens immediately when a pipeline or integration is decommissioned.
- Never commit API tokens to source code repositories.

**Access Control**
- Apply the principle of least privilege: grant only the permissions a role actually needs.
- Review role assignments regularly, especially after team changes.
- Deactivate user accounts immediately upon employee departure.

**Monitoring**
- Review the audit log regularly for unexpected access patterns.
- Forward the audit log to a syslog server or SIEM, so there is a copy nobody can change along with the database.
- Investigate any failed login bursts — they may indicate a brute-force attempt.
