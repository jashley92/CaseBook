# CaseBook — deploy/

Install, upgrade and SQL Server ledger tooling for an on-prem **Windows Server 2022 + IIS + SQL Server 2022**
host. Follow the runbooks in **[../docs/INSTALL.md](../docs/INSTALL.md)** (including the **server sizing specs**)
and **[../docs/UPGRADE.md](../docs/UPGRADE.md)**; this folder is the toolbox they use. It ships inside every
release bundle (`casebook-<version>.zip` → `deploy\`), next to the published app (`app\`).

All scripts need Windows PowerShell 5.1 and run with Windows integrated authentication; none writes a secret in plain
text unless told to (`-SmtpPasswordSource Literal`). An SMTP password is asked for at install time, never read from
the answers file; the usual path is to enter it in Administration after install (`SmtpSignIn = 'App'`).

| File | Purpose |
|---|---|
| `New-CaseBookConfig.ps1` | **Start here.** Interactive generator — prompts for every value and writes `casebook.config.psd1`. |
| `casebook.config.template.psd1` | Answers-file template to copy/fill by hand instead of running the generator. |
| `Install-Database.ps1` | Provision the SQL DB + app-pool login (Windows auth). Run first, as SQL sysadmin. |
| `Install-CaseBook.ps1` | Publish the app (from a repo clone) **or**, with `-SkipPublish`, use an app already copied into the site folder (from the release bundle); create the IIS site and app pool, write prod config, ACL the data dirs, carve `/api`, `/health`, `/branding/logo` and `/agenda/feed.ics` out as anonymous (the app authenticates the API and the feed itself, and the probes give a status word only). Run as local admin. Re-running keeps the existing `appsettings.Production.json` (writing the new one beside it as `.new`; `-ReplaceSettings` overwrites it) and leaves existing bindings alone. Checks the IIS WebSocket Protocol feature and that WebSockets aren't off for the site, and offers to fix either (`-InstallWebSockets` fixes them unasked). |
| `Upgrade-CaseBook.ps1` | **Upgrade an existing site** to a newer build (from a release bundle, an app folder, or `-Build`). Backs up DB + config + binaries, runs a migration-compatibility preflight, reads the database backup back (`RESTORE VERIFYONLY`), warns while people have CaseBook open, swaps binaries without touching config/data, and rolls back on any failure after it stops the pool, starting the previous build again only on a database whose migrations it knows. On a `DbaApplies` install (read from the app account's role, or `-SchemaMode`) it stops until the DBA has applied the new schema. Windows PowerShell 5.1 only. Checks the anonymous carve-outs (`/api`, `/health`, `/branding/logo`, `/agenda/feed.ics`) and sets any a site installed before CAP-37 lacks, before the new build starts (`-WhatIf` only reports them). Warns, never stops, when the IIS WebSocket Protocol feature is missing or WebSockets are off for the site, and when a host name has no Kerberos SPN on the account that decrypts its tickets (with the `setspn` command). See **[../docs/UPGRADE.md](../docs/UPGRADE.md)**. |
| `Test-CaseBookBundle.ps1` | Check a release bundle's signature and SHA-256 as the upgrade does, without upgrading: on a workstation before copying it to the server, or before a first install. See **[Checking a bundle](#checking-a-bundle)**. |
| `Verify-Install.ps1` | Readiness + smoke test: `-ConfigFile` validates the answers file resolves (account/groups/cert/paths/SQL) **before** installing; `-Url` is the post-install smoke test (app pool, a signed-in request, and the anonymous `/api`, `/health/live`, `/health/alarms`, `/branding/logo` and `/agenda/feed.ics`, then each host name's Kerberos SPN (a warning, with the `setspn` command), the IIS WebSocket Protocol feature, WebSockets on for the site (`-SiteName`), and a real WebSocket handshake to `/_blazor`). |
| `keytool/casebook-keytool.exe` | *(Release bundle)* The evidence key tool (PROD-57): split the key into shares, check a share, run a recovery drill, recover the key onto a new certificate, export evidence as the original files. `verify-restore` checks a restored copy for the restore drill; `new-signing-key`, `signing-key-pfx` and `signing-public-key` make and move seal-signing keys (§2). See **[../docs/OPERATIONS.md](../docs/OPERATIONS.md) §2, Evidence key**. CAP-05: `protect-secret` turns a secret (the SMTP password, a webhook token) into a `@protected:` value encrypted to a certificate, and `check-secret` says whether one opens here; `Install-CaseBook.ps1 -SmtpSignIn Password -SmtpPasswordSource Protected` runs it for you. See **§6** there. |
| `appsettings.Production.template.json` | Production config template; the installer substitutes `__PLACEHOLDERS__`. |
| `sql/01-Create-Database.sql` | The DDL the DB installer runs (database, recovery model, login/user, grants). |
| `Backup-CaseBook.ps1` | Back up CaseBook as one set: the database (with checksums, then `RESTORE VERIFYONLY`) and its folders (keys, Data Protection keys, seals, reports, branding, templates), with evidence in a mirror the sets share; records it for Diagnostics. `-Register` makes it a nightly task, with a log backup every 15 minutes (`-Log`). **Not** for a server a backup product already backs up (use the next one). See **[../docs/OPERATIONS.md](../docs/OPERATIONS.md) §1.1**. |
| `Update-CaseBookBackupStatus.ps1` | Record the newest backup a backup product took, from SQL Server's own backup history, for Diagnostics. Takes no backup. `-Register` runs it hourly. See **§1.1**. |
| `Test-CaseBookRestore.ps1` | The restore drill: restore a backup set (or check a copy your product restored) into a scratch copy, DBCC CHECKDB, whether the installed build runs on it (`--verify-database`), then `casebook-keytool verify-restore` (audit chain, seals, evidence files and hashes, evidence key); records a verified restore, or why it failed. Never takes the live database's name, and drops only a scratch database a drill marked as its own. `-Register` makes it a monthly task. Exit 2 = a check failed. See **§1.3**. |
| `lib/CaseBookBackup.ps1` | Helpers the backup scripts share: the site's settings, the backup set's folders, the status file, scheduled tasks. |
| `Enable-Ledger.ps1` | *(Recommended, one-way)* Turn on the SQL Server ledger for the audit log, seals and custody events (E-10). Requires a full backup from the last 24 h. See **[../docs/OPERATIONS.md](../docs/OPERATIONS.md) §7**. |
| `Export-LedgerDigest.ps1` | Save a ledger digest to `LedgerDigestPath` (`-Register` schedules it daily; exit 1 on failure). |
| `Verify-LedgerDigests.ps1` | Verify the ledger tables against the saved digests (exit 1 = possible tampering; 2 = couldn't run the check; `-Register` schedules it every fourth Sunday). |
| `lib/CaseBookSql.ps1` | SqlClient helpers the ledger scripts share (no SqlServer module or sqlcmd needed). |
| `lib/CaseBookRelease.ps1` | The bundle check the upgrade and `Test-CaseBookBundle.ps1` share: the signature against the pinned keys, then the SHA-256. |
| `lib/CaseBookReleaseKeys.ps1` | The release signing keys this copy of the scripts trusts. Written only by `tools/signing/New-ReleaseSigningKey.ps1`. |
| `lib/CaseBookStamp.ps1` | Date stamps for file names and records in the invariant culture (`Get-CaseBookStamp`, `ConvertFrom-CaseBookStamp`), so they sort and parse on a server of any culture. |
| `lib/CaseBookKerberos.ps1` | Whether each host name's `HTTP/<host>` SPN is on the account that decrypts Kerberos tickets (the computer account with IIS's defaults, else the app pool's), read from the directory over LDAP: missing, on another account, or on two, with the `setspn` that fixes it. Changes nothing. |
| `lib/CaseBookAdGroups.ps1` | Resolves the role groups to `DOMAIN\Group` for the installers (a bare name maps only the web server's domain). |
| `sql/02-Enable-Ledger.sql` | The DDL `Enable-Ledger.ps1` runs. |
| `sql/casebook-schema-sqlserver.sql` | Idempotent full-schema script for DBAs who apply the schema by hand (`-SchemaMode DbaApplies`). |

## Checking a bundle

From v1.22.0 each release has three files: `casebook-<version>.zip`, its `.sha256`, and its `.sig`, a signature by
CaseBook's release key ([ADR 0019](../docs/decisions/0019-releases-are-signed-with-a-pinned-key.md)). `Upgrade-CaseBook.ps1`
checks a bundle before it expands it or runs anything in it, with the scripts already installed (a bundle can't vouch
for itself):

1. **The signature.** A `.sig` beside the zip must verify against a key `lib\CaseBookReleaseKeys.ps1` pins; one that
   doesn't is refused. While a key is pinned, a bundle with no `.sig` is refused unless `-AllowUnsigned` (a release from
   before signing, v1.21.0 and earlier).
2. **The SHA-256.** `-ExpectedSha256 <hex>`, else the `.sha256` beside the zip, must match. With neither, and no valid
   signature, it's checked against the release's `.sha256` on github.com; a host that can't reach it warns and carries on.

On a server without github.com, copy the `.sig` and `.sha256` from the release page next to the zip. `-Version`
downloads all three itself.

`Test-CaseBookBundle.ps1 <zip>` runs the same checks and nothing else (no IIS, SQL or administrator rights). Run it from
a deploy folder you already trust: an earlier release's, or the kept copy beside the site. A first install has no
earlier scripts on the server, so check the bundle this way on a workstation first, or compare its hash with the
release page.


Both installers take every setting as **parameters** *or* from a single **`-ConfigFile casebook.config.psd1`**
answers file (a parameter you also pass wins). Generate the file once, copy it to both hosts, and each step is a one-liner:

```powershell
.\New-CaseBookConfig.ps1                                    # prompts -> casebook.config.psd1
.\Verify-Install.ps1  -ConfigFile .\casebook.config.psd1    # readiness check, on each host before its step
.\Install-Database.ps1 -ConfigFile .\casebook.config.psd1   # on the SQL host (sysadmin)
.\Install-CaseBook.ps1 -ConfigFile .\casebook.config.psd1   # on the web host (elevated)
.\Verify-Install.ps1  -Url https://casebook.contoso.com/    # post-install smoke test
```

The answers file holds **no passwords** (a gMSA is passwordless; a normal service account's password is
passed with `-AppPoolCredential (Get-Credential)`, or the installer asks for it before changing anything). It names AD groups/hosts/account, so treat it as sensitive and don't commit it.

## Two ways the schema gets created

1. **App applies migrations at startup** (default, `-SchemaMode AppMigrates`) — the app account gets
   `db_owner`; on first start `Database.MigrateAsync()` builds/updates the schema from the
   **`IncidentManager.Migrations.SqlServer`** migrations assembly. Simplest; keeps future upgrades automatic.
2. **DBA applies the schema** (`-SchemaMode DbaApplies -ApplySchema`) — the app account gets only
   datareader/datawriter/EXECUTE, and `sql/casebook-schema-sqlserver.sql` creates the schema. Use where
   app identities may not hold DDL rights.

## Dual-provider migrations (dev SQLite / prod SQL Server)

Dev uses **SQLite** (migrations in `src/IncidentManager.Infrastructure/Persistence/Migrations`).
Prod uses **SQL Server**, in a separate assembly so both can coexist:
`src/IncidentManager.Migrations.SqlServer`. The provider is chosen at runtime from
`Database:Provider`; the SQL Server set is bound via `MigrationsAssembly` in
`Infrastructure/DependencyInjection.cs`.

### Regenerate the SQL Server migration / DDL after a model change

> **Only ever add migrations.** A migration that has shipped in a release tag must never be edited,
> removed, regenerated, or squashed. Databases installed from that release would no longer upgrade.
> CI enforces this (`tools/ci/check-migrations-immutable.sh`); see
> [docs/UPGRADE.md](../docs/UPGRADE.md#how-upgrades-stay-safe-across-releases).

```powershell
# From the repo root. The env var flips AppDbContextFactory to the SQL Server provider.
$env:IM_MIGRATIONS_PROVIDER = 'SqlServer'

# 1) add a migration to the SQL Server assembly
dotnet ef migrations add <Name> `
  --project src/IncidentManager.Migrations.SqlServer `
  --startup-project src/IncidentManager.Web --context AppDbContext

Remove-Item Env:\IM_MIGRATIONS_PROVIDER

# 2) refresh the DBA schema script (generated from the migrations, then made re-runnable; CI checks it's current)
bash tools/schema/sqlserver-script.sh
```

Add the matching SQLite migration the normal way (no env var) so dev and prod stay in step.
