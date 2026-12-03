# CaseBook — First Install (Windows Server 2022 + SQL Server 2022)

End-to-end procedure to stand up a fresh production instance. For ongoing operations
(backup/DR, key rotation, host hardening) see **[OPERATIONS.md](OPERATIONS.md)**; that runbook's
**Deploy-time Checklist** (§4) is the sign-off list for this install. To move an **existing** instance
to a newer build later, see **[UPGRADE.md](UPGRADE.md)** (`deploy/Upgrade-CaseBook.ps1`).

> Development uses zero-install SQLite and needs none of this — just
> `dotnet run --project src/IncidentManager.Web`. This document is production only.

---

## 0. Architecture in one paragraph

CaseBook is an ASP.NET Core **Blazor Server** app (.NET 10) hosted **in-process under IIS**, talking to
**SQL Server 2022** over **Windows integrated authentication** (no SQL passwords). Users authenticate
with **Windows Integrated Auth**; AD security groups map to the five app roles. Evidence blobs,
integrity seals, and generated reports live on an **ACL-restricted data volume outside the web root**.
The schema is created by **EF Core migrations** (a dedicated SQL Server migrations assembly).

---

## 1. Prerequisites

### 1.1 Server specifications

Baseline for a **small SOC** (roughly 5–30 analysts, low hundreds of cases/year — the
scale CaseBook is built for). These are starting points on modern virtual hardware; scale up
if your user count, evidence volume, or retention is larger. Separate app and DB hosts are
recommended (backup isolation, smaller blast radius), but the two roles **can** co-locate on a
single well-resourced host for the smallest deployments.

**Key sizing fact:** evidence and report **blobs live on the app host's data volume, not in
SQL** (only hashes/metadata are in the database). So the SQL data files stay small and steady,
while the **app data volume is the main thing that grows** — size it to your evidence retention.

| | Application / web host | Database host |
|---|---|---|
| **OS** | Windows Server 2022 (Standard/Datacenter) | Windows Server 2022 |
| **Server software** | IIS with the **WebSocket Protocol** feature + **.NET 10 Hosting Bundle**, 10.0.14 or later (fixes CVE-2026-111497; the install, upgrade and Verify-Install scripts warn on an older one) | **SQL Server 2022 Standard** (Express is unsupported: 10 GB cap, no SQL Agent for backups) |
| **CPU** | 4 vCPU (2 minimum) | 4 vCPU |
| **RAM** | 8 GB minimum, **16 GB recommended** (Blazor Server holds a live circuit per active user in memory; report generation adds headroom) | **16 GB** (cap SQL "max server memory" to leave the OS ~2–4 GB) |
| **System disk** | 60 GB SSD (OS + .NET + published app) | 80 GB SSD (OS + SQL binaries) |
| **Data disk** | **Separate ACL'd volume, 100 GB+ SSD** for the data root (evidence / reports / seals / keys / DP-keys) — **expandable**; this is the growth driver | **Data (.mdf)** 50 GB + **Log (.ldf)** 20 GB SSD (FULL recovery grows the log between backups); backups to a **separate secured/offsite** target sized to retention (OPERATIONS.md §1) |
| **Network** | TLS 443 inbound; Kerberos to AD; outbound 1433 to SQL | 1433 from the app host; AD reachable |

Both hosts must be **domain-joined**. Use a **gMSA** for the app-pool identity (passwordless).
Virtual hardware is fine. RCSI is enabled on the database (read-heavy dashboards).

### 1.2 Accounts & AD (do these first — they have lead time)

- [ ] A **service account** for the app pool. **gMSA strongly preferred** (passwordless), e.g.
      `CONTOSO\svc-casebook$`. A normal domain service account works too (you'll supply its password).
- [ ] Five **AD security groups** for the roles (names are yours):
      Analysts, Incident Commanders, Leadership/Managers, Legal/Privacy, App Admins.
- [ ] If using a gMSA: install it on the web host — `Install-ADServiceAccount svc-casebook`.
- [ ] A **Kerberos SPN** for the site hostname, set by a domain admin: `setspn -S HTTP/casebook.contoso.com CONTOSO\WEB01$`,
      on the web host's computer account with IIS's defaults (kernel-mode authentication on, `useAppPoolCredentials` off).
      The installer doesn't set it; `Verify-Install.ps1` and `Upgrade-CaseBook.ps1` warn, with the command, when it's
      missing or on the wrong account. Without it, sign-in still works, over NTLM, which is slower, can't be delegated,
      and fails where a domain turns NTLM off. **Diagnostics → Windows sign-in** shows which one people use.
- [ ] A **TLS certificate** for the site hostname installed in `LocalMachine\My` (note its thumbprint),
      **or** a TLS-terminating reverse proxy / load balancer in front.

### 1.3 Web host (Windows Server 2022)

- [ ] IIS with Windows Authentication and the **WebSocket Protocol** feature, then the **.NET 10 Hosting Bundle**
      (installs the ASP.NET Core Module). Install the Hosting Bundle **after** IIS, then `iisreset`. CaseBook runs in
      a "No Managed Code" app pool, so the ASP.NET 4.x and ISAPI features aren't needed.

```powershell
Install-WindowsFeature Web-Server, Web-Windows-Auth, Web-WebSockets, Web-Mgmt-Console -IncludeManagementTools
# Then install the .NET 10 Hosting Bundle from https://dotnet.microsoft.com/download/dotnet/10.0
```

- [ ] **WebSockets end to end.** Each open CaseBook tab keeps one live connection to the server (a Blazor circuit),
      meant to run over a WebSocket. Without IIS's WebSocket Protocol feature the browser falls back to **long
      polling**: a request for every keystroke and click, slower for everyone and more load on the server. CaseBook
      still works, so nothing stops, but it shouldn't run that way.
  - The feature: `Install-WindowsFeature Web-WebSockets` (Windows 10/11, for a test box:
    `Enable-WindowsOptionalFeature -Online -FeatureName IIS-WebSockets`). It takes effect without a restart as a
    rule; Windows says when it needs one. `Install-CaseBook.ps1` checks it and offers to install it (or does,
    unasked, with `-InstallWebSockets`; see §3).
  - **A reverse proxy, load balancer or WAF in front** must pass the `Upgrade` and `Connection` headers through to
    IIS (on nginx, `proxy_set_header Upgrade $http_upgrade;` and `proxy_set_header Connection "upgrade";`; on an
    appliance, its WebSocket support), and let a connection stay open (an idle timeout of a few minutes or more;
    Blazor pings every 15 seconds).
  - **Checking it:** `Verify-Install.ps1 -Url` (§5) fails on a missing feature or WebSockets turned off for the site,
    and tries a real WebSocket handshake to the app's `/_blazor` endpoint through the URL you give it, so through
    whatever is in front. **Administration → Diagnostics → Browser connection** shows the transport your own tab uses
    and every circuit's since start-up. Or in the browser: open the developer tools' **Network** tab and reload.
    **One `websocket` row for `_blazor?id=…` with status `101`** is right. **Many `xhr` or `fetch` rows for
    `_blazor?id=…`** (one per keystroke) mean long polling.

- [ ] **Where the app comes from** (pick one):
  - **Recommended: the release bundle.** Download `casebook-<version>.zip`, its `.sha256` and its `.sig` from the
    [GitHub releases](https://github.com/jashley92/CaseBook/releases). The installer inside the bundle can't vouch
    for the bundle, so check it first with `Test-CaseBookBundle.ps1` from an earlier release (on a workstation), or
    compare `Get-FileHash -Algorithm SHA256` with the release page
    ([Checking a bundle](../deploy/README.md#checking-a-bundle)). It contains the published app (`app\`)
    and these scripts (`deploy\`), so the server needs no SDK and no NuGet access. See §3.
  - Build on the server: the **.NET 10 SDK** and a clone of the repository (`Install-CaseBook.ps1` publishes
    `src\IncidentManager.Web`).
  - Build elsewhere (`dotnet publish src/IncidentManager.Web -c Release -o <folder>`) and copy the output.

### 1.4 Database host (SQL Server 2022)

- [ ] SQL Server 2022, mixed or Windows auth (the app uses **Windows** auth).
- [ ] You have a login that is **sysadmin** on the instance to run the provisioning script once.
- [ ] Where you run `Install-Database.ps1` (on or near the SQL host): the `SqlServer` PowerShell module
      **version 22 or later** (`Install-Module SqlServer -Scope AllUsers`) **or** `sqlcmd.exe`. The ledger
      scripts need neither.
- [ ] Decide the data root and backup targets (OPERATIONS.md §1).
- [ ] **Optional: Full-Text Search** (CAP-22). In SQL Server setup, the feature *Full-Text and Semantic Extractions
      for Search*. With it, Find and the case-list search match words from full-text indexes, which stays fast on a
      large database; without it they match by substring, as before, and work the same. Install it **before** the
      app's first start and CaseBook's migration creates the indexes; added later, create them from
      **Administration › Diagnostics** (*Search* row, *Create full-text indexes*), or, where the DBA applies the schema
      (`DbaApplies`), have the DBA run `deploy\sql\03-Enable-FullText.sql`. `Verify-Install.ps1` says whether the
      instance has it (information, never a failure).

### 1.5 Prepare the answers file (recommended)

Both installers accept every setting either as **parameters** or from a **single answers file**
(`casebook.config.psd1`) you pass with **`-ConfigFile`**. The answers file is the simplest path:
fill it in once, copy it to both hosts, and each step becomes a one-liner. A parameter you also
pass on the command line always overrides the file.

The easiest way to produce it is the **generator**, which prompts for every value (with defaults,
a TLS-cert picker, and gMSA/AD checks) and writes the file for you:

```powershell
cd <repo>\deploy
.\New-CaseBookConfig.ps1        # answer the prompts -> writes .\casebook.config.psd1
```

Prefer to edit by hand? Copy **`casebook.config.template.psd1`** to `casebook.config.psd1` and fill it in.

Then **check it resolves before running the heavy steps** — on each host, run the readiness pass
(validates the service account + AD groups resolve, the TLS cert is present/valid, the paths are
sane, and SQL is reachable over Windows auth):

```powershell
.\Verify-Install.ps1 -ConfigFile .\casebook.config.psd1
```

Fix any **[FAIL]** before installing; **[WARN]** items are usually just "can't check that from
this host" (e.g. the web-host cert when run on the SQL box).

> The answers file names AD groups, hosts, and the service account — treat it as sensitive and
> don't commit it. It holds **no passwords**: a gMSA is passwordless, and for a normal service
> account you pass `-AppPoolCredential (Get-Credential)` to the installer. Without it, the installer asks for the
> password before it changes anything, and stops if none is given (REV-70). The same goes for an SMTP password
> (below).

---

## 2. Provision the database

Run **on or near the SQL Server**, as the sysadmin account. This creates the database
(FULL recovery, RCSI on) and the app-pool identity's login/user with least privilege.

```powershell
cd <repo>\deploy
.\Install-Database.ps1 -ConfigFile .\casebook.config.psd1
```

Or pass the values directly instead of a config file:

```powershell
.\Install-Database.ps1 -SqlInstance SQLHOST\PROD -AppAccount "CONTOSO\svc-casebook$" -DbName CaseBook
```

- Default `-SchemaMode AppMigrates` grants the app account `db_owner` so the **app builds the schema on
  first start**. Prefer a DBA-applied schema? Use
  `-SchemaMode DbaApplies -ApplySchema` — the app account then gets only datareader/datawriter/EXECUTE and
  `sql/casebook-schema-sqlserver.sql` is applied now. (`-ApplySchema` is a runtime switch, not an
  answers-file value — pass it on the command line when you want the schema applied now.)
- Idempotent — safe to re-run.

---

## 3. Install the application

Run **on the web host, elevated** (Run as Administrator). Publishes the app (unless `-SkipPublish`), creates
the data root and its folders (`evidence-store`, `report-output`, `branding`, `report-templates`, `keys`,
`seals`, `ops`, `dp-keys`), writes `appsettings.Production.json`, creates the IIS app pool and site, enables
Windows Authentication (anonymous only under `/api`, for the token-authenticated API, and on `/health`,
`/branding/logo` and `/agenda/feed.ics`, for probes, mail clients and calendar apps), and grants the app
pool Modify on the data folders and Read & Execute on the site.

**From the release bundle** (no SDK needed):

```powershell
Expand-Archive .\casebook-<version>.zip -DestinationPath C:\CaseBook
New-Item -ItemType Directory -Force D:\inetpub\casebook | Out-Null
Copy-Item C:\CaseBook\casebook-<version>\app\* D:\inetpub\casebook -Recurse
Copy-Item C:\CaseBook\casebook-<version>\VERSION.txt D:\inetpub\casebook
cd C:\CaseBook\casebook-<version>\deploy
.\Install-CaseBook.ps1 -ConfigFile .\casebook.config.psd1 -SkipPublish
```

**From a repository clone** (publishes for you):

Copy the same **`casebook.config.psd1`** you used for the database step onto this host, then:

```powershell
cd <repo>\deploy
.\Install-CaseBook.ps1 -ConfigFile .\casebook.config.psd1
# Domain service account (not a gMSA)? add the secure credential prompt:
.\Install-CaseBook.ps1 -ConfigFile .\casebook.config.psd1 -AppPoolCredential (Get-Credential)
```

Or pass every value directly instead of a config file:

```powershell
.\Install-CaseBook.ps1 `
  -AppPoolIdentity "CONTOSO\svc-casebook$" `
  -SitePath  D:\inetpub\casebook `
  -DataRoot  E:\CaseBookData `
  -Hostname  casebook.contoso.com `
  -SqlInstance SQLHOST\PROD -DbName CaseBook `
  -CertificateThumbprint AABBCCDDEEFF00112233445566778899AABBCCDD `
  -AdGroupAnalysts   CONTOSO\SOC-Analysts `
  -AdGroupCommanders CONTOSO\SOC-IncidentCommanders `
  -AdGroupLeadership CONTOSO\SOC-Leadership `
  -AdGroupLegal      CONTOSO\Legal-Privacy `
  -AdGroupAppAdmins  CONTOSO\SOC-AppAdmins
```

- **Running it again** repairs an install: it stops the app pool before publishing over the site, and keeps the
  existing `appsettings.Production.json` (which may hold changes made since: CyberArk, retired chain keys, seal
  copies, alert lists), writing the newly generated one beside it as `appsettings.Production.json.new`. Pass
  `-ReplaceSettings` to overwrite it. To **update** an installed app, use `Upgrade-CaseBook.ps1` (REV-71).

- **Group names**: give each as `DOMAIN\Group`. A bare name maps only a group in the web server's own domain, so
  groups in another domain of the forest would map nobody. The installer writes a bare name it can resolve with
  its domain, and notes a group from another domain than the server's.

- **gMSA**: omit `-AppPoolCredential`. **Domain service account**: add
  `-AppPoolCredential (Get-Credential)` and you'll be prompted securely (no password on the command line
  or in the answers file). `-SkipPublish` / `-AddNuGetOrgSource` are runtime switches too (below).
- **No cert yet**: omit `-CertificateThumbprint` to get an HTTP binding for a first smoke test. Re-running the
  installer later **doesn't change an existing site's bindings**, so add the HTTPS binding in IIS Manager (or
  terminate TLS at a proxy). Do not serve real data over plain HTTP.
- **HTTPS binding**: with `-CertificateThumbprint` the installer creates `*:443:<Hostname>` with **Require Server
  Name Indication** on, so the certificate is bound to that host name only and other sites' certificates on port 443
  are left alone. Clients must use the host name (an IP address gets no certificate). Adding the binding by hand
  later, tick the same box.
- **Re-running the installer keeps `appsettings.Production.json`** (see *Running it again* above): the new one is
  written beside it as `.new`, and `-ReplaceSettings` replaces it, discarding changes made since (SIEM, CyberArk,
  `App:BaseUrl`, `Agenda:FeedKey`). Back it up before using that.
- `-SitePath` (web root) and `-DataRoot` are **deliberately separate**; keep the data root off the web root and
  in the backup and EDR scope.
- **Email sign-in (CAP-05)**: `SmtpSignIn` in the answers file (or `-SmtpSignIn`) says how CaseBook signs in to the
  relay. **`App` (the default) is the usual choice:** after install, an administrator enters the username and
  password under **Administration → Notifications → Email sign-in**, where the password is encrypted with
  Data Protection and never shown again, and sends a test email beside it. `Windows` signs in as the app-pool account
  (on-premises Exchange; no password). `Password` writes `SmtpUsername` and a password into
  `appsettings.Production.json`, which then wins over the form, as `SmtpPasswordSource` says: `Protected` (the
  installer prompts for the password, or takes `-SmtpPassword` as a SecureString, runs the bundled
  `deploy\keytool\casebook-keytool protect-secret`, and writes only the `@protected:` value, encrypted to
  `SmtpPasswordThumbprint` or the integrity certificate, whose private key it lets the app account read), `CyberArk`
  (`SmtpPasswordSecret` = an `@cyberark:` reference) or `Literal` (plain text; not recommended). Without the keytool
  (a repo clone), run `casebook-keytool protect-secret --cert <thumbprint>` by hand later and paste the value into
  `Email:SmtpPassword`. See [OPERATIONS.md §6](operations/secrets.md#6-secret-management-f-19).
- The template doesn't set `App:BaseUrl` (email links and logo; set it in Administration → Notifications),
  `Agenda:FeedKey` (calendar subscriptions), or any SIEM, chat or CyberArk endpoint. See
  [operations/configuration.md](operations/configuration.md).
- **WebSockets**: before publishing, the installer checks the IIS WebSocket Protocol feature (`Get-WindowsFeature
  Web-WebSockets` on Windows Server, `Get-WindowsOptionalFeature IIS-WebSockets` on Windows 10/11), and after
  configuring the site that `system.webServer/webSocket` isn't turned off for the server or the site. When either is
  wrong it says why it matters and asks to fix it; `-InstallWebSockets` fixes both without asking, and says if Windows
  needs a restart. Run unattended (no console, or `powershell -NonInteractive`) without the switch, it warns and
  carries on, since CaseBook still runs over long polling. A proxy in front is checked by `Verify-Install.ps1 -Url`.
- **Anonymous endpoints (CAP-37):** the installer opens `/health` (and every probe below it), `/branding/logo` and
  `/agenda/feed.ics` to anonymous requests with `<location>` entries, the same way as `/api`, so a load balancer,
  mail clients and calendar apps reach them without a sign-in. The app still enforces each: the probes answer a
  status word only, the logo is the branding image or a 404, and the feed is a 404 without a valid signed token.
  `Verify-Install.ps1 -Url` checks all five paths (`/api`, `/health/live`, `/health/alarms`, `/branding/logo` and
  `/agenda/feed.ics`). The list lives in `deploy/lib/CaseBookIis.ps1`, which `Upgrade-CaseBook.ps1` also uses: an
  upgrade checks each carve-out and sets any that a site installed before CAP-37 is missing.

### Publishing / NuGet restore

The install step runs `dotnet publish`, which restores NuGet packages. Two common snags:

- **`NU1100: Unable to resolve …` for every package** — the SDK has **no package source registered** (even
  when the box *can* reach nuget.org). The installer **preflights** this and stops with the exact fix before
  the slow publish. Check with `dotnet nuget list source`; if nuget.org is missing, add it:
  ```powershell
  dotnet nuget add source https://api.nuget.org/v3/index.json -n nuget.org
  ```
  then re-run — or re-run with **`-AddNuGetOrgSource`** to have the installer register it for you. (Behind a
  proxy, also set `HTTP_PROXY`/`HTTPS_PROXY` for the shell. Sources are **per-user** — register them as the
  account that runs the install.)
- **Air-gapped host / no SDK** — publish on a machine **with** internet and the .NET 10 SDK
  (`dotnet publish src/IncidentManager.Web -c Release -o <folder>`), copy `<folder>` into `-SitePath`, and
  run the installer with **`-SkipPublish`** — it then does only IIS + config + ACLs.

---

## 4. Provision the integrity signing key (out of band)

Production must **not** let the app generate its own seal-signing key (OPERATIONS.md §2), and it won't: **if the
key file doesn't exist, the app refuses to start** ("The seal-signing key … doesn't exist"). Do this step before
the first browse to the site. [OPERATIONS.md §2, Setting up the key](operations/keys-and-certificates.md#setting-up-the-key) has each
option step by step. The two usual ones:

- **In the certificate store** (recommended): make a non-exportable certificate on the server with
  `New-SelfSignedCertificate`, and put its thumbprint in the answers file's `SigningKeySource = 'CertificateStore'` and
  `SigningKeyThumbprint` (below). The installer grants the app account read on its private key.
- **As a PEM file** (the default): on an admin workstation, run
  `deploy\keytool\casebook-keytool new-signing-key --out .\seal-signing.pem`, then copy the file to the path the config
  points at:

  ```
  E:\CaseBookData\keys\seal-signing.pem
  ```

  Restrict its ACL to the app-pool identity (read) and delete the workstation's copy.

Either way, keep the **public** key and its `KeyId` separately (the `.public.pem` that `new-signing-key` writes, or
`casebook-keytool signing-public-key`), so seals stay independently verifiable.

**Or keep the key elsewhere.** The answers file chooses where the signing key comes from (`SigningKeySource`):

- `File` (default): the PEM above.
- `CertificateStore`: a certificate in `LocalMachine\My`, ideally imported with a **non-exportable** key; set
  `SigningKeyThumbprint`. The installer grants the app account read on the private key.
- `CyberArk`: the PEM held in CyberArk; set `SigningKeySecret` to an `@cyberark:Safe=…;Object=…` reference and
  enable `Secrets:CyberArk` (§6.1).

The optional **audit chain key** (`ChainKeySource` = `CyberArk` or `Certificate`; blank = off, the default) hashes
the audit trail with a secret the database doesn't hold. It's one-way in practice, so back the key up before turning
it on. Both are explained in OPERATIONS.md §2. `Verify-Install` checks that the certificate is present with a
private key, or that the CyberArk reference is well formed. After first start, **Integrity & audit → Keys and seal
copies** shows what's in force.

**Evidence encryption at rest** (off unless set; read OPERATIONS.md §2, *Evidence key*, first: losing the key loses the
encrypted files). In the answers file: `EvidenceEncryption = $true`, `RecoveryCertificates = @('…\recovery-a.cer', '…\recovery-b.cer')` (the public parts; their private keys stay offline with two custodians) and, optionally,
`EvidenceKeyThumbprint` for a certificate of its own (blank uses the integrity certificate above, or the CyberArk chain
key). The installer copies the `.cer` files to `<DataRoot>\keys\recovery` and refuses one that holds a private key.
`Verify-Install` checks that something can protect the key and that each recovery certificate is a public RSA
certificate. With no recovery certificate, nothing is encrypted until shares are issued
(`deploy\keytool\casebook-keytool split`). After first start, **Administration → Diagnostics → Evidence encryption**
shows the state.

---

## 5. Verify

`Verify-Install.ps1` does two things — a **pre-install readiness** check from the answers file
(run it on each host *before* that host's step; see §1.5) and this **post-install smoke test**:

```powershell
cd <repo>\deploy
.\Verify-Install.ps1 -Url https://casebook.contoso.com/ -AppPoolName CaseBook
# (or pass -ConfigFile to reuse the answers file's AppPoolName, and/or re-run readiness)
```

The smoke test checks the app pool, a signed-in request to the site, and that `/api`, `/health/live`, `/health/alarms`,
`/branding/logo` and `/agenda/feed.ics` reach CaseBook without a sign-in (a 401 or 403 there is IIS refusing first).
It then checks WebSockets: the IIS WebSocket Protocol feature is installed, `system.webServer/webSocket` is on for the
site (`-SiteName` if yours isn't `CaseBook`), and a real WebSocket handshake to `/_blazor`, signed in, answers
`101 Switching Protocols`. It also warns when a host name the site answers to has no `HTTP/<host>` SPN on the account
that decrypts its Kerberos tickets, with the `setspn` command. A FAIL names the fix: `Install-WindowsFeature Web-WebSockets`, and check any reverse proxy or
load balancer passes the `Upgrade` and `Connection` headers. Run it with the URL users open (through the load
balancer) to test what's in front too.

Then, signed in as a mapped user:

- [ ] The dashboard loads; you can open **Administration** as an App Admin.
- [ ] **Integrity → "Verify now"** reports the chain **VALID**.
- [ ] **Diagnostics → Browser connection** shows *WebSockets* for this browser (the health check of the same name
      is flagged under *Needs attention* when it's Server-Sent Events or long polling).
- [ ] **Diagnostics → Windows sign-in** shows *Kerberos* for a sign-in from a domain machine other than the server
      (a browser on the server itself always uses NTLM).
- [ ] **Diagnostics** shows *Search: full-text (SQL Server)* if you installed Full-Text Search (§1.4), or
      *Search: substring (full-text not installed)* if not. Either works.
- [ ] Create a throwaway case; confirm it saves and appears in the audit trail. (Prod does **not**
      seed demo data — an empty case list on a fresh install is expected.)
- [ ] Generate a report draft and approve it as the final to confirm the reporting stack and store paths.

---

## 6. Post-install (hand off to OPERATIONS.md)

- [ ] Schedule **backups** to a secured, encrypted, offsite target: `Backup-CaseBook.ps1 -Register` (the nightly set
      and 15-minute log backups), or, where a backup product backs the server up, add the CaseBook folders to it and
      run `Update-CaseBookBackupStatus.ps1 -Register` — OPERATIONS.md §1.1. Diagnostics → Backup &amp; restore health
      then reads *Fresh* (the installer sets `BackupStatus:FilePath`).
- [ ] Run one **restore drill**, `Test-CaseBookRestore.ps1`, and schedule it with `-Register` — §1.3.
- [ ] Confirm the evidence/seal/report dirs are in the **EDR** monitoring policy — §3.
- [ ] Set the **email sign-in** under Administration → Notifications → Email sign-in (unless the answers
      file set it), turn email on and *Send a test email*. Back up `<DataRoot>\dp-keys` with the database: it decrypts
      that password (OPERATIONS.md §1).
- [ ] *(Optional)* Keep the SIEM token, chat webhook URL or SMTP password out of plain text: `@protected:` values with
      `casebook-keytool protect-secret` (no CyberArk needed), or **CyberArk CCP**; see §6.1 below and OPERATIONS.md §6.
- [ ] *(Recommended)* Turn on the **SQL Server ledger** for the audit trail, seals and custody events with
      `deploy\Enable-Ledger.ps1`, and schedule `Export-LedgerDigest.ps1 -Register` to an immutable share. One-way: take a
      full backup first. See OPERATIONS.md §7.
- [ ] Walk the **Deploy-time Checklist** (§4) and record sign-off.

### 6.0 Another application under the CaseBook site

Another web application can be installed as an IIS application under CaseBook's site, for example TIDE at
`https://casebook.contoso.com/tide`, when a second host name isn't available. CaseBook has no addresses under such a
path, and its scripts leave a child application alone:

- **Install-CaseBook.ps1** (and a re-run) sets the site root's folder, app pool and authentication (Windows on,
  Anonymous off, inherited by the child), and the anonymous carve-outs for `/api`, `/health`, `/branding/logo` and
  `/agenda/feed.ics` only. It never reads or removes the child's own settings.
- **Upgrade-CaseBook.ps1** stops and starts CaseBook's own app pool only (never the site, `iisreset` or `app_offline`),
  so the child stays up during an upgrade.
- **Keep the child's folder out of the three places CaseBook's scripts mirror** (robocopy `/MIR` deletes what isn't in
  the source): the site folder (`SitePath`), the kept deploy scripts beside it (`<SitePath>-deploy`), and the upgrade's
  rollback snapshot (`<BackupRoot>\site-rollback`).
- CaseBook's `web.config` passes only its `aspNetCore` handler and start-up time limit down. The child removes the
  handler and sets its own `processPath`, `arguments` and `hostingModel`. CaseBook's security headers, request limits
  and health checks live in the app, so they don't reach the child.
- CaseBook's backups don't cover the child: back it up on its own.

Two things to check, as they follow from sharing one host name:

- **Kerberos.** One host name has one `HTTP/<host>` SPN on one account. With IIS's defaults (kernel-mode
  authentication, `useAppPoolCredentials` false) the machine account decrypts tickets and both app pools work. If the
  site uses `useAppPoolCredentials="true"` with the SPN on CaseBook's gMSA, the child inherits it and its own identity
  can't decrypt the ticket: sign-in falls back to NTLM, or fails with 401 where NTLM is off.
- **One browser origin.** The child's pages can call CaseBook as the signed-in user and read the answers, and they
  share the browser's local storage. A script-injection flaw in the child reaches CaseBook, so the child needs a
  strict Content-Security-Policy.

### 6.1 Optional — externalize secrets to CyberArk (F-19)

Secrets in `appsettings.Production.json` (the SIEM webhook token, the team-chat webhook URL, the SMTP password, or the
CyberArk client settings' own values) are plain text there unless you protect them (`@protected:`, OPERATIONS.md §6) or
keep them in CyberArk. If your org uses **CyberArk**, you can instead keep them in the Vault and let
CaseBook fetch them at runtime. This is **opt-in and per-secret** — nothing changes unless you turn it on.

**The CCP URL and all CyberArk settings go in one place: the `Secrets:CyberArk` block of the deployed
`appsettings.Production.json`** (rendered from `deploy/appsettings.Production.template.json`, where the block
already exists, disabled). There is no installer prompt and no in-app setting for this — secrets are
server-side only. To enable it, edit that block on the web host:

```jsonc
"Secrets": {
  "CyberArk": {
    "Enabled": true,
    "BaseUrl": "https://ccp.corp.example/AIMWebService",   // ← the CCP (AIMWebService) URL goes here
    "AppId":   "CaseBook",                                  // the Application ID your CyberArk admin created
    "ClientCertificateThumbprint": ""                       // set ONLY if the AppID requires a client cert
  }
}
```

Then write each secret you want externalized as a reference instead of a literal, e.g.
`"Token": "@cyberark:Safe=SIEM;Object=CaseBook-Webhook-Token"`.

**Coordinate with your CyberArk admin — most of the auth setup is on their side.** When they define the
Application (AppID), they choose how it authenticates: **client certificate**, **Allowed Machines (source
IP/hostname)**, and/or **OS user**. The identity you give them to allow-list is already fixed by this
install:

- **OS user** = the **`AppPoolIdentity`** you configured in §1.2 / the answers file (the gMSA or service
  account the app pool runs as).
- **Source IP / hostname** = this **web host** (mind NAT/proxy egress — CCP sees the *egress* IP).
- **Client certificate** (if required) = install it in **`LocalMachine\My`**, grant the app-pool identity
  **read** on its private key, and put its thumbprint in the block above — this is the *only* CyberArk auth
  method that needs a CaseBook config value.

Full reference (config table, failure behaviour, the read-only Admin status card + Diagnostics health view):
**OPERATIONS.md §6**. After enabling, confirm **Administration → Diagnostics → Secret resolution (CyberArk)**
shows *Healthy* (or at least *No activity*, not *Last attempt failed*) once a referenced secret is first used.

---

## Troubleshooting

The full guide is [operations/troubleshooting.md](operations/troubleshooting.md). The usual install problems:

| Symptom | Likely cause / fix |
|---|---|
| App fails to start; log says *Auth:Mode is 'Dev' in Production* | `appsettings.Production.json` is missing or doesn't set `Auth:Mode=Windows`. Confirm the file exists in the site folder. |
| `500.19` (0x8007000d), Module *IIS Web Core*, and **no app log at all** | The **ASP.NET Core Module isn't registered**. Install the **.NET 10 Hosting Bundle** (not just the SDK), `iisreset`, retry. The installer preflights this. |
| `500.30` / `500.31` on first hit | The app couldn't start: usually the connection string or SQL login, a store path the app pool can't write (the data folders, not the web root), or a migration failure. Check the Application event log and `logs\stdout`. |
| The app pool stops immediately | A non-gMSA account installed without `-AppPoolCredential`: the password is blank. Set it in IIS Manager. |
| Pages feel slow; the browser's Network tab shows many `xhr` `_blazor?id=` requests, one per keystroke | Long polling: no WebSocket reaches the app. Install the IIS WebSocket Protocol feature (`Install-WindowsFeature Web-WebSockets`) and check any reverse proxy or load balancer passes the `Upgrade` and `Connection` headers. `Verify-Install.ps1 -Url` says which ([troubleshooting](operations/troubleshooting.md#pages-are-slow-and-the-network-tab-shows-a-request-per-keystroke-long-polling)). |
| `401 Unauthorized` for everyone | Windows Auth isn't negotiating: missing **SPN** for the hostname, or the site isn't in the browser's intranet zone. |
| `401` on `/health`, the email logo or the calendar feed | The anonymous carve-out for that path is missing (a site installed before CAP-37, or changed since). `Upgrade-CaseBook.ps1` checks and sets it; so does re-running the installer. As a fallback, apply it with `appcmd` ([UPGRADE.md](UPGRADE.md), *v1.10.0*). |
| `401` calling **`POST /api/import/cases`** | Send `Authorization: Bearer <token>`. If a valid token still gets 401, the `/api` anonymous carve-out is missing (`Upgrade-CaseBook.ps1` or the installer sets it; or apply it with `appcmd`). A token without `EditCases` gets **403**. |
| `400 Bad Request` | The hostname used isn't in `AllowedHosts`. |
| Login OK but *access denied* everywhere | The user isn't in any mapped AD group, or the group names in the answers file don't match AD. After first start, manage mappings in Administration → Roles & access. |
| DB error at startup: *CREATE TABLE permission denied* | The app account lacks DDL under `-SchemaMode AppMigrates`. Re-run the DB step, or switch to `DbaApplies` and apply `sql/casebook-schema-sqlserver.sql`. |
| `Invoke-Sqlcmd: A parameter cannot be found that matches parameter name 'TrustServerCertificate'` | The `SqlServer` module is older than v22. Update it, or install `sqlcmd.exe`. |
| Login failed for the app account | The SQL login or user wasn't created on this instance/database, or the app pool runs as another account. Re-run `Install-Database.ps1`; check the app pool identity. |
