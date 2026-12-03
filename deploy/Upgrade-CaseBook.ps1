#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    In-place upgrade of an existing CaseBook IIS deployment to a newer build.

.DESCRIPTION
    Safe, repeatable upgrade of a site that Install-CaseBook.ps1 (or an older version) stood up.
    Unlike re-running the installer, this never reconfigures IIS or changes an existing setting -- it
    swaps the app binaries and lets EF Core apply the pending migrations. The one exception: when a newer
    release added a data-folder setting (e.g. ReportTemplates:RootPath) that the deployed
    appsettings.Production.json lacks, it adds that setting under the data root (after backing the config
    up) and creates the folder, so the store doesn't fall back to App_Data in the read-only web root. Likewise a
    server-side setting from a later release (e.g. Storage:Encryption, Siem) that the file lacks is added at the
    value the app already uses without it, so an administrator can find and set it; nothing changes until they do.
    It also snapshots the current binaries so a failed upgrade rolls back.
    And in IIS it checks the anonymous carve-outs (/api, /health, /branding/logo, /agenda/feed.ics: anonymous on,
    Windows off), which a site installed before a release added one lacks, and sets any that differ, as the installer does.

    Stages:
      1. Resolve the live deployment from IIS + the deployed appsettings.Production.json
         (SitePath, app pool, SQL instance/database, health URL).
      2. Preflight -- ASP.NET Core Module present, the .NET runtime major present, SQL reachable,
         and a MIGRATION-COMPATIBILITY check: compare the target DB's __EFMigrationsHistory with
         the release's migration manifest and STOP on a lineage mismatch (the state that makes the
         app fail on startup with "There is already an object named ..."). No blind migrate.
         It also reads the site's anonymous carve-outs and reports any to configure, and warns (never stops) when
         the IIS WebSocket Protocol feature is missing or WebSockets are off for the site, or a host name has no Kerberos
         SPN on the account that decrypts its tickets (with the setspn command) (-WhatIf stops here).
      3. Back up -- a server-side full DB backup, checked with RESTORE VERIFYONLY (one that reads back wrong stops the
         upgrade; without the permission to read it back, a warning), a copy of appsettings.Production.json, and a
         snapshot of the current site binaries (the rollback point).
      4. Deploy -- configure any missing carve-out, stop the app pool, mirror the new binaries into the site (preserving
         appsettings.Production.json and logs), start the pool.
      5. Migrate + warm -- the first request applies pending EF migrations; poll until the app
         responds. If it doesn't, or a step of stage 4 from the copy on fails, roll the binaries back automatically,
         and leave the pool stopped while the database records a migration the previous build doesn't know and didn't
         run on before the upgrade (or either can't be read after the new build may have run), until the database
         backup is restored.

    Integrated auth throughout -- no secrets are read or written. Windows PowerShell 5.1 only: PowerShell 7 doesn't
    have the IIS: drive, so the script refuses to run there.

.PARAMETER BundleZip
    A release bundle produced by the Release workflow (casebook-<version>.zip: contains app/,
    migrations-sqlserver.txt, VERSION.txt). The recommended source -- no SDK needed on the server.
    When this host can reach github.com (or -Proxy), the script fetches the .sha256 of the release the bundle's
    VERSION.txt names from -Repository and refuses a bundle whose hash doesn't match, before expanding it. When it
    can't (no outbound HTTPS, or the bundle isn't a release of -Repository), it warns and carries on.

.PARAMETER Version
    A release to download from GitHub and upgrade to, e.g. v1.6.0, or 'latest' (PROD-50). The script downloads
    casebook-<version>.zip and its .sha256 from the repository's release, checks the hash, and continues as with
    -BundleZip. Needs outbound HTTPS to github.com (or -Proxy); a host without it downloads the bundle elsewhere and
    uses -BundleZip. Administration > Updates shows this command with the newest version filled in.

.PARAMETER Repository
    The GitHub repository releases are downloaded from with -Version, and a -BundleZip's hash is checked against
    (default 'jashley92/CaseBook').

.PARAMETER Proxy
    An outbound proxy for -Version and the -BundleZip hash check (e.g. http://proxy.contoso.local:8080), used with
    your Windows credentials.

.PARAMETER AppSource
    A folder that already contains the published app (an extracted bundle's app\, or a build
    output) -- an alternative to -BundleZip.

.PARAMETER Build
    Build+publish from this repo instead of a bundle (requires the .NET 10 SDK on this host).

.PARAMETER SiteName
    IIS site name to upgrade (default 'CaseBook'). SitePath, app pool and the health URL are
    resolved from it unless overridden.

.PARAMETER SitePath / AppPoolName / SqlInstance / DbName / HealthUrl
    Overrides for the values otherwise auto-resolved from IIS and appsettings.Production.json.

.PARAMETER BackupRoot
    Where to write the config backup and the binary rollback snapshot (default:
    <SitePath>\..\casebook-upgrade-backups\<timestamp>). The DB backup is written server-side to
    the SQL instance's default backup directory.

.PARAMETER DataRoot
    The deployment's data root (evidence, reports, branding, keys ... outside the web root). Only needed when
    the preflight can't work it out from paths already in appsettings.Production.json and the config is
    missing a data-folder setting a newer release added.

.PARAMETER SkipDbBackup
    Skip the automatic DB backup (only if your backup is handled externally and is current).

.PARAMETER SchemaMode
    AppMigrates (the app applies its migrations at start) or DbaApplies (a DBA applies
    deploy\sql\casebook-schema-sqlserver.sql first; the app's account isn't db_owner). Read from the app account's
    database role when not given. On DbaApplies the upgrade stops before changing anything if the new release's
    migrations aren't all in the database yet, and a rollback keeps the schema the DBA applied.

.PARAMETER Force
    Do not prompt for confirmation before deploying. -WhatIf runs the checks and stops before any change.

.EXAMPLE
    .\Upgrade-CaseBook.ps1 -Version v2.4.0

.EXAMPLE
    .\Upgrade-CaseBook.ps1 -BundleZip .\casebook-v2.4.0.zip

.EXAMPLE
    .\Upgrade-CaseBook.ps1 -Build -SiteName CaseBook
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string] $BundleZip,
    [string] $Version,
    [string] $Repository = 'jashley92/CaseBook',
    [string] $Proxy,
    [string] $AppSource,
    [switch] $Build,

    [string] $SiteName = 'CaseBook',
    [string] $SitePath,
    [string] $AppPoolName,
    [string] $SqlInstance,
    [string] $DbName,
    [string] $HealthUrl,

    [string] $BackupRoot,
    [string] $DataRoot,
    [switch] $SkipDbBackup,
    [int]    $WarmupTimeoutSec = 660,   # WF-73: past the app's 600 s startupTimeLimit (web.config)
    [switch] $Force,
    [ValidateSet('AppMigrates','DbaApplies')] [string] $SchemaMode,

    # Set by the handover below: the script that handed over has already checked the bundle against its release.
    [Parameter(DontShow)] [switch] $ReleaseHashChecked
)

$ErrorActionPreference = 'Stop'
# Before anything is read or downloaded: the upgrade works through the IIS: drive, which PowerShell 7 doesn't have, and
# there it would stop part way with the site down.
. (Join-Path $PSScriptRoot 'lib\CaseBookIis.ps1')
Assert-CaseBookWindowsPowerShell 'Upgrade-CaseBook.ps1'
# BUG-366: -WhatIf stops at the confirmation, before anything changes. Until then the run stages the build in TEMP and
# runs the preflight for real (an Expand-Archive or New-Item skipped by -WhatIf would only break it); the flag is
# still passed on by the handover to the bundle's script below.
$dryRun = [bool]$WhatIfPreference
$WhatIfPreference = $false
# BUG-381: -Confirm also sets $ConfirmPreference to Low for this script, so every cmdlet below asked (New-Item,
# Copy-Item, Start-WebAppPool), and an N at one of them failed the run part-way. -Confirm asks one question, the upgrade
# one below ($PSCmdlet.ShouldProcess reads the switch itself), and the handover still passes -Confirm on.
$confirmAsked = $PSBoundParameters.ContainsKey('Confirm') -and [bool]$PSBoundParameters['Confirm']
if ($confirmAsked) { $ConfirmPreference = 'High' }
# REV-73: Windows PowerShell 5.1 offers only SSL3/TLS 1.0 by default unless the host sets SchUseStrongCrypto, and a host
# with those turned off then refuses every HTTPS probe below (a healthy site reads as down).
# (Left to the OS when it already decides: SystemDefault includes TLS 1.2 and 1.3.)
if ([Net.ServicePointManager]::SecurityProtocol -ne [Net.SecurityProtocolType]::SystemDefault) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
function Write-Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Write-Info($m) { Write-Host "    $m" -ForegroundColor Gray }
function Write-Warn2($m){ Write-Host "    $m" -ForegroundColor Yellow }

$sourceCount = @($BundleZip, $Version, $AppSource).Where({ $_ }).Count + [int][bool]$Build
if ($sourceCount -ne 1) { throw "Specify exactly one source: -Version <vX.Y.Z>, -BundleZip <zip>, -AppSource <folder>, or -Build." }

$deployDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot  = Split-Path -Parent $deployDir
. (Join-Path $deployDir 'lib\CaseBookStamp.ps1')   # BUG-600: Get-CaseBookStamp
$stamp     = Get-CaseBookStamp   # local time, invariant culture: backup folders and .bak names sort on any server

# --- 1. Resolve the live deployment from IIS + appsettings.Production.json -----
Write-Step "Resolving the '$SiteName' deployment"
Import-Module WebAdministration -ErrorAction Stop
. (Join-Path $deployDir 'lib\CaseBookIis.ps1')   # REV-72: Stop-CaseBookAppPool
. (Join-Path $deployDir 'lib\CaseBookUpgrade.ps1')   # the rollback decision, the backup read-back, the activity warning
. (Join-Path $deployDir 'lib\CaseBookBackup.ps1')    # Read-CaseBookSite, Get-CaseBookPath: settings as the app reads them
$site = Get-Website -Name $SiteName -ErrorAction SilentlyContinue
if (-not $site) { throw "IIS site '$SiteName' not found. Pass -SiteName, or use Install-CaseBook.ps1 for a first install." }

if (-not $SitePath)    { $SitePath    = $site.physicalPath }
if (-not $AppPoolName) { $AppPoolName = $site.applicationPool }
if (-not (Test-Path $SitePath)) { throw "Site physical path not found: $SitePath" }

$prodSettings = Join-Path $SitePath 'appsettings.Production.json'
if (-not (Test-Path $prodSettings)) { throw "appsettings.Production.json not found in $SitePath -- is this a CaseBook site?" }

# Read SQL instance/database straight from the connection string the app uses (key 'Default').
if (-not $SqlInstance -or -not $DbName) {
    try {
        $cfg = Get-Content $prodSettings -Raw | ConvertFrom-Json
        $connStr = $cfg.ConnectionStrings.Default
        $csb = New-Object System.Data.SqlClient.SqlConnectionStringBuilder($connStr)
        if (-not $SqlInstance) { $SqlInstance = $csb.DataSource }
        if (-not $DbName)      { $DbName      = $csb.InitialCatalog }
    } catch { throw "Could not parse the SQL connection string from $prodSettings ($($_.Exception.Message))." }
}
# A dedicated connection string for our own preflight/backup work (Windows auth, tolerant of a self-signed cert).
$adminConn = "Server=$SqlInstance;Database=$DbName;Trusted_Connection=True;Encrypt=False;TrustServerCertificate=True;Application Name=CaseBook-Upgrade;"

# BUG-138: a binding is "IP:port:host"; a site on a port other than the scheme's default is probed on that port.
# BUG-314: IIS writes a binding as "IP:port:host". With no host name the site answers on that IP only (10.0.0.5:443:), so
# the probe asks that address, not localhost (which http.sys doesn't route to it, so nothing answered and a good upgrade
# was rolled back). An IPv6 address is bracketed ([::1]:443:), so the string can't simply be split on ':'.
function Get-BindingUrl($binding, $scheme, $defaultPort) {
    $info = [string]$binding.bindingInformation
    $ip = ''; $port = ''; $hostHeader = ''
    if ($info -match '^(?<ip>\[[^\]]*\]|[^:]*):(?<port>\d*):(?<host>.*)$') {
        $ip = $Matches['ip']; $port = $Matches['port']; $hostHeader = $Matches['host']
    }
    if (-not $hostHeader) { $hostHeader = if ($ip -and $ip -ne '*') { $ip } else { 'localhost' } }
    $portPart = if ($port -and $port -ne "$defaultPort") { ":$port" } else { '' }
    return "${scheme}://$hostHeader$portPart/"
}
if (-not $HealthUrl) {
    $https = Get-WebBinding -Name $SiteName -Protocol https -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($https) {
        $HealthUrl = Get-BindingUrl $https 'https' 443
    } else {
        $http = Get-WebBinding -Name $SiteName -Protocol http -ErrorAction SilentlyContinue | Select-Object -First 1
        $HealthUrl = if ($http) { Get-BindingUrl $http 'http' 80 } else { 'http://localhost/' }
    }
}
Write-Info "Site path : $SitePath"
Write-Info "App pool  : $AppPoolName"
Write-Info "Database  : $DbName on $SqlInstance"
Write-Info "Health URL: $HealthUrl"
# BUG-249: the warm-up asks the app itself. Windows Auth answers anonymous requests to the site with 401 from IIS,
# before the app runs, so a 401 there didn't prove the new build started. /api is anonymous at the IIS level (the
# installer carves it out for API tokens) and the import schema is served by the app with no sign-in: a 200 from it
# means the app is up.
$siteBase = ([Uri]$HealthUrl).GetLeftPart([UriPartial]::Authority)
$ProbeUrl = "$siteBase/api/import/cases/schema"
Write-Info "Probe URL : $ProbeUrl"

# BUG-336: the app's host filtering answers 400 to a Host header AllowedHosts doesn't list, and the probe URL is often a
# binding's IP or localhost. The probe still connects there but names the site as the app knows it: a binding's host
# name, else the first plain AllowedHosts entry. No list, or '*', takes any host, so the URL's own is kept.
function Get-AllowedHosts {
    foreach ($f in @($prodSettings, (Join-Path $SitePath 'appsettings.json'))) {
        try {
            $cfgHosts = (Get-Content $f -Raw -ErrorAction Stop | ConvertFrom-Json).AllowedHosts
            if ($null -ne $cfgHosts) { return @(([string]$cfgHosts).Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        } catch { }
    }
    return @()
}
function Test-HostAllowed([string] $name, [string[]] $allowed) {
    if ($allowed.Count -eq 0 -or $allowed -contains '*') { return $true }
    foreach ($a in $allowed) {
        if ($a -ieq $name) { return $true }
        if ($a.StartsWith('*.') -and $name.EndsWith($a.Substring(1), [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
$allowedHosts = @(Get-AllowedHosts)
$probeUri = [Uri]$ProbeUrl
$ProbeHost = $null
if (-not (Test-HostAllowed $probeUri.Host $allowedHosts)) {
    $bindingHosts = @(Get-WebBinding -Name $SiteName -ErrorAction SilentlyContinue | Where-Object { $_.protocol -in 'https','http' } |
        Sort-Object { $_.protocol -ne 'https' } | ForEach-Object { if ([string]$_.bindingInformation -match ':\d*:(?<h>[^:]+)$') { $Matches['h'] } })
    # A wildcard (an IIS '*.corp.example' binding or AllowedHosts entry) can't be sent as a Host, so only plain names.
    $ProbeHost = @($bindingHosts) + @($allowedHosts) | Where-Object { $_ -notmatch '\*' } |
        Where-Object { Test-HostAllowed $_ $allowedHosts } | Select-Object -First 1
    if ($ProbeHost -and -not $probeUri.IsDefaultPort) { $ProbeHost = "${ProbeHost}:$($probeUri.Port)" }
    if ($ProbeHost) { Write-Info "Probe Host: $ProbeHost ('$($probeUri.Host)' isn't in AllowedHosts)" }
}

# BUG-249: only the app's own answer proves it started; a 5xx or a connection failure means it didn't. Tolerate a
# self-signed cert during this local probe.
# BUG-260: the probe goes straight to the site, never through the administrator's proxy, and doesn't follow redirects;
# each attempt says what it got.
# BUG-261: and only CaseBook's own answer counts: the import schema itself. IIS can answer /api with its own 404 (the
# StaticFile handler, when /api doesn't reach the app), which v1.6.1 wrongly took for the app.
function Invoke-SiteProbe([string] $Url, [switch] $WithCredentials) {
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Proxy = $null
    $req.AllowAutoRedirect = $false
    $req.Timeout = 30000
    $req.ReadWriteTimeout = 30000
    $req.UserAgent = 'CaseBook-Upgrade'
    if ($ProbeHost) { $req.Host = $ProbeHost }   # BUG-336
    if ($WithCredentials) { $req.UseDefaultCredentials = $true }
    $resp = $null
    try { $resp = $req.GetResponse() }
    catch {
        $ex = $_.Exception
        while ($ex -and $ex -isnot [System.Net.WebException]) { $ex = $ex.InnerException }
        if ($ex -and $ex.Response) { $resp = $ex.Response }
        else {
            $msg = if ($ex) { "$($ex.Status): $($ex.Message)" } else { $_.Exception.Message }
            return @{ Status = $null; Detail = $msg; Location = $null; Body = ''; Error = $(if ($ex) { [string]$ex.Status } else { '' }) }
        }
    }
    try {
        $body = ''
        try {
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $buf = New-Object char[] 4096
            $n = $reader.Read($buf, 0, $buf.Length)
            if ($n -gt 0) { $body = New-Object string($buf, 0, $n) }
        } catch { }
        $detail = "$([int]$resp.StatusCode) $($resp.StatusDescription)"
        if ($body -match '<title>([^<]+)</title>') { $detail += " ($($Matches[1].Trim()))" }
        return @{ Status = [int]$resp.StatusCode; Detail = $detail; Location = $resp.Headers['Location']; Body = $body }
    } finally { $resp.Close() }
}
# What an answer means: CaseBook started ('started'), Windows authentication answered instead of the app ('auth'),
# something other than CaseBook answered ('other', e.g. IIS's own 404), it crashed ('crashed'), or nothing yet ('none').
# The schema probe needs the schema itself; the signed-in probe of the site root takes any page or redirect.
function Get-ProbeVerdict($probe, [switch] $Schema) {
    $c = $probe.Status
    if ($null -eq $c -or $c -eq 407) { return 'none' }
    # WF-73: 500.37 is IIS saying the app hasn't finished starting within its startupTimeLimit (a long migration); the
    # next request starts it again where the migrations left off, so it's still starting, not a crash.
    if ($c -eq 500 -and $probe.Body -match '500\.37') { return 'none' }
    if ($c -ge 500) { return 'crashed' }
    if ($c -in 401,403) { return 'auth' }
    if ($Schema) { if ($c -eq 200 -and $probe.Body -match '"\$schema"') { return 'started' } else { return 'other' } }
    if ($c -ge 200 -and $c -lt 400) { return 'started' }
    return 'other'
}


# Small SQL helpers over System.Data.SqlClient (present in Windows PowerShell 5.1 -- no module needed).
function Invoke-SqlScalar([string]$query) {
    $c = New-Object System.Data.SqlClient.SqlConnection($adminConn)
    try { $c.Open(); $cmd = $c.CreateCommand(); $cmd.CommandText = $query; return $cmd.ExecuteScalar() }
    finally { $c.Dispose() }
}
function Invoke-SqlColumn([string]$query) {
    $c = New-Object System.Data.SqlClient.SqlConnection($adminConn)
    try {
        $c.Open(); $cmd = $c.CreateCommand(); $cmd.CommandText = $query
        $r = $cmd.ExecuteReader(); $out = New-Object System.Collections.Generic.List[string]
        while ($r.Read()) { $out.Add([string]$r.GetValue(0)) }
        # Return the items themselves (no leading comma): the caller collects them with @(), which yields an empty,
        # one- or many-element array. A ',' here wrapped the list in a second array, so every applied migration
        # read as unknown and the preflight reported a false MIGRATION MISMATCH.
        return $out.ToArray()
    } finally { $c.Dispose() }
}
function Invoke-SqlNonQuery([string]$query, [int]$timeoutSec = 0) {
    $c = New-Object System.Data.SqlClient.SqlConnection($adminConn)
    try { $c.Open(); $cmd = $c.CreateCommand(); $cmd.CommandText = $query; $cmd.CommandTimeout = $timeoutSec; [void]$cmd.ExecuteNonQuery() }
    finally { $c.Dispose() }
}

# --- 2. Stage the new build (so the preflight can read its migration manifest) -
$staging = Join-Path $env:TEMP "casebook-upgrade-$stamp"
New-Item -ItemType Directory -Force -Path $staging | Out-Null
$appSrc = $null; $manifest = $null; $targetVersion = $null
$hashChecked = [bool]$ReleaseHashChecked

if ($Version -or $BundleZip) {
    if ($Repository -notmatch '^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$') { throw "-Repository must be owner/name, not '$Repository'." }
    $web = @{ UseBasicParsing = $true; TimeoutSec = 300 }
    if ($Proxy) { $web.Proxy = $Proxy; $web.ProxyUseDefaultCredentials = $true }
    $ProgressPreference = 'SilentlyContinue'   # Windows PowerShell's progress bar slows a download many times over
}

# PROD-50: -Version downloads the release bundle and its .sha256 itself, as you, on this host, and refuses a bundle whose
# hash doesn't match. Nothing the web app wrote is used.
if ($Version) {
    if ($Version -ieq 'latest') {
        Write-Step "Finding the latest release of $Repository"
        $latest = Invoke-RestMethod @web -Uri "https://api.github.com/repos/$Repository/releases/latest" -Headers @{ 'User-Agent' = 'CaseBook-Upgrade' }
        $Version = [string]$latest.tag_name
    }
    if ($Version -notmatch '^v\d{1,4}\.\d{1,4}\.\d{1,4}$') { throw "-Version must be a release tag like v1.6.0 (or 'latest'), not '$Version'." }

    $download = Join-Path $env:TEMP "casebook-download-$stamp"
    New-Item -ItemType Directory -Force -Path $download | Out-Null
    $zipName = "casebook-$Version.zip"
    $base = "https://github.com/$Repository/releases/download/$Version"
    Write-Step "Downloading $zipName from $Repository"
    $BundleZip = Join-Path $download $zipName
    $shaFile = "$BundleZip.sha256"
    try {
        Invoke-WebRequest @web -Uri "$base/$zipName.sha256" -OutFile $shaFile
        Invoke-WebRequest @web -Uri "$base/$zipName" -OutFile $BundleZip
    } catch {
        throw ("Couldn't download $Version from github.com/$Repository ($($_.Exception.Message)). Check the version exists " +
               "and this host can reach github.com (or pass -Proxy); otherwise download the bundle elsewhere and use -BundleZip.")
    }
    $expected = ((Get-Content $shaFile -Raw).Trim() -split '\s+')[0]
    $actual = (Get-FileHash -Path $BundleZip -Algorithm SHA256).Hash
    if ($expected -notmatch '^[0-9a-fA-F]{64}$' -or $actual -ine $expected) {
        throw "The downloaded bundle's SHA-256 ($actual) doesn't match the release's ($expected). Nothing was changed."
    }
    Write-Info "SHA-256 matches the release: $actual"
    $hashChecked = $true
}
elseif ($BundleZip -and -not $hashChecked) {
    # A -BundleZip copied onto the host is checked against the release it says it is (its VERSION.txt), when this host
    # can reach github.com: a bundle whose hash doesn't match the release's .sha256 is refused before it's expanded. A
    # host that can't reach it, or a bundle that isn't a release of -Repository, gets a warning and carries on as before.
    if (-not (Test-Path $BundleZip -PathType Leaf)) { throw "Bundle not found: $BundleZip" }
    $tag = $null
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $BundleZip).Path)
        try {
            $entry = $zip.Entries | Where-Object { $_.FullName -match '^[^/\\]+[/\\]VERSION\.txt$' -and $_.Length -lt 4096 } |
                Select-Object -First 1
            if ($entry) {
                $reader = New-Object System.IO.StreamReader($entry.Open())
                try { if ($reader.ReadToEnd() -match '(?m)^Version:\s*(v\d{1,4}\.\d{1,4}\.\d{1,4})\s*$') { $tag = $Matches[1] } }
                finally { $reader.Dispose() }
            }
        } finally { $zip.Dispose() }
    } catch { Write-Warn2 "Couldn't read VERSION.txt from the bundle ($($_.Exception.Message))." }

    if (-not $tag) {
        Write-Warn2 "The bundle doesn't name a release version, so its SHA-256 can't be checked against a release."
    } else {
        Write-Step "Checking the bundle's SHA-256 against the $tag release of $Repository"
        $shaFile = Join-Path $staging "casebook-$tag.zip.sha256"
        $shaWeb = $web.Clone(); $shaWeb.TimeoutSec = 30   # a host without github.com shouldn't wait long to find out
        $expected = $null; $why = $null
        try {
            Invoke-WebRequest @shaWeb -Uri "https://github.com/$Repository/releases/download/$tag/casebook-$tag.zip.sha256" -OutFile $shaFile
            $expected = ((Get-Content $shaFile -Raw).Trim() -split '\s+')[0]
            if ($expected -notmatch '^[0-9a-fA-F]{64}$') { $expected = $null; $why = "the answer wasn't a .sha256" }
        } catch {
            $status = 0
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }
            $why = if ($status -eq 404) { "github.com/$Repository has no $tag release with a .sha256" } else { "couldn't fetch it: $($_.Exception.Message)" }
        }
        if ($expected) {
            $actual = (Get-FileHash -Path $BundleZip -Algorithm SHA256).Hash
            if ($actual -ine $expected) {
                throw ("The bundle's SHA-256 ($actual) doesn't match the $tag release's ($expected) on github.com/$Repository. " +
                       "Nothing was changed. Download the bundle from the release again.")
            }
            Write-Info "SHA-256 matches the release: $actual"
        } else {
            Write-Warn2 ("Not checked against the release ($why). Carrying on; to check it yourself, compare " +
                         "Get-FileHash <zip> -Algorithm SHA256 with the release's casebook-$tag.zip.sha256.")
        }
        $hashChecked = $true   # tried: the bundle's own script, handed over to below, doesn't fetch it again
    }
}

if ($BundleZip) {
    if (-not (Test-Path $BundleZip)) { throw "Bundle not found: $BundleZip" }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zipPath = (Resolve-Path $BundleZip).Path

    # WF-70: the upgrade is run by the release's own script, not by this one. -Version runs from the kept copy, which is
    # the previous release's: a fix to the upgrade itself (the warm-up, BUG-260/261) would otherwise reach only the
    # upgrade after the one that ships it. The bundle's script, run on the same zip, finds itself and carries on.
    # Its hash is read from the zip itself, and only its deploy folder is extracted to run it: expanding the whole bundle
    # here as well extracted the app twice, once by each script.
    $handoverDir = $null
    $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $scriptEntry = $zip.Entries | Where-Object { $_.FullName -match '^([^/\\]+[/\\])?deploy[/\\]Upgrade-CaseBook\.ps1$' } |
            Select-Object -First 1
        if ($scriptEntry) {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $entryStream = $scriptEntry.Open()
            try { $bundleScriptHash = [BitConverter]::ToString($sha.ComputeHash($entryStream)).Replace('-', '') }
            finally { $entryStream.Dispose(); $sha.Dispose() }
            if ($bundleScriptHash -ne (Get-FileHash -Path $MyInvocation.MyCommand.Path -Algorithm SHA256).Hash) {
                # A folder of its own: the bundle's script, started within the same second, stages in casebook-upgrade-<stamp>.
                $handoverDir = [IO.Path]::GetFullPath((Join-Path $env:TEMP "casebook-handover-$stamp\deploy"))
                $prefix = $scriptEntry.FullName.Replace('\', '/')
                $prefix = $prefix.Substring(0, $prefix.Length - 'Upgrade-CaseBook.ps1'.Length)   # "<root>/deploy/"
                foreach ($e in $zip.Entries) {
                    $name = $e.FullName.Replace('\', '/')
                    if (-not $e.Name -or -not $name.StartsWith($prefix, [StringComparison]::Ordinal)) { continue }   # folders, the rest
                    $to = [IO.Path]::GetFullPath((Join-Path $handoverDir $name.Substring($prefix.Length)))
                    if (-not $to.StartsWith($handoverDir + '\', [StringComparison]::OrdinalIgnoreCase)) {
                        throw "The bundle has an entry that points outside its deploy folder ($($e.FullName)). Nothing was changed."
                    }
                    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $to) | Out-Null
                    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $to, $true)
                }
            }
        }
    } finally { $zip.Dispose() }

    if ($handoverDir) {
        $bundleScript = Join-Path $handoverDir 'Upgrade-CaseBook.ps1'
        $accepted = (Get-Command $bundleScript).Parameters.Keys
        $pass = @{}
        foreach ($k in $PSBoundParameters.Keys) {
            if ($k -notin 'BundleZip', 'Version', 'ReleaseHashChecked' -and $k -in $accepted) { $pass[$k] = $PSBoundParameters[$k] }
        }
        $pass.BundleZip = $BundleZip
        if ($hashChecked -and $accepted -contains 'ReleaseHashChecked') { $pass.ReleaseHashChecked = $true }
        $handoverName = if ($Version) { $Version } elseif ($tag) { $tag } else { 'new' }
        Write-Step "Handing over to the upgrade script in the $handoverName bundle"
        & $bundleScript @pass
        # A failure there throws. What it leaves in $LASTEXITCODE (robocopy's 3, "files copied") isn't one, and would be
        # this process's exit code if it ended without saying.
        exit 0
    }

    # ZipFile rather than Expand-Archive, which in Windows PowerShell 5.1 takes many times as long over the app's files.
    # The staging folder is new, so nothing is overwritten; .NET (4.6.2 on) refuses an entry that would land outside it.
    Write-Step "Expanding release bundle"
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $staging)
    $appSrc   = Get-ChildItem -Path $staging -Recurse -Directory -Filter 'app' | Select-Object -First 1 -ExpandProperty FullName
    $manifest = Get-ChildItem -Path $staging -Recurse -Filter 'migrations-sqlserver.txt' | Select-Object -First 1 -ExpandProperty FullName
    $verFile  = Get-ChildItem -Path $staging -Recurse -Filter 'VERSION.txt' | Select-Object -First 1 -ExpandProperty FullName
    if ($verFile) { $targetVersion = ((Get-Content $verFile | Where-Object { $_ -match 'Version:' }) -replace 'Version:\s*','').Trim() }
    if (-not $appSrc) { throw "The bundle does not contain an 'app' folder: $BundleZip" }
}
elseif ($AppSource) {
    if (-not (Test-Path (Join-Path $AppSource 'IncidentManager.Web.dll'))) {
        throw "-AppSource '$AppSource' does not contain IncidentManager.Web.dll."
    }
    $appSrc = (Resolve-Path $AppSource).Path
}
else {
    Write-Step "Building from source (dotnet publish)"
    if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw "-Build needs the .NET 10 SDK ('dotnet') on this host." }
    $appSrc = Join-Path $staging 'app'
    & dotnet publish (Join-Path $repoRoot 'src\IncidentManager.Web\IncidentManager.Web.csproj') -c Release -o $appSrc --nologo
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed (exit $LASTEXITCODE)." }
}
# When building/using a raw app folder, derive the migration manifest from the repo (same lineage).
if (-not $manifest) {
    $migDir = Join-Path $repoRoot 'src\IncidentManager.Migrations.SqlServer\Migrations'
    if (Test-Path $migDir) {
        $manifest = Join-Path $staging 'migrations-sqlserver.txt'
        Get-ChildItem $migDir -Filter '*.cs' |
            Where-Object { $_.Name -match '^\d+_' -and $_.Name -notmatch '\.Designer\.cs$' } |
            ForEach-Object { $_.BaseName } | Sort-Object | Set-Content -Path $manifest -Encoding utf8
    }
}
if (-not (Test-Path (Join-Path $appSrc 'IncidentManager.Web.dll'))) { throw "Staged build is missing IncidentManager.Web.dll ($appSrc)." }
# WF-72: an app folder or a build has no VERSION.txt; read the version stamped into the app (a release build's), so the
# site's VERSION.txt (kept across deploys) doesn't go on naming the build this one replaced.
if (-not $targetVersion) {
    $stamped = ([string](Get-Item (Join-Path $appSrc 'IncidentManager.Web.dll')).VersionInfo.ProductVersion) -replace '[+-].*$', ''
    $targetVersion = if ($stamped -match '^\d+\.\d+\.\d+$' -and $stamped -ne '1.0.0') { "v$stamped" } else { 'development build' }
}

# --- 3. Preflight -------------------------------------------------------------
Write-Step "Preflight checks"

# The ASP.NET Core Module, wherever this PowerShell can see it. A 32-bit PowerShell (Windows PowerShell (x86))
# has System32 redirected to SysWOW64 and $env:ProgramFiles pointed at "Program Files (x86)", so check the real
# 64-bit locations (Sysnative, ProgramW6432) and the module's registry key in both views as well.
function Test-AspNetCoreModule {
    foreach ($p in @((Join-Path $env:WINDIR 'System32\inetsrv\aspnetcorev2.dll'),
                     (Join-Path $env:WINDIR 'Sysnative\inetsrv\aspnetcorev2.dll'))) {
        if (Test-Path $p) { return $true }
    }
    foreach ($view in 'Registry64', 'Registry32') {
        try {
            $k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view).OpenSubKey('SOFTWARE\Microsoft\IIS Extensions\IIS AspNetCore Module V2')
            if ($k) { $k.Dispose(); return $true }
        } catch { }
    }
    $pf64 = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    return (Test-Path (Join-Path $pf64 'IIS\Asp.Net Core Module\V2'))
}

# 3a. ASP.NET Core Module (IIS can't host the app without it -> HTTP 500.19).
if (-not (Test-AspNetCoreModule)) {
    throw "ASP.NET Core Module not installed. Install the .NET 10 Hosting Bundle, run 'iisreset', then retry."
}

# 3b. The ASP.NET Core shared framework the app targets (.NET 10) must be present, or the app
# fails to start with 500.30/500.31. This is the classic trap when the runtime lags the app.
# The 64-bit runtime's folder, even from a 32-bit shell (where $env:ProgramFiles is "Program Files (x86)").
$aspNetRoot = Join-Path $(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }) 'dotnet\shared\Microsoft.AspNetCore.App'
$hasNet10 = (Test-Path $aspNetRoot) -and (Get-ChildItem $aspNetRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '10.*' })
if (-not $hasNet10) {
    throw ("The .NET 10 ASP.NET Core runtime was not found under $aspNetRoot. Install the .NET 10 Hosting " +
           "Bundle (not just the SDK), run 'iisreset', then retry -- otherwise the app fails to start (500.30).")
}
Write-Info "ASP.NET Core Module + .NET 10 runtime present."
# A runtime older than the minimum still runs CaseBook, so this warns rather than stops.
if (Get-CaseBookRuntimeWarning) { Write-Warn2 (Get-CaseBookRuntimeWarning) }

# 3c. SQL reachable.
try { [void](Invoke-SqlScalar 'SELECT 1') } catch { throw "Cannot reach the database $DbName on $SqlInstance ($($_.Exception.Message))." }
Write-Info "Database reachable."

# 3c'. SCHEMA MODE -- who applies the schema: the app (AppMigrates, its account is db_owner) or a DBA (DbaApplies).
$owner = $null
$appLogin = $null
try {
    $cfgNow = Get-Content $prodSettings -Raw | ConvertFrom-Json
    $poolPath = "IIS:\AppPools\$AppPoolName"
    $appLogin = Get-CaseBookAppLogin -ConnectionString $cfgNow.ConnectionStrings.Default `
        -IdentityType (ConvertFrom-CaseBookIisValue (Get-ItemProperty $poolPath -Name processModel.identityType)) `
        -UserName (ConvertFrom-CaseBookIisValue (Get-ItemProperty $poolPath -Name processModel.userName)) -PoolName $AppPoolName
    if (-not $SchemaMode -and $appLogin) { $owner = Invoke-SqlScalar (Get-CaseBookAppOwnerQuery $appLogin) }
} catch { $owner = $null }
$schema = Get-CaseBookSchemaMode -Given $SchemaMode -Owner $owner -Login $appLogin
$dbaApplies = $schema.Mode -eq 'DbaApplies'
if ($schema.Detected -or $SchemaMode) { Write-Info $schema.Note } else { Write-Warn2 $schema.Note }

# 3d. MIGRATION-COMPATIBILITY -- the check that prevents the "object already exists" startup crash.
# Compare the applied migrations recorded in __EFMigrationsHistory against the release's manifest.
if ($manifest -and (Test-Path $manifest)) {
    $expected = @(Get-Content $manifest | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() })
    $historyExists = [int](Invoke-SqlScalar "IF OBJECT_ID('dbo.__EFMigrationsHistory') IS NULL SELECT 0 ELSE SELECT 1")
    $hasAppSchema  = [int](Invoke-SqlScalar "IF OBJECT_ID('dbo.Cases') IS NULL SELECT 0 ELSE SELECT 1")
    $applied = @()
    if ($historyExists -eq 1) { $applied = @(Invoke-SqlColumn "SELECT MigrationId FROM dbo.__EFMigrationsHistory ORDER BY MigrationId") }

    $unknownApplied = @($applied | Where-Object { $expected -notcontains $_ })
    $pending        = @($expected | Where-Object { $applied -notcontains $_ })
    $baseline       = $expected | Select-Object -First 1   # the InitialCreate this release expects

    if ($applied.Count -eq 0 -and $hasAppSchema -eq 1) {
        throw ("MIGRATION MISMATCH: the database has application tables (e.g. Cases) but no migration history " +
               "matching this release. Applying this build would try to recreate existing tables and the app " +
               "would fail to start ('There is already an object named ...'). Resolve before deploying: reconcile " +
               "the migration history, or (if the data is disposable) reset the database. See docs/UPGRADE.md.")
    }
    if ($unknownApplied.Count -gt 0) {
        throw ("MIGRATION MISMATCH: the database records migration(s) this release does not contain " +
               "($([string]::Join(', ', ($unknownApplied | Select-Object -First 5)))). The database is on a " +
               "different or newer lineage than this build -- do NOT deploy it over this database. See docs/UPGRADE.md.")
    }
    if ($hasAppSchema -eq 1 -and $baseline -and ($applied -notcontains $baseline)) {
        throw ("MIGRATION MISMATCH: this release's initial migration ('$baseline') is not in the database's " +
               "history, but application tables exist -- the migration lineage diverged between the deployed " +
               "version and this build. Deploying would crash on startup. See docs/UPGRADE.md.")
    }
    $dbaRefusal = Get-CaseBookDbaSchemaRefusal -Mode $schema.Mode -Pending $pending
    if ($dbaRefusal) { throw $dbaRefusal }
    if ($pending.Count -eq 0) { Write-Info "Migrations: database already at this release's schema (no pending migrations)." }
    else { Write-Info ("Migrations: {0} pending will apply on first request -- {1}" -f $pending.Count, [string]::Join(', ', $pending)) }
} else {
    Write-Warn2 "No migration manifest available -- skipping the compatibility preflight (cannot pre-detect a lineage mismatch)."
}

# 3e. DATA-FOLDER SETTINGS -- every store the release keeps under the data root must be configured. A setting
# added in a later release is missing from an older install's appsettings.Production.json, and its store then
# falls back to App_Data under the read-only web root and fails on first use (Access denied).
$template = $null
if ($appSrc) { $template = Get-ChildItem -Path (Split-Path -Parent $appSrc) -Recurse -Filter 'appsettings.Production.template.json' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName }
if (-not $template) { $t2 = Join-Path $deployDir 'appsettings.Production.template.json'; if (Test-Path $t2) { $template = $t2 } }
$missingData = @()
function Get-JsonValue($node, [string]$path) {
    foreach ($part in $path.Split(':')) { if ($null -eq $node -or -not $node.PSObject.Properties[$part]) { return $null }; $node = $node.$part }
    return $node
}
if ($template) {
    # Every string the template sets to "__DATA_ROOT__\..." -> (path in the JSON, suffix under the data root).
    function Get-DataRootSettings($node, [string]$prefix) {
        foreach ($prop in $node.PSObject.Properties) {
            if ($prop.Name -eq '//') { continue }
            $path = if ($prefix) { "${prefix}:$($prop.Name)" } else { $prop.Name }
            if ($prop.Value -is [string] -and $prop.Value -like '__DATA_ROOT__*') {
                [pscustomobject]@{ Path = $path; Suffix = $prop.Value.Substring('__DATA_ROOT__'.Length).TrimStart('\') }
            } elseif ($prop.Value -is [System.Management.Automation.PSCustomObject]) { Get-DataRootSettings $prop.Value $path }
        }
    }
    $wanted  = @(Get-DataRootSettings (Get-Content $template -Raw | ConvertFrom-Json) '')
    $liveCfg = Get-Content $prodSettings -Raw | ConvertFrom-Json
    # The data root, from a setting the install already has (value = <data root>\<suffix>), unless given.
    if (-not $DataRoot) {
        foreach ($w in $wanted) {
            $v = Get-JsonValue $liveCfg $w.Path
            if ($v -is [string] -and $v.EndsWith('\' + $w.Suffix, [StringComparison]::OrdinalIgnoreCase)) {
                $DataRoot = $v.Substring(0, $v.Length - $w.Suffix.Length - 1); break
            }
        }
    }
    # BUG-544: the chain key paths are left to the check below. Blank, they mean "beside the signing key", which is
    # right wherever that isn't the site folder; filling them in from the data root could orphan the key.
    $missingAll = @($wanted | Where-Object { $_.Path -notlike 'Integrity:ChainKey:*' -and -not (Get-JsonValue $liveCfg $_.Path) })
    # Only plain storage folders are filled in automatically. The seal signing key is never moved for you: a new
    # location would orphan the existing key, so a missing path stops the upgrade. Anything else (the session key
    # ring, the backup-status file an external job writes) is reported for the admin to set.
    $missingData  = @($missingAll | Where-Object { $_.Path -like '*:RootPath' -or $_.Path -eq 'Integrity:ExportPath' })
    # F-23: a key from the certificate store or CyberArk doesn't use the file path.
    $keySource    = "$(Get-JsonValue $liveCfg 'Integrity:SigningKey:Source')"
    $keyIsFile    = (-not $keySource) -or ($keySource -ieq 'File')
    $missingKey   = @($missingAll | Where-Object { $_.Path -eq 'Integrity:SigningKeyPath' -and $keyIsFile })
    $missingAll   = @($missingAll | Where-Object { $_.Path -ne 'Integrity:SigningKeyPath' -or $keyIsFile })
    $missingOther = @($missingAll | Where-Object { $missingData -notcontains $_ -and $missingKey -notcontains $_ })
    if ($missingKey.Count -gt 0) {
        throw ("appsettings.Production.json has no Integrity:SigningKeyPath. It isn't added automatically because a new " +
               "location would orphan the existing seal signing key. Find where the key lives today, set the path to it " +
               "(see deploy/appsettings.Production.template.json and OPERATIONS.md section 2), then re-run.")
    }
    foreach ($o in $missingOther) {
        Write-Warn2 "Not set: $($o.Path) (the template uses <data root>\$($o.Suffix)). Not changed by the upgrade; set it when convenient."
    }
    if ($missingData.Count -eq 0) { Write-Info "Data-folder settings: all present." }
    elseif (-not $DataRoot) {
        throw ("appsettings.Production.json is missing data-folder setting(s) this release uses (" +
               (($missingData | ForEach-Object { $_.Path }) -join ', ') + ") and the data root can't be worked out " +
               "from the others. Re-run with -DataRoot <your data root, e.g. E:\CaseBookData> so they can be added.")
    } else {
        Write-Warn2 ("Data-folder settings missing -- will be added under $DataRoot after the backup: " +
                     (($missingData | ForEach-Object { "$($_.Path) = $(Join-Path $DataRoot $_.Suffix)" }) -join '; '))
    }
} else {
    Write-Warn2 "No appsettings.Production.template.json found -- skipping the data-folder settings check."
}

# 3e2. SERVER SETTINGS ADDED SINCE THIS INSTALL WAS MADE. A server-side setting from a later release (evidence encryption,
# the SIEM transports, CyberArk, ...) isn't in an older install's appsettings.Production.json, so an administrator can't
# see that it exists. Each missing one is added after the backup at the value the app already uses without it (the
# release's appsettings.json), so nothing changes until someone edits it. Settings already there are left alone.
. (Join-Path $deployDir 'lib\CaseBookSettings.ps1')
$releaseDefaults = $null; $serverSettingsToAdd = @()
$releaseBase = if ($appSrc) { Join-Path $appSrc 'appsettings.json' } else { $null }
if ($releaseBase -and (Test-Path $releaseBase)) {
    $releaseDefaults = Get-Content $releaseBase -Raw -Encoding UTF8 | ConvertFrom-Json
    $probe = Get-Content $prodSettings -Raw -Encoding UTF8 | ConvertFrom-Json
    $serverSettingsToAdd = @(Find-CaseBookMissingServerSettings $probe $releaseDefaults)
    # Tried here on a copy, so a file that can't take them (a value where a section belongs) stops before anything changes.
    try { Add-CaseBookServerSettings $probe $releaseDefaults $null $serverSettingsToAdd }
    catch { throw "$($_.Exception.Message) Fix appsettings.Production.json and re-run." }
    if ($serverSettingsToAdd.Count -eq 0) { Write-Info "Server settings: all present." }
    else {
        $sections = @(Get-CaseBookServerSettingPaths | Where-Object { $p = $_; @($serverSettingsToAdd | Where-Object { $_ -eq $p -or $_.StartsWith("${p}:") }).Count })
        Write-Info ("Server settings to add to appsettings.Production.json at their current values (no change until you set them): " +
                    ($sections -join ', '))
    }
} else {
    Write-Warn2 "The release's appsettings.json wasn't found -- skipping the server settings check."
}

# 3f. BUG-544: KEY FILES BESIDE THE SIGNING KEY. The chain key file (Certificate source) and the retired key folders
# default to the folder of Integrity:SigningKeyPath even when the signing key isn't a file, and with no SigningKeyPath
# that is App_Data\keys under the site folder, which the deploy's mirror copy below empties (a lost chain key then stops
# startup, BUG-26). Each such setting is pointed at the data root's keys folder, any file already there in the site is
# copied across first, and a clash or an unknown data root stops the run here, before anything changes.
$keyMoves = @()
$cfgNow   = Get-Content $prodSettings -Raw | ConvertFrom-Json
$sigPath  = "$(Get-JsonValue $cfgNow 'Integrity:SigningKeyPath')"
if (-not $sigPath) {
    # The app's own default, from the build being deployed (as the new build will read it).
    foreach ($b in @((Join-Path $appSrc 'appsettings.json'), (Join-Path $SitePath 'appsettings.json'))) {
        if (-not $sigPath -and (Test-Path $b)) {
            try { $sigPath = "$(Get-JsonValue (Get-Content $b -Raw | ConvertFrom-Json) 'Integrity:SigningKeyPath')" } catch { $sigPath = '' }
        }
    }
    if (-not $sigPath) { $sigPath = 'App_Data\keys\seal-signing.pem' }
}
# A relative path is from the content root, the site folder.
$sigFull  = [IO.Path]::GetFullPath($(if ([IO.Path]::IsPathRooted($sigPath)) { $sigPath } else { Join-Path $SitePath $sigPath }))
$keysDirNow = Split-Path -Parent $sigFull
$siteFull = [IO.Path]::GetFullPath($SitePath).TrimEnd('\')
$inSite   = $keysDirNow.Equals($siteFull, [StringComparison]::OrdinalIgnoreCase) -or
            $keysDirNow.StartsWith($siteFull + '\', [StringComparison]::OrdinalIgnoreCase)
if ($inSite) {
    $sigSource = "$(Get-JsonValue $cfgNow 'Integrity:SigningKey:Source')"
    if ((-not $sigSource) -or ($sigSource -ieq 'File')) {
        throw ("Integrity:SigningKeyPath ($sigFull) is inside the site folder, which the upgrade mirrors from the new " +
               "build, so the seal signing key would be deleted. Nothing has been changed. Move the key (and any 'retired' " +
               "and chain key files beside it) under the data root, set the path to it (OPERATIONS.md section 2), then re-run.")
    }
    $derived = @()
    $chainOn = "$(Get-JsonValue $cfgNow 'Integrity:ChainKey:Enabled')" -ieq 'true'
    if ($chainOn -and "$(Get-JsonValue $cfgNow 'Integrity:ChainKey:Source')" -ieq 'Certificate') {
        if (-not "$(Get-JsonValue $cfgNow 'Integrity:ChainKey:WrappedKeyPath')") {
            $derived += [pscustomobject]@{ Path = 'Integrity:ChainKey:WrappedKeyPath'; Name = 'chain-key.json'; Folder = $false } }
        if (-not "$(Get-JsonValue $cfgNow 'Integrity:ChainKey:RetiredWrappedKeysPath')") {
            $derived += [pscustomobject]@{ Path = 'Integrity:ChainKey:RetiredWrappedKeysPath'; Name = 'chain-retired'; Folder = $true } }
    }
    # Earlier signing keys' public keys, which seals signed before a key change are checked with.
    if (-not "$(Get-JsonValue $cfgNow 'Integrity:RetiredPublicKeysPath')") {
        $derived += [pscustomobject]@{ Path = 'Integrity:RetiredPublicKeysPath'; Name = 'retired'; Folder = $true } }
    if ($derived.Count -gt 0 -and -not $DataRoot) {
        throw ("$(($derived | ForEach-Object { $_.Path }) -join ', ') not set, so the file(s) go beside Integrity:SigningKeyPath " +
               "in $keysDirNow, inside the site folder, where the upgrade's mirror copy deletes them. Nothing has been " +
               "changed. Re-run with -DataRoot <your data root, e.g. E:\CaseBookData> so they can be moved under it, or set " +
               "the path(s) yourself (OPERATIONS.md section 2).")
    }
    foreach ($d in $derived) {
        $from = Join-Path $keysDirNow $d.Name
        $to   = Join-Path (Join-Path $DataRoot 'keys') $d.Name
        # Pairs of (file in the site, same file under the data root); a file already at the target must be the same one.
        $pairs = @()
        if ($d.Folder) {
            if (Test-Path $from -PathType Container) {
                $pairs = @(Get-ChildItem -Path $from -File | ForEach-Object { [pscustomobject]@{ From = $_.FullName; To = Join-Path $to $_.Name } })
            }
        } elseif (Test-Path $from -PathType Leaf) { $pairs = @([pscustomobject]@{ From = $from; To = $to }) }
        foreach ($p in $pairs) {
            if ((Test-Path $p.To) -and (Get-FileHash $p.To).Hash -ne (Get-FileHash $p.From).Hash) {
                throw ("$($p.From) (in the site folder) and $($p.To) (under the data root) are different files. Nothing has " +
                       "been changed. Work out which one the app uses, keep a copy of both, set $($d.Path) to the right " +
                       "one, then re-run.")
            }
        }
        if (-not $d.Folder -and $pairs.Count -eq 0 -and (Test-Path $to)) {
            Write-Warn2 "$($d.Path): no $($d.Name) in the site folder; the one already at $to will be used."
        }
        $keyMoves += [pscustomobject]@{ Path = $d.Path; Value = $to; Folder = $d.Folder; Files = $pairs }
    }
    if ($keyMoves.Count -gt 0) {
        Write-Warn2 ("Key files beside the signing key would sit in the site folder -- will be moved under $DataRoot\keys " +
                     "after the backup: " + (($keyMoves | ForEach-Object { "$($_.Path) = $($_.Value) ($($_.Files.Count) file(s) to copy)" }) -join '; '))
    }
}

# 3g. CAP-37: ANONYMOUS CARVE-OUTS. IIS answers 401, before the app runs, on any path the app serves anonymously that
# isn't carved out of Windows Auth: a site installed before CAP-37 has /api only, so its probes, email logo and calendar
# feed fail. Read each now; any that differs is set after the backup, before the new build starts (and the warm-up asks
# /api). Read only here: -WhatIf stops at the confirmation having reported them.
$appcmd = Join-Path $env:WINDIR 'System32\inetsrv\appcmd.exe'
$carveOuts = @(Sync-CaseBookAnonymousCarveOuts -SiteName $SiteName -Appcmd $appcmd -DryRun)
$carveOutsToSet = @($carveOuts | Where-Object { $_.State -ne 'ok' })
if ($carveOutsToSet.Count -eq 0) {
    Write-Info "Anonymous carve-outs: all set ($(($carveOuts | ForEach-Object { $_.Path }) -join ', '): anonymous on, Windows off)."
} else {
    if (-not (Test-Path $appcmd)) {
        throw ("The site's anonymous carve-outs need configuring ($(($carveOutsToSet | ForEach-Object { $_.Path }) -join ', ')), " +
               "but appcmd.exe isn't at $appcmd. Nothing has been changed. Install the IIS management tools " +
               "(Install-WindowsFeature Web-Server -IncludeManagementTools), then run it again.")
    }
    $carvedOk = @($carveOuts | Where-Object { $_.State -eq 'ok' } | ForEach-Object { $_.Path })
    if ($carvedOk.Count -gt 0) { Write-Info "Anonymous carve-outs already set: $($carvedOk -join ', ')." }
    foreach ($c in $carveOutsToSet) {
        Write-Warn2 "Anonymous carve-out for $($c.Path) to configure after the backup: $($c.Changes -join '; ')"
    }
}

# 3h. WEBSOCKETS. Without the IIS WebSocket Protocol feature, or with system.webServer/webSocket off, browsers fall back
# to long polling (a request for every keystroke). CaseBook still runs, and the upgrade changes no IIS feature, so this
# only warns, with the fix; it never stops the upgrade.
try {
    $wsProblem = Get-CaseBookWebSocketProblem -SiteName $SiteName
    if ($wsProblem) { Write-Warn2 "WebSockets: $wsProblem" }
    else { Write-Info "WebSockets: the IIS WebSocket Protocol feature is installed and on for the site." }
} catch {
    Write-Warn2 "WebSockets: couldn't check ($($_.Exception.Message)). If browsers use long polling: $(Get-CaseBookWebSocketFix)"
}

# 3i. KERBEROS, a warning only: without an HTTP/<host> SPN on the account that decrypts the tickets, sign-in falls back
# to NTLM, or fails where the SPN is on another account. A domain admin sets it, so this says how and carries on.
try {
    . (Join-Path $deployDir 'lib\CaseBookKerberos.ps1')
    foreach ($k in @(Test-CaseBookKerberosSpns -SiteName $SiteName -AppPoolName $AppPoolName)) {
        if ($k.State -eq 'ok') { Write-Info "Kerberos: $($k.Message)" }
        else { Write-Warn2 "Kerberos: $($k.Message) $($k.Fix)" }
    }
} catch {
    Write-Warn2 "Kerberos: couldn't check the SPN ($($_.Exception.Message)). Check it with setspn -Q HTTP/<host name>."
}

# BUG-314: the warm-up decides whether the new build started, by asking the site at $ProbeUrl. Asked now, before anything
# is stopped: any HTTP answer (even an error page) shows this host can reach it. No answer at all would make the warm-up
# roll back a build that started, after its migrations, leaving the pool stopped until the database is restored.
# BUG-336: and an answer the warm-up would read as "not started" (a 400 for the Host, or a page that isn't CaseBook's
# even when asked signed in) stops the run here too, as the current build answers just as the new one will.
$hostSent = if ($ProbeHost) { $ProbeHost } else { $probeUri.Authority }
$unreachable = "Nothing has been changed. Pass -HealthUrl with an address this host can reach (the name you open the " +
               "site with, or the address of one of its bindings: http://localhost:<port>/, https://10.0.0.5/), then " +
               "run it again. The probe still sends the site's name as the Host header (its binding's host name, else " +
               "the first AllowedHosts entry)."
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
try {
    $reach = Invoke-SiteProbe $ProbeUrl
    $reachVerdict = Get-ProbeVerdict $reach -Schema
    $rootReach = $null
    if ($reach.Status -ne 400 -and $reachVerdict -in 'auth','other') { $rootReach = Invoke-SiteProbe $HealthUrl -WithCredentials }
} finally { [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null }
# A timeout is an answer too slow, not none: the current build may be starting cold (an idle pool) on a large database.
if ($null -eq $reach.Status -and $reach.Error -ne 'Timeout') {
    throw ("This host can't reach the site at $ProbeUrl ($($reach.Detail)), so the upgrade couldn't tell whether the new " +
           "build started. $unreachable")
}
if ($reach.Status -eq 400) {
    throw ("The site at $ProbeUrl answered '$($reach.Detail)' to Host '$hostSent'. CaseBook answers 400 to a host name " +
           "AllowedHosts (in $prodSettings) doesn't list, and IIS to one no binding of the site has, so the upgrade " +
           "would read the new build as not started and roll it back after its migrations. Nothing has been changed. " +
           "Add the name to AllowedHosts (semicolon separated) or a host name to the site's binding, or pass -HealthUrl " +
           "with the name you open the site with, then run it again.")
}
Write-Info "Probe reaches the site ($($reach.Detail))."
if ($rootReach) {
    Write-Info "Signed-in probe of ${HealthUrl}: $($rootReach.Detail)"
    $rootVerdict = Get-ProbeVerdict $rootReach
    if ($null -eq $rootReach.Status -and $rootReach.Error -ne 'Timeout') {
        throw ("$ProbeUrl answered '$($reach.Detail)', not the import schema, and $HealthUrl couldn't be reached " +
               "($($rootReach.Detail)), so the upgrade couldn't tell whether the new build started. $unreachable")
    }
    if ($rootVerdict -eq 'other') {
        throw ("$ProbeUrl answered '$($reach.Detail)' and $HealthUrl, signed in, '$($rootReach.Detail)' (Host " +
               "'$hostSent'): neither is CaseBook, so the upgrade would read the new build as not started and roll it " +
               "back after its migrations. Nothing has been changed. Check that the address reaches this site, and that " +
               "AllowedHosts lists its name, then run it again.")
    }
}

# --- 4. Confirm ---------------------------------------------------------------
$currentVerFile = Join-Path $SitePath 'VERSION.txt'
$currentVersion = if (Test-Path $currentVerFile) { ((Get-Content $currentVerFile | Where-Object { $_ -match 'Version:' }) -replace 'Version:\s*','').Trim() } else { '(unknown)' }
Write-Host ""
Write-Host "Ready to upgrade '$SiteName':" -ForegroundColor White
Write-Host "    Current version : $currentVersion"
Write-Host "    Target version  : $(if ($targetVersion) { $targetVersion } else { '(from source/app folder)' })"
Write-Host "    Site path       : $SitePath"
Write-Host "    Database        : $DbName on $SqlInstance"
Write-Host ""
# What stopping the site would end, from the activity.json the app writes into ReportOutput:RootPath (resolved as the app
# and the backup resolve it).
$activity = $null
try {
    $activityRoot = Get-CaseBookPath (Read-CaseBookSite $SitePath) 'ReportOutput:RootPath' 'App_Data/report-output'
    $activity = Get-CaseBookActivityWarning -File (Join-Path $activityRoot 'activity.json') -NowUtc ([datetime]::UtcNow)
} catch { }
if ($activity) { Write-Warn2 "$activity The upgrade stops the site for a few minutes; consider a quieter time." }
# BUG-366: at ConfirmImpact Medium ShouldProcess says yes without asking, so it can't stand in for the prompt; under
# -WhatIf it said no, which ran the prompt and then the real backup. It now answers -Confirm only.
if ($dryRun) {
    Write-Host "What if: Performing the operation ""Upgrade CaseBook"" on target ""$SiteName"". Nothing has been changed."
    exit 0
}
if (-not $PSCmdlet.ShouldProcess($SiteName, "Upgrade CaseBook")) { Write-Warn2 "Aborted by user."; return }
if (-not $Force -and -not $PSBoundParameters.ContainsKey('Confirm')) {
    $ans = Read-Host $(if ($activity) { "People are using CaseBook. Proceed with backup + deploy anyway? (y/N)" } else { "Proceed with backup + deploy? (y/N)" })
    if ($ans -notmatch '^(y|yes)$') { Write-Warn2 "Aborted by user."; return }
}

# --- 5. Backups (the rollback point today's incident lacked) ------------------
if (-not $BackupRoot) { $BackupRoot = Join-Path (Split-Path -Parent $SitePath) "casebook-upgrade-backups\$stamp" }
New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null

if (-not $SkipDbBackup) {
    Write-Step "Backing up the database (server-side, default backup directory)"
    $bakName = "$DbName-preupgrade-$stamp.bak"
    # BUG-135: COPY_ONLY, so this extra full backup doesn't become the base of the scheduled differentials (they'd
    # need this file to restore, wherever it ends up).
    try {
        Invoke-SqlNonQuery "BACKUP DATABASE [$DbName] TO DISK = N'$bakName' WITH COPY_ONLY, INIT, COMPRESSION, CHECKSUM, NAME = N'CaseBook pre-upgrade $stamp';" 600
    } catch {
        # COMPRESSION isn't supported on every edition -- retry without it before giving up.
        try {
            Invoke-SqlNonQuery "BACKUP DATABASE [$DbName] TO DISK = N'$bakName' WITH COPY_ONLY, INIT, CHECKSUM, NAME = N'CaseBook pre-upgrade $stamp';" 600
            Write-Info "DB backup written (uncompressed)."
        } catch { throw "Database backup failed ($($_.Exception.Message)). Fix it, or re-run with -SkipDbBackup if your backup is handled externally." }
    }
    # The folder is on the SQL Server, so it's joined as text: Join-Path fails when its drive doesn't exist here.
    $bakDir = [string](Invoke-SqlScalar "SELECT CAST(SERVERPROPERTY('InstanceDefaultBackupPath') AS nvarchar(4000))")
    $bakShown = if ($bakDir) { $bakDir.TrimEnd('\') + '\' + $bakName } else { $bakName }
    # Read back, as the restore drill checks its sets: a failed upgrade that migrated is restored from this backup, which
    # is no time to find it unreadable. Reading it back needs CREATE DATABASE (dbcreator), which an account that may only
    # back up lacks: that's a warning, as before this check, not a reason to stop. A backup that reads back wrong stops.
    $verified = $false
    try { Invoke-SqlNonQuery "RESTORE VERIFYONLY FROM DISK = N'$bakName' WITH CHECKSUM;" 0; $verified = $true }
    catch {
        if ((Get-CaseBookVerifyFailureKind $_.Exception) -ne 'permission') {
            throw ("The database backup $bakShown was written but didn't verify ($($_.Exception.Message)). Nothing has been " +
                   "deployed. Check the backup folder's disk and SQL Server's error log, then run the upgrade again, or run " +
                   "it with -SkipDbBackup if your backup product's is current.")
        }
        Write-Warn2 ("The database backup was written WITH CHECKSUM but couldn't be read back to check it: RESTORE VERIFYONLY " +
                     "needs CREATE DATABASE permission (dbcreator), which you don't have ($($_.Exception.Message)). Carrying on.")
    }
    Write-Info "DB backup: $bakShown (on the SQL Server$(if ($verified) { ', verified' }))"
} else { Write-Warn2 "Skipping DB backup (-SkipDbBackup)." }

Write-Step "Backing up config + current binaries (rollback point)"
Copy-Item $prodSettings (Join-Path $BackupRoot 'appsettings.Production.json') -Force
$rollbackDir = Join-Path $BackupRoot 'site-rollback'
# Snapshot the live site so a failed upgrade can be reverted. /XD logs keeps the snapshot lean.
& robocopy $SitePath $rollbackDir /E /XD logs /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Failed to snapshot the current site for rollback (robocopy exit $LASTEXITCODE)." }
Write-Info "Rollback snapshot: $rollbackDir"
# The migrations the build being replaced knows, from its snapshot: a rollback starts it again only on a database that
# records none it doesn't know (lib\CaseBookUpgrade.ps1, Get-CaseBookRollbackDecision).
$rollbackKnows = @(); $rollbackKnowsError = $null
try { $rollbackKnows = @(Get-CaseBookBuildMigrations $rollbackDir) }
catch {
    $rollbackKnowsError = $_.Exception.Message
    Write-Warn2 ("Couldn't list the migrations the current build knows ($rollbackKnowsError). The upgrade carries on, but " +
                 "if it has to roll back it leaves the app pool stopped, since it can't tell whether that build fits the database.")
}

# --- 5b. Add any missing data-folder settings (the config is backed up above) ---------
if ($missingData.Count -gt 0 -or $keyMoves.Count -gt 0) {
    Write-Step "Adding missing data-folder settings to appsettings.Production.json"
    $liveCfg = Get-Content $prodSettings -Raw | ConvertFrom-Json
    # BUG-144: a new store folder gets the app identity's Modify, as the installer grants each store. Copying the data
    # root's ACL isn't enough: after the BUG-134 lockdown the root gives the app only read.
    $pool = Get-Item "IIS:\AppPools\$AppPoolName"
    $appIdentity = if ($pool.processModel.identityType -eq 'SpecificUser' -and $pool.processModel.userName) {
        $pool.processModel.userName } else { "IIS APPPOOL\$AppPoolName" }
    # BUG-544: with the key settings of step 3f, each with the files to copy across from the site folder.
    $settings = @($missingData | ForEach-Object { [pscustomobject]@{ Path = $_.Path; Value = (Join-Path $DataRoot $_.Suffix); Files = @() } }) +
                @($keyMoves | ForEach-Object { [pscustomobject]@{ Path = $_.Path; Value = $_.Value; Files = $_.Files } })
    foreach ($m in $settings) {
        $value = $m.Value
        $node = $liveCfg; $parts = $m.Path.Split(':')
        for ($i = 0; $i -lt $parts.Length - 1; $i++) {
            if (-not $node.PSObject.Properties[$parts[$i]]) { $node | Add-Member -NotePropertyName $parts[$i] -NotePropertyValue ([pscustomobject]@{}) }
            $node = $node.($parts[$i])
        }
        if ($node.PSObject.Properties[$parts[-1]]) { $node.($parts[-1]) = $value } else { $node | Add-Member -NotePropertyName $parts[-1] -NotePropertyValue $value }
        # A folder setting gets its folder; a file setting (e.g. a key path) gets its parent folder. New folders inherit
        # the data root's ACL (SYSTEM, Administrators, the app's read) and add the app's Modify.
        $dir = if ([IO.Path]::GetExtension($value)) { Split-Path -Parent $value } else { $value }
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            $acl = Get-Acl $dir
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                $appIdentity, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            Set-Acl -Path $dir -AclObject $acl
        }
        # A checked copy before the setting points at it; the site's own copy goes with the mirror below.
        foreach ($f in $m.Files) {
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $f.To) | Out-Null
            Copy-Item -LiteralPath $f.From -Destination $f.To -Force
            if ((Get-FileHash -LiteralPath $f.To).Hash -ne (Get-FileHash -LiteralPath $f.From).Hash) {
                throw "Copying $($f.From) to $($f.To) didn't produce the same file. appsettings.Production.json is unchanged."
            }
            Write-Info "Copied $($f.From) -> $($f.To)"
        }
        Write-Info "$($m.Path) = $value"
    }
    $liveCfg | ConvertTo-Json -Depth 32 | Set-Content -Path $prodSettings -Encoding UTF8
}

# --- 5b2. Add the server settings the preflight found missing (step 3e2; the config is backed up above) ---------
if ($serverSettingsToAdd.Count -gt 0) {
    Write-Step "Adding server settings to appsettings.Production.json (at the values in use; read OPERATIONS.md before changing them)"
    $liveCfg     = Get-Content $prodSettings -Raw -Encoding UTF8 | ConvertFrom-Json
    $templateCfg = if ($template) { Get-Content $template -Raw -Encoding UTF8 | ConvertFrom-Json } else { $null }
    # Found again: step 5b may have written some of them since.
    $toAdd = @(Find-CaseBookMissingServerSettings $liveCfg $releaseDefaults)
    Add-CaseBookServerSettings $liveCfg $releaseDefaults $templateCfg $toAdd
    $liveCfg | ConvertTo-Json -Depth 32 | Set-Content -Path $prodSettings -Encoding UTF8
    foreach ($a in $toAdd) { Write-Info "$a = $(ConvertTo-Json -Compress -InputObject (Get-CaseBookJsonNode $releaseDefaults $a))" }
}

# --- 5c. CAP-37: set any anonymous carve-out the preflight found missing or wrong ---------
# Before the pool stops, so a failure leaves the current build running and nothing deployed, as a preflight failure does.
if ($carveOutsToSet.Count -gt 0) {
    Write-Step "Configuring the anonymous carve-outs (anonymous on, Windows off)"
    try {
        $carveOuts = @(Sync-CaseBookAnonymousCarveOuts -SiteName $SiteName -Appcmd $appcmd)
    } catch {
        throw ("$($_.Exception.Message) The upgrade stopped before deploying: the current build is still running and " +
               "its binaries are unchanged. Backups are in $BackupRoot.")
    }
    foreach ($c in $carveOuts) {
        if ($c.State -eq 'ok') { Write-Info "$($c.Path): already set." }
        else { Write-Info "$($c.Path): configured ($($c.Changes -join '; '))." }
    }
}

# --- 6. Deploy ---------------------------------------------------------------
Write-Step "Stopping app pool '$AppPoolName'"
# Whether the previous build was running when this run began: a pool already stopped may be an earlier failed upgrade's,
# left stopped because it had migrated (Get-CaseBookRollbackDecision -PoolWasRunning).
$poolWasRunning = $false
try { $poolWasRunning = (Get-WebAppPoolState -Name $AppPoolName).Value -eq 'Started' } catch { }
# REV-72: until the worker has exited and let go of the DLLs, not a fixed few seconds: a busy server's worker can take
# far longer (open circuits, background jobs), and the copy then failed part way and went into rollback.
Stop-CaseBookAppPool -Name $AppPoolName

# BUG-183: what the database has applied before the new build runs, so a rollback can tell whether an earlier, failed
# upgrade applied what the previous build doesn't know (this run's backup then has it too).
function Get-AppliedMigrations {
    @(Invoke-SqlColumn "IF OBJECT_ID('dbo.__EFMigrationsHistory') IS NOT NULL SELECT MigrationId FROM dbo.__EFMigrationsHistory")
}
$appliedBeforeDeploy = @(); $appliedBeforeError = $null
try { $appliedBeforeDeploy = @(Get-AppliedMigrations) }
catch {
    $appliedBeforeError = $_.Exception.Message
    Write-Warn2 "Couldn't read the migration history before deploying: $appliedBeforeError"
}

# BUG-250: a rollback copy that fails (often the same locked DLL that failed the deploy) leaves a mix of old and new
# files. Say so and leave the pool stopped, rather than start it and report the previous build restored.
function Restore-PreviousBuild([string] $why) {
    & robocopy $rollbackDir $SitePath /MIR /XF appsettings.Production.json /XD logs /R:5 /W:3 /NFL /NDL /NJH /NJS /NP | Out-Null
    $restoreRc = $LASTEXITCODE
    if ($restoreRc -ge 8) {
        Stop-WebAppPool -Name $AppPoolName -ErrorAction SilentlyContinue
        throw ("Upgrade failed ($why), and restoring the previous build's files failed too (robocopy exit $restoreRc), so " +
               "the site folder holds a mix of old and new files. The app pool is left STOPPED. Copy the snapshot " +
               "$rollbackDir over $SitePath (keep appsettings.Production.json and logs), then start the app pool. " +
               "If the new build applied migrations, restore the pre-upgrade DB backup first (docs/UPGRADE.md).")
    }
}

# With the previous build's files back: starts it only when the database records no migration it doesn't know, else
# leaves the pool stopped and says what to restore. Throws either way, as the upgrade failed. $why is what failed;
# $after ends the message. -NewBuildRan:$false when it failed before the pool was started, so the database is as it was.
# BUG-183: the previous build on a schema it doesn't know would raise false tamper alarms (row hashes and seals in
# formats it reads as tampered), so "doesn't know" keeps the pool stopped until the backup is restored.
function Complete-Rollback([string] $why, [string] $after, [bool] $NewBuildRan = $true) {
    $now = @(); $historyError = $null
    try { $now = @(Get-AppliedMigrations) } catch { $historyError = $_.Exception.Message }
    $decision = Get-CaseBookRollbackDecision -Applied $now -Known $rollbackKnows -AppliedBefore $appliedBeforeDeploy `
        -HistoryError $historyError -KnownError $rollbackKnowsError -BeforeError $appliedBeforeError `
        -DbaApplies $dbaApplies -NewBuildRan $NewBuildRan -PoolWasRunning $poolWasRunning
    if (-not $decision.Safe) { throw "Upgrade failed ($why). $($decision.Message) $after" }
    if ($decision.Note) { Write-Warn2 $decision.Note }
    Start-WebAppPool -Name $AppPoolName -ErrorAction SilentlyContinue
    # BUG-381: say whether the pool came back, rather than assume it.
    $poolState = (Get-WebAppPoolState -Name $AppPoolName -ErrorAction SilentlyContinue).Value
    $poolNote = if ($poolState -eq 'Started') { "the app pool restarted" } else { "the app pool did NOT start (start '$AppPoolName' in IIS Manager)" }
    throw "Upgrade failed ($why): the previous build has been restored and $poolNote. The database is unchanged by the new build. $after"
}

# From the copy until the pool starts the site is down and its files may be part new, so whatever fails here goes back
# to the previous build (Restore-PreviousBuild, then Complete-Rollback) rather than leave the site down and half
# deployed: an IIS setting that won't take, a pool that won't start.
$deployStep = 'the copy'
try {
    Write-Step "Deploying new binaries (preserving appsettings.Production.json + logs)"
    # /MIR removes stale files from the prior version; /XF + /XD keep the production config, the version record and logs.
    & robocopy $appSrc $SitePath /MIR /XF appsettings.Production.json VERSION.txt /XD logs /R:2 /W:2 /NFL /NDL /NJH /NJS /NP | Out-Null
    $rc = $LASTEXITCODE
    if ($rc -ge 8) { throw "robocopy exit $rc" }

    # BUG-95/137: as the installer now sets them, for pools installed before it did: no scheduled recycle, no overlap,
    # and one worker process. The pool is stopped, so a change here doesn't recycle anything.
    $deployStep = "setting the app pool's recycling and worker processes"
    Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name recycling.periodicRestart.time -Value '00:00:00'
    Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name recycling.disallowOverlappingRotation -Value $true
    Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name processModel.maxProcesses -Value 1

    $deployStep = 'starting the app pool'
    Write-Step "Starting app pool"
    Start-WebAppPool -Name $AppPoolName
} catch {
    $failure = "$deployStep failed: $($_.Exception.Message)"
    Write-Warn2 "Deploying stopped ($failure): rolling the binaries back."
    try { Stop-CaseBookAppPool -Name $AppPoolName }   # REV-72
    catch { Write-Warn2 $_.Exception.Message }
    Restore-PreviousBuild $failure
    # Until Start-WebAppPool was asked, the new build can't have run, so it can't have migrated.
    Complete-Rollback $failure "Fix the cause, then run the upgrade again (docs/UPGRADE.md)." -NewBuildRan ($deployStep -eq 'starting the app pool')
}

# --- 7. Warm up (applies pending migrations) + verify ------------------------
Write-Step "Warming up (the first request applies pending migrations)"
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
$deadline = (Get-Date).AddSeconds($WarmupTimeoutSec)
$started = $false; $lastStatus = $null; $verdict = 'none'; $lastDetail = $null
while ((Get-Date) -lt $deadline) {
    $probe = Invoke-SiteProbe $ProbeUrl
    if ($probe.Detail -ne $lastDetail) { Write-Info "Probe: $($probe.Detail)"; $lastDetail = $probe.Detail }
    $lastStatus = $probe.Status
    $verdict = Get-ProbeVerdict $probe -Schema
    if ($verdict -eq 'started') { $started = $true; break }
    if ($verdict -in 'crashed','auth','other') { break }
    Start-Sleep -Seconds 3                                                              # still starting / not yet listening
}
if ($verdict -in 'auth','other') {
    if ($verdict -eq 'auth') {
        # /api isn't anonymous on this site although the carve-out above is set (a web.config or delegated setting
        # overrides it, or it was changed during the run), so IIS answered.
        Write-Warn2 "$ProbeUrl answered $lastStatus (Windows authentication, not the app)."
    } else {
        Write-Warn2 ("$ProbeUrl answered '$lastDetail', which isn't CaseBook: IIS isn't passing /api to the app, so API " +
                     "imports can't reach it either. See docs/UPGRADE.md (v1.6.2).")
    }
    # Ask the site root as a signed-in user instead: a page there is the app's own answer.
    Write-Warn2 "Probing $HealthUrl as the signed-in user instead."
    $probe = Invoke-SiteProbe $HealthUrl -WithCredentials
    Write-Info "Probe: $($probe.Detail)"
    $lastStatus = $probe.Status
    switch (Get-ProbeVerdict $probe) {
        'started' { $started = $true }
        'auth' {
            Write-Warn2 ("Couldn't prove the new build started: the site root was answered by Windows authentication too. " +
                         "Open $HealthUrl in a browser now; if it fails, run this script's rollback steps by hand " +
                         "(docs/UPGRADE.md).")
            $started = $true
        }
        'other' { Write-Warn2 "$HealthUrl answered '$($probe.Detail)', which isn't a CaseBook page." }
    }
}
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
if (-not $started -and $null -eq $lastStatus) {
    Write-Warn2 ("No answer from $ProbeUrl within $WarmupTimeoutSec seconds (last: $lastDetail). If the site works in a " +
                 "browser, this host can't reach it by that name: pass -HealthUrl with an address it can reach.")
}

if (-not $started -or ($lastStatus -ge 500)) {
    Write-Warn2 "App did not come up (last status: $(if($lastStatus){$lastStatus}else{'no response'})). Checking the event log..."
    try {
        Get-WinEvent -FilterHashtable @{ LogName='Application'; Level=2; StartTime=(Get-Date).AddMinutes(-10) } -MaxEvents 5 -ErrorAction SilentlyContinue |
            Where-Object { $_.ProviderName -match 'AspNetCore|\.NET Runtime' } |
            ForEach-Object { Write-Host "    [$($_.TimeCreated)] $($_.Message.Split([Environment]::NewLine)[0])" -ForegroundColor Red }
    } catch {}
    Write-Warn2 "Rolling back to the previous build."
    try { Stop-CaseBookAppPool -Name $AppPoolName }   # REV-72
    catch { Write-Warn2 $_.Exception.Message }
    Restore-PreviousBuild "the new build didn't start"
    # BUG-183: if the database records migrations the previous build doesn't know (the new build's, or an earlier failed
    # upgrade's), it would run against a schema (and records) it doesn't know: from v1.5.2 on, row hashes and seals are
    # in formats older builds read as tampered. The pool stays stopped until the backup is restored.
    Complete-Rollback "the new build didn't start" "Review the event-log error above and docs/UPGRADE.md."
}

# Record the deployed version so the next upgrade can show current -> target, and (PROD-50) what it was upgraded from,
# when and by whom, which Administration > Updates shows.
if ($targetVersion) {
    $verLines = @("Version: $targetVersion")
    if ($currentVersion -and $currentVersion -ne '(unknown)' -and $currentVersion -ne $targetVersion) { $verLines += "Previous: $currentVersion" }
    $verLines += "Upgraded: $(Get-CaseBookStamp -Format 'yyyy-MM-dd HH:mm zzz')"
    $verLines += "By: $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
    Set-Content -Path (Join-Path $SitePath 'VERSION.txt') -Value $verLines -Encoding utf8
}

# PROD-50: keep this release's deploy scripts beside the site (admin-only), so the next upgrade is -Version vX.Y.Z.
try {
    $newDeploy = if ($BundleZip) { Get-ChildItem -Path $staging -Recurse -Directory -Filter 'deploy' | Select-Object -First 1 -ExpandProperty FullName } else { $deployDir }
    if (-not $newDeploy) { $newDeploy = $deployDir }
    $kept = Publish-CaseBookDeployScripts -SourceDeployDir $newDeploy -SitePath $SitePath -SiteName $SiteName
    if ($kept) { Write-Info "Deploy scripts kept in $kept (next time: & '$kept\Upgrade-CaseBook.ps1' -Version <vX.Y.Z>)" }
    Update-CaseBookTaskPaths -KeptDir $kept -SitePath $SitePath
} catch { Write-Warn2 "Couldn't keep a copy of the deploy scripts beside the site: $($_.Exception.Message)" }

Write-Step "Upgrade complete."
Write-Host @"

The app responded ($lastStatus) -- it started and applied any pending migrations.

Verify:
  1. Sign in and open Administration (as an App Admin).
  2. Integrity -> "Verify now" should report the chain VALID.
  3. Open a case and generate a report to confirm the stores.

Backups for rollback are under:
  $BackupRoot
  (config + site-rollback\; the DB backup is in the SQL instance's default backup directory)
"@ -ForegroundColor Green

# Succeeded: say so. Otherwise the process exits with the last robocopy's code (3 when it copied files), which a
# scheduled task or pipeline reads as a failure.
exit 0
