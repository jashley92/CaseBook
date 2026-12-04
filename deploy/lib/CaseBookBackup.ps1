# Shared helpers for the backup and restore-drill scripts (Backup-CaseBook.ps1, Update-CaseBookBackupStatus.ps1,
# Test-CaseBookRestore.ps1). Dot-source this file after lib\CaseBookSql.ps1.
# ASCII only: Windows PowerShell 5.1 misreads non-ASCII in BOM-less files.

# The site's settings as the app reads them: appsettings.json, then appsettings.Production.json over it.
function Read-CaseBookSite {
    param([Parameter(Mandatory)] [string] $SitePath)
    $site = (Resolve-Path $SitePath).Path
    $prod = Join-Path $site 'appsettings.Production.json'
    if (-not (Test-Path $prod)) { throw "appsettings.Production.json isn't in $site. Give -SitePath, the CaseBook site folder." }
    $base = Join-Path $site 'appsettings.json'
    $layers = @()
    if (Test-Path $base) { $layers += (Get-Content $base -Raw -Encoding UTF8 | ConvertFrom-Json) }
    $layers += (Get-Content $prod -Raw -Encoding UTF8 | ConvertFrom-Json)
    return [pscustomobject]@{ Folder = $site; Layers = $layers }
}

# One setting by its path ('Integrity:SigningKeyPath'): the last layer that sets it wins, as in the app.
function Get-CaseBookSetting {
    param([Parameter(Mandatory)] $Site, [Parameter(Mandatory)] [string] $Path)
    $found = $null
    foreach ($layer in $Site.Layers) {
        $node = $layer
        foreach ($part in $Path.Split(':')) {
            if ($null -eq $node -or $node -isnot [System.Management.Automation.PSCustomObject] -or -not $node.PSObject.Properties[$part]) { $node = $null; break }
            $node = $node.$part
        }
        if ($null -ne $node -and "$node" -ne '') { $found = $node }
    }
    return $found
}

# A path setting resolved as the app resolves it (against the site folder), or $null when it isn't set.
function Get-CaseBookPath {
    param([Parameter(Mandatory)] $Site, [Parameter(Mandatory)] [string] $Path, [string] $Default)
    $p = Get-CaseBookSetting $Site $Path
    if (-not $p) { $p = $Default }
    if (-not $p) { return $null }
    if ([System.IO.Path]::IsPathRooted($p)) { return [System.IO.Path]::GetFullPath($p) }
    return [System.IO.Path]::GetFullPath((Join-Path $Site.Folder $p))
}

# The SQL Server instance and database the site's connection string names.
function Get-CaseBookDatabase {
    param([Parameter(Mandatory)] $Site)
    $provider = Get-CaseBookSetting $Site 'Database:Provider'
    if ("$provider" -ne 'SqlServer') { throw "The site's database isn't SQL Server (Database:Provider is '$provider'); these scripts back up SQL Server." }
    $cs = Get-CaseBookSetting $Site 'ConnectionStrings:Default'
    if (-not $cs) { throw 'The site has no ConnectionStrings:Default.' }
    $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder $cs
    return [pscustomobject]@{ Instance = $b.DataSource; Name = $b.InitialCatalog }
}

# The folders a backup set holds besides the database (OPERATIONS.md section 1, Administration > Diagnostics > Backup set).
# Label is the folder's name inside a backup set. Evidence is listed apart: it's large and only ever grows, so it's kept
# in one mirror the sets share.
function Get-CaseBookBackupFolders {
    param([Parameter(Mandatory)] $Site)
    $signing = Get-CaseBookPath $Site 'Integrity:SigningKeyPath' 'App_Data/keys/seal-signing.pem'
    $keys = Split-Path -Parent $signing
    $list = @(
        [pscustomobject]@{ Label = 'keys';             Key = 'Integrity:SigningKeyPath (its folder)'; Path = $keys }
        [pscustomobject]@{ Label = 'dp-keys';          Key = 'DataProtection:KeyPath';   Path = (Get-CaseBookPath $Site 'DataProtection:KeyPath') }
        [pscustomobject]@{ Label = 'seals';            Key = 'Integrity:ExportPath';     Path = (Get-CaseBookPath $Site 'Integrity:ExportPath' 'seals') }
        [pscustomobject]@{ Label = 'report-output';    Key = 'ReportOutput:RootPath';    Path = (Get-CaseBookPath $Site 'ReportOutput:RootPath') }
        [pscustomobject]@{ Label = 'branding';         Key = 'ReportBranding:RootPath';  Path = (Get-CaseBookPath $Site 'ReportBranding:RootPath') }
        [pscustomobject]@{ Label = 'report-templates'; Key = 'ReportTemplates:RootPath'; Path = (Get-CaseBookPath $Site 'ReportTemplates:RootPath') }
    )
    # Key files set outside the keys folder go too (the chain key's, the retired keys', the evidence key's envelope).
    foreach ($k in @(
        @{ Label = 'chain-retired';  Key = 'Integrity:ChainKey:RetiredWrappedKeysPath'; Path = (Get-CaseBookPath $Site 'Integrity:ChainKey:RetiredWrappedKeysPath') }
        @{ Label = 'retired-seal-keys'; Key = 'Integrity:RetiredPublicKeysPath'; Path = (Get-CaseBookPath $Site 'Integrity:RetiredPublicKeysPath') })) {
        if ($k.Path -and -not $k.Path.StartsWith($keys, [StringComparison]::OrdinalIgnoreCase)) { $list += [pscustomobject]$k }
    }
    # Single key files (File = $true: Backup-CaseBook.ps1 copies the file, into files\<Label>). The upgrade moves the
    # chain key to <DataRoot>\keys while SigningKeyPath stays in the site folder (certificate-store or CyberArk seal key),
    # and the set used to leave it out: after a rebuild every HMAC-keyed audit entry could no longer be checked.
    $inKeys = $keys.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    foreach ($k in @(
        @{ Label = 'chain-key';    Key = 'Integrity:ChainKey:WrappedKeyPath';    Path = (Get-CaseBookPath $Site 'Integrity:ChainKey:WrappedKeyPath'); File = $true }
        @{ Label = 'evidence-key'; Key = 'Storage:Encryption:EnvelopePath';      Path = (Get-CaseBookPath $Site 'Storage:Encryption:EnvelopePath'); File = $true })) {
        if ($k.Path -and -not $k.Path.StartsWith($inKeys, [StringComparison]::OrdinalIgnoreCase)) { $list += [pscustomobject]$k }
    }
    return @($list | Where-Object { $_.Path })
}

function Get-CaseBookEvidenceFolder {
    param([Parameter(Mandatory)] $Site)
    return Get-CaseBookPath $Site 'EvidenceStore:RootPath' 'App_Data/evidence-store'
}

# Merges values into the status file the app reads (BackupStatus:FilePath), keeping what's there; written to a temporary
# file and moved over, so the app never reads half a file.
function Set-CaseBookBackupStatus {
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [hashtable] $Values)
    $status = [pscustomobject]@{}
    if (Test-Path $Path) {
        try { $status = Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $status = [pscustomobject]@{} }
    }
    foreach ($k in $Values.Keys) { $status | Add-Member -NotePropertyName $k -NotePropertyValue $Values[$k] -Force }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = "$Path.tmp"
    $status | ConvertTo-Json -Depth 5 | Set-Content -Path $tmp -Encoding UTF8
    Move-Item -Path $tmp -Destination $Path -Force
}

# BUG-600: in the invariant culture (lib\CaseBookStamp.ps1), whatever the server's calendar.
function Get-UtcStamp([datetime] $When = [datetime]::Now) { return Get-CaseBookStamp -Format 'yyyy-MM-ddTHH:mm:ssZ' -Utc -When $When }

# A query's rows, with parameters, no time limit (backups and restores take as long as they take).
function Invoke-CaseBookSqlQuery {
    param(
        [Parameter(Mandatory)] [System.Data.SqlClient.SqlConnection] $Connection,
        [Parameter(Mandatory)] [string] $Sql,
        [hashtable] $Parameters = @{}
    )
    $cmd = $Connection.CreateCommand()
    $cmd.CommandText = $Sql
    $cmd.CommandTimeout = 0
    foreach ($k in $Parameters.Keys) { [void]$cmd.Parameters.AddWithValue($k, $Parameters[$k]) }
    $reader = $cmd.ExecuteReader()
    $rows = @()
    try {
        do {
            while ($reader.Read()) {
                $row = [ordered]@{}
                for ($i = 0; $i -lt $reader.FieldCount; $i++) {
                    $v = $reader.GetValue($i)
                    $row[$reader.GetName($i)] = if ($v -is [System.DBNull]) { $null } else { $v }
                }
                $rows += [pscustomobject]$row
            }
        } while ($reader.NextResult())
    } finally { $reader.Close() }
    return ,$rows
}

# A SQL Server identifier, bracketed and with any closing bracket doubled.
function Get-SqlName([string] $Name) { return '[' + $Name.Replace(']', ']]') + ']' }

# Why the restore drill may not use $Scratch as its scratch database, or $null when it may. The drill drops and
# replaces its scratch database, so the live database's name is refused on any instance: an instance can be named many
# ways ('.', localhost, its FQDN, an alias), so comparing instance names can't prove two are different servers. Compared
# as SQL Server compares names under the usual case-insensitive collation.
function Get-CaseBookScratchRefusal([string] $Scratch, [string] $LiveName) {
    if (-not "$Scratch".Trim()) { return "-ScratchDatabase is empty. Give the drill a database name of its own, or leave it out." }
    if ("$Scratch".Trim() -ieq "$LiveName".Trim()) {
        return ("The scratch database can't be named '$Scratch': that's the live database's name ($LiveName), and the drill " +
                "drops and replaces its scratch database. Nothing has been changed. Give -ScratchDatabase another name, or " +
                "leave it out to use CaseBook_RestoreDrill.")
    }
    return $null
}

# The restore drill marks the scratch database it restores with a database-level extended property, and replaces an
# existing database of that name only when it carries the mark: a name given by hand can be another install's live
# database on a shared instance, and a drill's restore is then the only proof the database is a drill's.
function Get-CaseBookDrillMarkerName { return 'CaseBookRestoreDrill' }

# The SQL that marks $Database as a drill's scratch database.
function Get-CaseBookDrillMarkerSql([string] $Database) {
    return "EXEC $(Get-SqlName $Database).sys.sp_addextendedproperty @name = N'$(Get-CaseBookDrillMarkerName)', @value = N'1';"
}

# The SQL that counts the mark on $Database (0 or 1).
function Get-CaseBookDrillMarkerQuery([string] $Database) {
    return "SELECT COUNT(*) FROM $(Get-SqlName $Database).sys.extended_properties WHERE class = 0 AND name = N'$(Get-CaseBookDrillMarkerName)'"
}

# Why the drill may not drop the existing database $Scratch, or $null when it carries the drill's mark.
function Get-CaseBookScratchDropRefusal([string] $Scratch, [string] $SqlInstance, [bool] $Marked) {
    if ($Marked) { return $null }
    return ("$SqlInstance already has a database named $Scratch, and it isn't one a restore drill made (it lacks the " +
            "$(Get-CaseBookDrillMarkerName) mark), so the drill won't drop it: it may be another install's database. Nothing " +
            "has been changed. Give -ScratchDatabase a name no database has, or leave it out to use CaseBook_RestoreDrill. " +
            "If it's a scratch database left by a drill from before the mark, drop it yourself once you've checked.")
}

# Copies a folder with robocopy; returns its file count and bytes. Robocopy's exit codes 0-7 are success.
function Copy-CaseBookFolder {
    param([Parameter(Mandatory)] [string] $From, [Parameter(Mandatory)] [string] $To, [string[]] $ExcludeDirs = @())
    New-Item -ItemType Directory -Force -Path $To | Out-Null
    # activity.json is the app's heartbeat for Upgrade-CaseBook.ps1 (ActivityFileHostedService), not data.
    $rcArgs = @($From, $To, '/E', '/COPY:DAT', '/DCOPY:T', '/R:2', '/W:5', '/NP', '/NFL', '/NDL', '/NJH', '/NJS', '/XF', 'activity.json')
    if ($ExcludeDirs.Count) { $rcArgs += "/XD"; $rcArgs += $ExcludeDirs }
    & robocopy @rcArgs | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copying $From to $To failed (robocopy exit $LASTEXITCODE)." }
    $files = @(Get-ChildItem -Path $To -Recurse -File -Force -ErrorAction SilentlyContinue)
    return [pscustomobject]@{ Files = $files.Count; Bytes = [long](($files | Measure-Object -Property Length -Sum).Sum) }
}

# Registers (or replaces) a Windows scheduled task that runs a deploy script as the account given.
function Register-CaseBookTask {
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [string] $Script,
        [Parameter(Mandatory)] [string] $Arguments,
        [Parameter(Mandatory)] $Trigger,
        [string] $Account = 'SYSTEM',
        # The site, to find the copy of the deploy scripts kept beside it (<site>-deploy), which upgrades keep current.
        [string] $SitePath
    )
    if ($SitePath) {
        $site = $SitePath.TrimEnd([char]92)
        $kept = Join-Path (Join-Path (Split-Path -Parent $site) "$(Split-Path -Leaf $site)-deploy") (Split-Path -Leaf $Script)
        if (Test-Path $kept) { $Script = $kept }
        else { Write-Warning "There's no $kept, so the task runs $Script. Move or delete this folder and the task fails: install or upgrade (which keeps the deploy scripts beside the site), then run -Register again." }
    }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Script`" $Arguments"
    $principal = if ($Account -eq 'SYSTEM') {
        New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    } else {
        # A group managed service account (DOMAIN\name$) needs no password; another account is asked for one.
        New-ScheduledTaskPrincipal -UserId $Account -LogonType Password -RunLevel Highest
    }
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 12) -MultipleInstances IgnoreNew
    $task = New-ScheduledTask -Action $action -Principal $principal -Trigger $Trigger -Settings $settings `
        -Description "CaseBook: $Name (see OPERATIONS.md section 1)"
    if ($Account -ne 'SYSTEM' -and -not $Account.EndsWith('$')) {
        $cred = Get-Credential -UserName $Account -Message "Password for $Account, to run the scheduled task"
        Register-ScheduledTask -TaskName "CaseBook $Name" -InputObject $task -User $Account -Password $cred.GetNetworkCredential().Password -Force | Out-Null
    } else {
        Register-ScheduledTask -TaskName "CaseBook $Name" -InputObject $task -Force | Out-Null
    }
    Write-Host "Registered the scheduled task 'CaseBook $Name', running $Script as $Account." -ForegroundColor Green
}
