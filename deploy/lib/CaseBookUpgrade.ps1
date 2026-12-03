# Upgrade helpers for Upgrade-CaseBook.ps1: whether a rollback may start the previous build again, and what a failed
# read-back of the pre-upgrade backup means. Pure functions (no IIS, no SQL), so DeployScriptTests runs them.
# --- Rolling back: may the previous build start against the database as it is now? --------------------------------

# The SQL Server migration ids a build knows: from the migrations-sqlserver.txt its publish wrote beside the DLLs (a build
# from before the list was shipped has none), else the string of each [Migration("<id>")] attribute in the build's
# IncidentManager.Migrations.SqlServer.dll. The assembly is read as bytes, not loaded: Windows PowerShell 5.1 runs on .NET Framework,
# which can't load a .NET 10 assembly. An attribute keeps its string in the assembly as UTF-8 after a byte giving its
# length, so an id counts only where that byte is its length. Throws when the folder has no such assembly, or it names
# no migration.
function Get-CaseBookBuildMigrations([string] $Folder) {
    $list = Join-Path $Folder 'migrations-sqlserver.txt'
    if (Test-Path -LiteralPath $list -PathType Leaf) {
        $listed = @(Get-Content -LiteralPath $list | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\d{14}_[A-Za-z0-9_]+$' })
        if ($listed.Count -gt 0) { return @($listed | Sort-Object -Unique) }
    }
    $dll = Join-Path $Folder 'IncidentManager.Migrations.SqlServer.dll'
    if (-not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw "$dll isn't there." }
    # Latin-1 maps each byte to the character of the same code, so a match's index is its offset in the file.
    $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($dll))
    $ids = @(foreach ($m in [regex]::Matches($text, '\d{14}_[A-Za-z0-9_]+')) {
        if ($m.Index -gt 0 -and [int]$text[$m.Index - 1] -eq $m.Length) { $m.Value }
    })
    if ($ids.Count -eq 0) { throw "$dll names no migration." }
    return @($ids | Sort-Object -Unique)
}

# Whether the previous build, its files put back after a failed upgrade, may be started against the database: when the
# database records no migration that build doesn't know, or only ones it already ran on before this upgrade (a DbaApplies
# database the DBA brought to the new release first). Started on a schema it doesn't know, it may fail, or write data the
# schema no longer means; not knowing either side is no answer, so the pool stays stopped then too, unless the new build
# never ran, when the database is as it was before the upgrade.
#   -Applied       : the database's migration ids now.
#   -Known         : the ids the previous build knows (Get-CaseBookBuildMigrations on its rollback snapshot).
#   -AppliedBefore : the ids the database had before this run deployed anything.
#   -HistoryError, -KnownError, -BeforeError : why the history now, the previous build's ids or the history before this
#                    run couldn't be read, when they couldn't.
#   -DbaApplies    : the DBA applied the schema ahead of the upgrade (deploy/sql/casebook-schema-sqlserver.sql). Upgrade-
#                    CaseBook.ps1 lets the app migrate, so it passes $false.
#   -NewBuildRan   : the new build may have started (false when the copy, the stale-file removal or the pool's settings
#                    failed, before the pool was started).
#   -PoolWasRunning: the app pool was started when this run began, so the previous build was running on the database.
# Returns Safe, Verdict ('ok', 'unchanged', 'unchanged-unproven', 'dba-ahead', 'history-unreadable', 'build-unreadable', 'before-unreadable',
# 'unknown'), Unknown (the ids the previous build doesn't know), EarlierRun (every one of them was there before this run:
# an earlier upgrade that failed applied them), Message (when it isn't safe: what's wrong and what to do, to follow
# "Upgrade failed (...).") and Note (when it is safe but something should be said first).
function Get-CaseBookRollbackDecision {
    param(
        [string[]] $Applied = @(),
        [string[]] $Known = @(),
        [string[]] $AppliedBefore = @(),
        [string] $HistoryError,
        [string] $KnownError,
        [string] $BeforeError,
        [bool] $DbaApplies,
        [bool] $NewBuildRan = $true,
        [bool] $PoolWasRunning
    )
    $app = @($Applied | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $knows = @($Known | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $before = @($AppliedBefore | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $result = { param($v, $safe, $unknown, $earlier, $msg, $note)
        [pscustomobject]@{ Safe = $safe; Verdict = $v; Unknown = @($unknown); EarlierRun = $earlier; Message = $msg; Note = $note } }
    $stopped = "The previous build's files are back, but the app pool is left STOPPED"
    $restore = "restore the pre-upgrade database backup (in SQL Server's default backup folder), then start the app pool"
    $list = { param($ids) "$($ids.Count) migration(s) the previous build doesn't know ($([string]::Join(', ', @($ids | Select-Object -First 3))))" }

    if (-not $NewBuildRan) {
        # Nothing of this run touched the database: what it holds now is what it held before, and the previous build
        # was running on it then, unless an earlier, failed upgrade had left it stopped.
        $state = if (-not $HistoryError) { $app } elseif (-not $BeforeError) { $before } else { $null }
        if ($null -eq $state -or $KnownError) {
            $why = (@($HistoryError, $KnownError, $BeforeError) | Where-Object { $_ } | Select-Object -Unique) -join '; '
            # Unchanged by this run proves the previous build fits only if it was running on this database when the run
            # began. A pool already stopped may be an earlier upgrade's that migrated and failed, whose
            # migrations this run's before-deploy history includes too. On DbaApplies the database only ever has what the
            # DBA applied, which the previous build ran on.
            if ($PoolWasRunning -or $DbaApplies) {
                return & $result 'unchanged' $true @() $false $null ("The new build never ran, so this run didn't change " +
                    "the database; the previous build is started again without comparing its migrations ($why).")
            }
            $hint = if ($state -and $state.Count) { " The database's newest migration is $($state | Sort-Object | Select-Object -Last 1)." } else { '' }
            return & $result 'unchanged-unproven' $false @() $false ("$stopped. The new build never ran, so this run didn't " +
                "change the database, but the app pool was already stopped when the upgrade began (an earlier upgrade that " +
                "failed may have migrated it) and the upgrade can't compare the database's migrations with the previous " +
                "build's ($why).$hint If an earlier upgrade applied migrations the previous release doesn't have, restore " +
                "the pre-upgrade backup that earlier upgrade took (<database>-preupgrade-<time>.bak, in SQL Server's default " +
                "backup folder), then start the app pool; if not, start the app pool.") $null
        }
        $unknown = @($state | Where-Object { $knows -notcontains $_ })
        if ($unknown.Count -eq 0) { return & $result 'ok' $true @() $false $null $null }
    } else {
        if ($HistoryError) {
            $hint = if ($knows.Count) {
                " The previous build's newest migration is $($knows | Sort-Object | Select-Object -Last 1): if the history has a " +
                "later one, $restore; if not, start the app pool."
            } else { " If it has migrations the previous release doesn't, $restore; if not, start the app pool." }
            return & $result 'history-unreadable' $false @() $false ("$stopped. The database's migration history couldn't be read " +
                "($HistoryError), so the upgrade can't tell whether the previous build can run against it. Once SQL Server " +
                "answers, look at dbo.__EFMigrationsHistory in the database.$hint") $null
        }
        if ($KnownError) {
            $hint = if ($app.Count) {
                " The database's newest migration is $($app | Sort-Object | Select-Object -Last 1): if the previous release " +
                "doesn't have it, $restore; if it does, start the app pool."
            } else { ' The database records no migration, so start the app pool.' }
            return & $result 'build-unreadable' $false @() $false ("$stopped. The migrations the previous build knows couldn't be " +
                "listed ($KnownError), so the upgrade can't tell whether it can run against the database.$hint") $null
        }
        $unknown = @($app | Where-Object { $knows -notcontains $_ })
        if ($unknown.Count -eq 0) { return & $result 'ok' $true @() $false $null $null }
        if ($BeforeError) {
            return & $result 'before-unreadable' $false $unknown $false ("$stopped`: the database has $(& $list $unknown), and " +
                "the history from before this run couldn't be read ($BeforeError), so the upgrade can't tell who applied them. " +
                "If they were there before the upgrade (a DBA applied them), start the app pool; if the new build applied " +
                "them, $restore.") $null
        }
        $new = @($unknown | Where-Object { $before -notcontains $_ })
        if ($new.Count -gt 0) {
            return & $result 'unknown' $false $new $false "$stopped`: the database has $(& $list $new). The new build applied them: $restore." $null
        }
    }
    # Every one was there before this run started.
    if ($DbaApplies) {
        # The DBA applied the new release's schema before the upgrade, as a DbaApplies upgrade requires, and the previous
        # build was running on it until the pool stopped. Restoring the backup would undo the DBA's work.
        return & $result 'dba-ahead' $true $unknown $true $null ("The database has $(& $list $unknown), applied before this " +
            "upgrade (by the DBA, for the new release). The previous build was running on them before the upgrade, so it's " +
            "started again; keep the database as it is for the next attempt.")
    }
    return & $result 'unknown' $false $unknown $true ("$stopped`: the database has $(& $list $unknown). An earlier upgrade " +
        "that failed applied them, so this run's pre-upgrade backup has them too: restore the pre-upgrade backup that earlier " +
        "upgrade took (<database>-preupgrade-<time>.bak, in SQL Server's default backup folder), then start the app pool.") $null
}

# What a failed RESTORE VERIFYONLY of the pre-upgrade backup means: 'permission' when the account may back up but not
# read a backup back (it needs CREATE DATABASE, error 262), so the backup was written WITH CHECKSUM but not checked;
# 'failed' for anything else (3013, 3189, 3241, a media or checksum error), when the backup can't be trusted. Takes the
# exception, and looks through its inner exceptions for SQL Server's error number.
function Get-CaseBookVerifyFailureKind($Exception) {
    $permissionNumbers = 262, 229, 230, 297, 300
    for ($e = $Exception; $e; $e = $e.InnerException) {
        $numbers = @()
        if ($e.PSObject.Properties['Errors'] -and $e.Errors) { $numbers += @($e.Errors | ForEach-Object { $_.Number }) }
        if ($e.PSObject.Properties['Number']) { $numbers += $e.Number }
        if (@($numbers | Where-Object { $permissionNumbers -contains [int]$_ }).Count) { return 'permission' }
        if ("$($e.Message)" -match 'permission denied|CREATE DATABASE permission|does not have permission') { return 'permission' }
        if (-not $e.PSObject.Properties['InnerException']) { break }
    }
    return 'failed'
}

# --- Before stopping the site: is anyone working? ----------------------------------------------------------------

# A sentence saying what an upgrade would end, from the activity.json the app writes into ReportOutput:RootPath every 30 s:
# the open pages, whose unsaved work is lost. $null when the file isn't there, can't be read, is older than -FreshSeconds
# (the app isn't running), or shows nobody.
function Get-CaseBookActivityWarning([string] $File, [datetime] $NowUtc, [int] $FreshSeconds = 120) {
    if (-not $File -or -not (Test-Path -LiteralPath $File -PathType Leaf)) { return $null }
    try { $a = Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return $null }
    if ($null -eq $a -or $null -eq $a.atUtc) { return $null }
    # A string on Windows PowerShell 5.1, a DateTime on PowerShell 7: the cast reads either (invariant culture, its offset).
    try { $at = ([datetime]$a.atUtc).ToUniversalTime() } catch { return $null }
    if ([math]::Abs(($NowUtc - $at).TotalSeconds) -gt $FreshSeconds) { return $null }
    $pages = [int]$a.openPages
    if ($pages -le 0) { return $null }
    return "CaseBook is in use: $pages page$(if ($pages -ne 1) { 's are' } else { ' is' }) open (unsaved work on them is lost)."
}

# The login the app signs in to SQL Server as: the connection string's User ID under SQL authentication, else the app
# pool's account (Windows authentication). $null when it can't be named (a built-in account signs in as the computer).
function Get-CaseBookAppLogin([string] $ConnectionString, [string] $IdentityType, [string] $UserName, [string] $PoolName) {
    try { $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder($ConnectionString) } catch { return $null }
    if (-not $b.IntegratedSecurity) { if ("$($b.UserID)".Trim()) { return "$($b.UserID)".Trim() } else { return $null } }
    switch ("$IdentityType") {
        'SpecificUser' { if ("$UserName".Trim()) { return "$UserName".Trim() } else { return $null } }
        { $_ -in 'LocalSystem', 'LocalService', 'NetworkService' } { return $null }
        default { if ("$PoolName".Trim()) { return "IIS APPPOOL\$("$PoolName".Trim())" } else { return $null } }
    }
}

# The SQL that says whether $Login may change the schema in the current database: 1 when it's db_owner there (or
# sysadmin), 0 when it's a user of the database without it, -1 when it isn't a user there by name (a group's member,
# say), so its rights can't be read this way.
function Get-CaseBookAppOwnerQuery([string] $Login) {
    $l = "$Login".Replace("'", "''")
    return ("DECLARE @sid varbinary(85) = SUSER_SID(N'$l'); " +
            "IF @sid IS NOT NULL AND IS_SRVROLEMEMBER('sysadmin', N'$l') = 1 SELECT 1; " +
            "ELSE IF @sid IS NULL OR NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = @sid) SELECT -1; " +
            "ELSE SELECT CASE WHEN IS_ROLEMEMBER('db_owner', (SELECT name FROM sys.database_principals WHERE sid = @sid)) = 1 THEN 1 ELSE 0 END;")
}

# Whether the app applies the schema itself (AppMigrates: Install-Database.ps1 made its account db_owner) or a DBA
# does (DbaApplies: only datareader/datawriter/EXECUTE, and deploy\sql\casebook-schema-sqlserver.sql run by hand).
# -Given (the upgrade's -SchemaMode) wins; else the app account's role (-Owner: 1, 0, -1 from Get-CaseBookAppOwnerQuery,
# or $null when it couldn't be asked). Unknown is taken as AppMigrates, the default: the upgrade then doesn't insist on
# the schema being applied first, and a rollback over migrations the previous build lacks leaves the pool stopped.
function Get-CaseBookSchemaMode([string] $Given, $Owner, [string] $Login) {
    if ($Given) { return [pscustomobject]@{ Mode = $Given; Detected = $false; Note = "Schema mode: $Given (-SchemaMode)." } }
    $who = if ($Login) { $Login } else { "the app's account" }
    if ("$Owner" -eq '1') { return [pscustomobject]@{ Mode = 'AppMigrates'; Detected = $true; Note = "Schema mode: AppMigrates ($who is db_owner, so the app applies the migrations)." } }
    if ("$Owner" -eq '0') { return [pscustomobject]@{ Mode = 'DbaApplies'; Detected = $true; Note = "Schema mode: DbaApplies ($who isn't db_owner, so a DBA applies the schema)." } }
    return [pscustomobject]@{ Mode = 'AppMigrates'; Detected = $false
        Note = "Schema mode: taken as AppMigrates; $who's database role couldn't be read. If a DBA applies the schema here, run again with -SchemaMode DbaApplies." }
}

# Why a DbaApplies upgrade can't go ahead, or $null when it can: the app's account can't change the schema, so every
# migration of the new release must be in the database before its build starts, or it fails at start.
function Get-CaseBookDbaSchemaRefusal([string] $Mode, [string[]] $Pending = @()) {
    $p = @($Pending | Where-Object { "$_".Trim() })
    if ($Mode -ne 'DbaApplies' -or $p.Count -eq 0) { return $null }
    return ("This is a DbaApplies install (the app's account can't change the schema), and $($p.Count) migration(s) of the " +
            "new release aren't in the database yet ($([string]::Join(', ', @($p | Select-Object -First 3)))). The new build " +
            "would fail to start. Nothing has been changed. Have a DBA run the new release's deploy\sql\casebook-schema-sqlserver.sql " +
            "(sqlcmd -I; it's idempotent), then run the upgrade again. If the app does apply its migrations here, run with -SchemaMode AppMigrates.")
}
