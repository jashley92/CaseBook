using System.Text.Json;
using System.Text.RegularExpressions;
using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// The upgrade fails safe: every failure after the pool stops rolls back, the previous build starts again only on a
/// database whose migrations it knows, the pre-upgrade backup is read back, and the scripts that manage IIS refuse
/// PowerShell 7 before they change anything.
/// </summary>
public partial class DeployScriptTests
{
    private static string ReadDeploy(params string[] parts) =>
        File.ReadAllText(Path.Combine([DeployDir, .. parts])).Replace("\r\n", "\n", StringComparison.Ordinal);

    [GeneratedRegex(@"^\d{14}_", RegexOptions.None, 1000)]
    private static partial Regex MigrationFile();

    [Fact]
    public void Whatever_fails_between_stopping_the_pool_and_starting_it_rolls_back_and_every_rollback_asks_whether_the_old_build_fits()
    {
        // An IIS setting that won't take, a pool that won't start: each throws under $ErrorActionPreference = 'Stop', and
        // used to leave the site down and half deployed.
        var script = ReadDeploy("Upgrade-CaseBook.ps1");
        int At(string s, int from = 0)
        {
            var i = script.IndexOf(s, from, StringComparison.Ordinal);
            i.Should().BeGreaterThan(-1, "the script has '{0}'", s);
            return i;
        }
        var open = At("$deployStep = 'the copy'\ntry {");
        var close = At("    Start-WebAppPool -Name $AppPoolName\n} catch {", open);
        foreach (var step in new[] { "& robocopy $appSrc $SitePath", "recycling.periodicRestart.time", "processModel.maxProcesses -Value 1" })
            At(step, open).Should().BeLessThan(close, "{0} is inside the rollback's try", step);
        var handler = script[close..At("\n}\n", close)];
        handler.Should().Contain("Restore-PreviousBuild $failure").And.Contain("Complete-Rollback $failure");

        // Both rollbacks decide by what the previous build knows, not by what this run saw before deploying.
        script.Should().Contain("Complete-Rollback \"the new build didn't start\"");
        script.Should().Contain("Get-CaseBookBuildMigrations $rollbackDir").And.Contain("Get-CaseBookRollbackDecision -Applied $now -Known $rollbackKnows");
        script.Should().NotContain("$appliedBeforeDeploy -notcontains", "a re-run's snapshot already has the first run's migrations");
        script.Should().Contain("-PoolWasRunning $poolWasRunning");
        At("$poolWasRunning = (Get-WebAppPoolState").Should().BeLessThan(At("Stop-CaseBookAppPool -Name $AppPoolName\n"),
            "the pool's state is read before this run stops it");

        // The backup is read back before anything is deployed.
        At("RESTORE VERIFYONLY FROM DISK").Should().BeGreaterThan(At("BACKUP DATABASE [$DbName]")).And.BeLessThan(open);
        script.Should().Contain("if ((Get-CaseBookVerifyFailureKind $_.Exception) -ne 'permission') {");
    }

    [Fact]
    public void The_scripts_that_manage_IIS_refuse_PowerShell_7_before_they_change_anything()
    {
        foreach (var name in new[] { "Install-CaseBook.ps1", "Upgrade-CaseBook.ps1" })
        {
            var text = ReadDeploy(name);
            var script = text[text.IndexOf("\n#>", StringComparison.Ordinal)..];   // the code, after the help
            var assert = script.IndexOf($"Assert-CaseBookWindowsPowerShell '{name}'", StringComparison.Ordinal);
            assert.Should().BeGreaterThan(-1, "{0} refuses PowerShell 7", name);
            foreach (var later in new[] { "Import-Module WebAdministration", "Get-Credential", "Invoke-WebRequest", "IIS:\\", "Write-Step \"" })
            {
                var at = script.IndexOf(later, StringComparison.Ordinal);
                if (at >= 0) at.Should().BeGreaterThan(assert, "{0} refuses before {1}", name, later);
            }
        }
        // Verify-Install's smoke test reads IIS; its readiness checks (-ConfigFile, on the SQL host too) run anywhere.
        var verify = ReadDeploy("Verify-Install.ps1");
        verify.IndexOf("Get-CaseBookEditionRefusal 'Verify-Install.ps1 -Url'", StringComparison.Ordinal).Should()
            .BeLessThan(verify.IndexOf("Get-WebAppPoolState -Name $pool", StringComparison.Ordinal));
    }

    [Fact]
    public void A_script_that_manages_IIS_says_how_to_run_it_when_started_in_PowerShell_7()
    {
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookIis.ps1')
            ConvertTo-Json -Compress -InputObject ([ordered]@{
                core = Get-CaseBookEditionRefusal 'Upgrade-CaseBook.ps1' -Edition 'Core'
                desktop = Get-CaseBookEditionRefusal 'Upgrade-CaseBook.ps1' -Edition 'Desktop'
            })
            """);
        r.GetProperty("core").GetString().Should().StartWith("Upgrade-CaseBook.ps1 runs in Windows PowerShell 5.1, not PowerShell 7")
            .And.Contain("Nothing has been changed").And.Contain("powershell.exe");
        r.GetProperty("desktop").ValueKind.Should().Be(JsonValueKind.Null);
    }

    [Fact]
    public void A_failed_upgrade_starts_the_previous_build_only_on_a_database_it_knows()
    {
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookUpgrade.ps1')
            $old = @('20260101000000_Initial', '20260201000000_Next')
            $new = '20260301000000_Later'
            $d = { param($a, $k, $b, $he, $ke, [hashtable] $more = @{}) Get-CaseBookRollbackDecision -Applied $a -Known $k -AppliedBefore $b -HistoryError $he -KnownError $ke @more }
            $cases = [ordered]@{
                same       = & $d $old $old $old
                empty      = & $d @() $old @()
                older      = & $d @('20260101000000_Initial') $old @('20260101000000_Initial')
                migrated   = & $d ($old + $new) $old $old
                rerun      = & $d ($old + $new) $old ($old + $new)
                rerunCopy  = & $d ($old + $new) $old ($old + $new) $null $null @{ NewBuildRan = $false }
                noHistory  = & $d @() $old $old 'Login failed'
                noBuild    = & $d ($old + $new) @() $old $null 'IncidentManager.Migrations.SqlServer.dll isn''t there.'
                noBefore   = & $d ($old + $new) $old @() $null $null @{ BeforeError = 'timeout' }
                copyNoHist = & $d @() $old $old 'Login failed' $null @{ NewBuildRan = $false }
                copyBlind  = & $d @() $old @() 'Login failed' $null @{ NewBuildRan = $false; BeforeError = 'Login failed'; PoolWasRunning = $true }
                copyNoBld  = & $d $old @() $old $null 'no dll' @{ NewBuildRan = $false; PoolWasRunning = $true }
                rerunNoBld = & $d ($old + $new) @() ($old + $new) $null 'no dll' @{ NewBuildRan = $false }
                rerunBlind = & $d @() $old @() 'Login failed' $null @{ NewBuildRan = $false; BeforeError = 'Login failed' }
                dbaCopy    = & $d ($old + $new) $old ($old + $new) $null $null @{ DbaApplies = $true; NewBuildRan = $false }
                dbaWarmup  = & $d ($old + $new) $old ($old + $new) $null $null @{ DbaApplies = $true }
                dbaNew     = & $d ($old + $new) $old $old $null $null @{ DbaApplies = $true }
                dbaNoBld   = & $d ($old + $new) @() ($old + $new) $null 'no dll' @{ NewBuildRan = $false; DbaApplies = $true }
            }
            ConvertTo-Json -Depth 4 -Compress -InputObject $cases
            """);
        (bool Safe, string Verdict, string[] Unknown, bool EarlierRun, string? Message) Case(string name)
        {
            var c = r.GetProperty(name);
            var unknown = c.GetProperty("Unknown");
            return (c.GetProperty("Safe").GetBoolean(), c.GetProperty("Verdict").GetString()!,
                unknown.ValueKind == JsonValueKind.Array ? unknown.EnumerateArray().Select(x => x.GetString()!).ToArray() : [unknown.GetString()!],
                c.GetProperty("EarlierRun").GetBoolean(), c.GetProperty("Message").GetString());
        }
        Case("same").Safe.Should().BeTrue();
        Case("empty").Safe.Should().BeTrue("a database with no history has nothing the previous build doesn't know");
        Case("older").Safe.Should().BeTrue();

        var migrated = Case("migrated");
        (migrated.Safe, migrated.Verdict, migrated.EarlierRun).Should().Be((false, "unknown", false));
        migrated.Unknown.Should().Equal("20260301000000_Later");
        migrated.Message.Should().Contain("STOPPED").And.Contain("20260301000000_Later").And.Contain("restore the pre-upgrade database backup");

        // Re-run without restoring: this run's snapshot of the history already had the new migration, which used to read
        // as "nothing new" and start the previous build on a schema it doesn't know.
        var rerun = Case("rerun");
        (rerun.Safe, rerun.EarlierRun).Should().Be((false, true));
        rerun.Message.Should().Contain("earlier upgrade").And.Contain("this run's pre-upgrade backup has them too").And.Contain("-preupgrade-");

        var noHistory = Case("noHistory");
        (noHistory.Safe, noHistory.Verdict).Should().Be((false, "history-unreadable"));
        noHistory.Message.Should().Contain("STOPPED").And.Contain("Login failed").And.Contain("20260201000000_Next", "the previous build's newest, to compare with");

        var noBuild = Case("noBuild");
        (noBuild.Safe, noBuild.Verdict).Should().Be((false, "build-unreadable"));
        noBuild.Message.Should().Contain("STOPPED").And.Contain("isn't there").And.Contain("20260301000000_Later", "the database's newest, to compare with");

        // A re-run whose copy fails: the new build never ran, but the database still has the first run's migration.
        (Case("rerunCopy").Safe, Case("rerunCopy").EarlierRun).Should().Be((false, true));
        (Case("noBefore").Safe, Case("noBefore").Verdict).Should().Be((false, "before-unreadable"));

        // A failure before the pool was started: the database is as it was, so the history only has to be read once.
        Case("copyNoHist").Safe.Should().BeTrue("the history from before the run stands in");
        // DbaApplies: the preflight requires the DBA to have applied the new release's migrations already, and the previous
        // build was running on them until the pool stopped, so it starts again and the DBA's work isn't undone.
        foreach (var dba in new[] { "dbaCopy", "dbaWarmup" })
        {
            var c = Case(dba);
            (c.Safe, c.Verdict).Should().Be((true, "dba-ahead"), dba);
            r.GetProperty(dba).GetProperty("Note").GetString().Should().Contain("by the DBA").And.Contain("20260301000000_Later");
        }
        (Case("dbaNew").Safe, Case("dbaNew").Verdict).Should().Be((false, "unknown"), "one that wasn't there before this run is the new build's");

        // With nothing to compare, unchanged is enough only when the previous build was running on it when the run began
        // (or on DbaApplies, where only the DBA changes the schema).
        foreach (var blind in new[] { "copyBlind", "copyNoBld", "dbaNoBld" })
        {
            (Case(blind).Safe, Case(blind).Verdict).Should().Be((true, "unchanged"), blind);
            r.GetProperty(blind).GetProperty("Note").GetString().Should().StartWith("The new build never ran");
        }
        // A re-run without restoring, whose copy fails: the pool was already stopped by the first, migrated run, and the
        // before-deploy history has its migrations too, so "unchanged" proves nothing.
        foreach (var rerunBlind in new[] { "rerunNoBld", "rerunBlind" })
        {
            (Case(rerunBlind).Safe, Case(rerunBlind).Verdict).Should().Be((false, "unchanged-unproven"), rerunBlind);
            Case(rerunBlind).Message.Should().Contain("STOPPED").And.Contain("already stopped").And.Contain("-preupgrade-");
        }
        Case("rerunNoBld").Message.Should().Contain("20260301000000_Later", "the database's newest, to compare with");
    }

    [Fact]
    public void A_backup_that_cant_be_read_back_for_want_of_permission_only_warns_and_one_that_reads_back_wrong_stops_the_upgrade()
    {
        // Stand-ins for the exceptions Invoke-SqlNonQuery throws: a MethodInvocationException-like wrapper around a
        // SqlException-like one, with its Number and Errors.
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookUpgrade.ps1')
            $sql = { param($n, $m) [pscustomobject]@{ Message = $m; Number = $n; Errors = @([pscustomobject]@{ Number = $n }); InnerException = $null } }
            $wrap = { param($inner) [pscustomobject]@{ Message = 'Exception calling "ExecuteNonQuery"'; InnerException = $inner } }
            ConvertTo-Json -Compress -InputObject ([ordered]@{
                denied   = Get-CaseBookVerifyFailureKind (& $wrap (& $sql 262 "CREATE DATABASE permission denied in database 'master'."))
                byText   = Get-CaseBookVerifyFailureKind (& $wrap ([pscustomobject]@{ Message = 'CREATE DATABASE permission denied'; InnerException = $null }))
                terminated = Get-CaseBookVerifyFailureKind (& $wrap (& $sql 3013 'VERIFY DATABASE is terminating abnormally.'))
                checksum = Get-CaseBookVerifyFailureKind (& $wrap (& $sql 3189 'Damage to the backup set was detected.'))
                media    = Get-CaseBookVerifyFailureKind (& $wrap (& $sql 3241 'The media family on device is incorrectly formed.'))
                osDenied = Get-CaseBookVerifyFailureKind (& $wrap (& $sql 3201 'Cannot open backup device. Operating system error 5(Access is denied.).'))
                plain    = Get-CaseBookVerifyFailureKind ([Exception]::new('timeout'))
            })
            """);
        r.GetProperty("denied").GetString().Should().Be("permission");
        r.GetProperty("byText").GetString().Should().Be("permission");
        foreach (var hard in new[] { "terminated", "checksum", "media", "osDenied", "plain" })
            r.GetProperty(hard).GetString().Should().Be("failed", hard);
    }

    [Fact]
    public void A_build_that_ships_its_migration_list_is_read_from_the_list_first()
    {
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookUpgrade.ps1')
            $dir = Join-Path ([IO.Path]::GetTempPath()) ('casebook-build-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            try {
                # No DLL at all: the list alone answers. Blank lines and stray text are ignored.
                Set-Content -LiteralPath (Join-Path $dir 'migrations-sqlserver.txt') -Value @('20260201000000_Next', '', '20260101000000_Initial', 'not an id') -Encoding ascii
                $listed = @(Get-CaseBookBuildMigrations $dir)
                # An empty list falls back to the DLL, which isn't there.
                Set-Content -LiteralPath (Join-Path $dir 'migrations-sqlserver.txt') -Value '' -Encoding ascii
                $empty = try { Get-CaseBookBuildMigrations $dir; 'read' } catch { $_.Exception.Message }
            } finally { Remove-Item -LiteralPath $dir -Recurse -Force }
            ConvertTo-Json -Compress -InputObject ([ordered]@{ listed = $listed; empty = $empty })
            """);
        r.GetProperty("listed").EnumerateArray().Select(x => x.GetString()).Should().Equal("20260101000000_Initial", "20260201000000_Next");
        r.GetProperty("empty").GetString().Should().Contain("isn't there");
        File.ReadAllText(Path.Combine(RepoRoot(), "src", "IncidentManager.Web", "IncidentManager.Web.csproj")).Should()
            .Contain("$(PublishDir)migrations-sqlserver.txt", "the publish writes the list the upgrade reads from the build it replaces");
    }

    [Fact]
    public void The_upgrade_warns_while_people_are_using_CaseBook_and_asks_again()
    {
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookUpgrade.ps1')
            $now = [datetime]::new(2026, 12, 3, 9, 0, 0, [DateTimeKind]::Utc)
            $dir = Join-Path ([IO.Path]::GetTempPath()) ('casebook-activity-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            $file = Join-Path $dir 'activity.json'
            $w = { param($body) if ($null -eq $body) { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue } else { Set-Content -LiteralPath $file -Value $body -Encoding utf8 }
                   Get-CaseBookActivityWarning -File $file -NowUtc $now }
            try {
                $out = [ordered]@{
                    three   = & $w '{"atUtc":"2026-12-03T08:59:30+00:00","openPages":3}'
                    one     = & $w '{"atUtc":"2026-12-03T08:59:30+00:00","openPages":1}'
                    nobody  = & $w '{"atUtc":"2026-12-03T08:59:30+00:00","openPages":0}'
                    stale   = & $w '{"atUtc":"2026-12-03T08:50:00+00:00","openPages":3}'
                    broken  = & $w '{"atUtc":'
                    missing = & $w $null
                }
            } finally { Remove-Item -LiteralPath $dir -Recurse -Force }
            ConvertTo-Json -Compress -InputObject $out
            """);
        r.GetProperty("three").GetString().Should().Be("CaseBook is in use: 3 pages are open (unsaved work on them is lost).");
        r.GetProperty("one").GetString().Should().Contain("1 page is open");
        foreach (var quiet in new[] { "nobody", "stale", "broken", "missing" })
            r.GetProperty(quiet).ValueKind.Should().Be(JsonValueKind.Null, quiet);

        var script = ReadDeploy("Upgrade-CaseBook.ps1");
        script.Should().Contain("Get-CaseBookActivityWarning -File (Join-Path $activityRoot 'activity.json')")
            .And.Contain("People are using CaseBook. Proceed with backup + deploy anyway? (y/N)");
        script.IndexOf("Get-CaseBookActivityWarning -File", StringComparison.Ordinal).Should()
            .BeLessThan(script.IndexOf("BACKUP DATABASE [$DbName]", StringComparison.Ordinal), "it warns before anything is done");
        ReadDeploy("lib", "CaseBookBackup.ps1").Should().Contain("'/XF', 'activity.json'", "backups skip the heartbeat");
    }

    [Fact]
    public void The_upgrade_reads_the_migrations_a_build_knows_from_its_assembly()
    {
        // The real assembly (built with these tests) against the migration files: every id, and nothing else.
        var expected = Directory.EnumerateFiles(Path.Combine(RepoRoot(), "src", "IncidentManager.Migrations.SqlServer", "Migrations"), "*.cs")
            .Select(Path.GetFileNameWithoutExtension)
            .Where(n => MigrationFile().IsMatch(n!) && !n!.EndsWith(".Designer", StringComparison.Ordinal))
            .Order(StringComparer.Ordinal)
            .ToList();
        expected.Should().NotBeEmpty();
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookUpgrade.ps1')
            $bin = '__BIN__'
            $dir = Join-Path ([IO.Path]::GetTempPath()) ('casebook-build-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            try {
                # An id-like string that isn't an attribute's (no length byte before it) doesn't count.
                [IO.File]::WriteAllBytes((Join-Path $dir 'IncidentManager.Migrations.SqlServer.dll'), [Text.Encoding]::ASCII.GetBytes("MZ x20260101000000_Initial`0"))
                $none = try { Get-CaseBookBuildMigrations $dir; 'read' } catch { $_.Exception.Message }
                $missing = try { Get-CaseBookBuildMigrations (Join-Path $dir 'nowhere'); 'read' } catch { $_.Exception.Message }
            } finally { Remove-Item -LiteralPath $dir -Recurse -Force }
            ConvertTo-Json -Compress -InputObject ([ordered]@{ ids = @(Get-CaseBookBuildMigrations $bin); none = $none; missing = $missing })
            """.Replace("__BIN__", AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar).Replace("'", "''")));
        r.GetProperty("ids").EnumerateArray().Select(x => x.GetString()).Order(StringComparer.Ordinal).Should().Equal(expected);
        r.GetProperty("none").GetString().Should().Contain("names no migration");
        r.GetProperty("missing").GetString().Should().Contain("isn't there");
    }

    [Fact]
    public void The_upgrade_knows_a_DbaApplies_install_by_its_app_accounts_role_and_stops_until_the_DBA_has_applied_the_schema()
    {
        // Install-Database.ps1 -SchemaMode DbaApplies gives the app's account datareader/datawriter/EXECUTE, not db_owner.
        // The upgrade used to treat every install as AppMigrates: a rollback then stopped the pool over the DBA's schema.
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookUpgrade.ps1')
            $win = 'Server=SQL01;Database=CaseBook;Integrated Security=true'
            ConvertTo-Json -Depth 3 -Compress -InputObject ([ordered]@{
                gmsa     = Get-CaseBookAppLogin $win 'SpecificUser' 'CONTOSO\svc-casebook$' 'CaseBook'
                poolId   = Get-CaseBookAppLogin $win 'ApplicationPoolIdentity' '' 'CaseBook'
                system   = Get-CaseBookAppLogin $win 'LocalSystem' '' 'CaseBook'
                sqlAuth  = Get-CaseBookAppLogin 'Server=SQL01;Database=CaseBook;User ID=casebook_app;Password=x' 'SpecificUser' 'CONTOSO\svc' 'CaseBook'
                query    = Get-CaseBookAppOwnerQuery "CONTOSO\o'brien"
                owner    = Get-CaseBookSchemaMode -Owner 1 -Login 'CONTOSO\svc'
                reader   = Get-CaseBookSchemaMode -Owner 0 -Login 'CONTOSO\svc'
                unknown  = Get-CaseBookSchemaMode -Owner -1 -Login 'CONTOSO\svc'
                notAsked = Get-CaseBookSchemaMode -Owner $null
                given    = Get-CaseBookSchemaMode -Given 'DbaApplies' -Owner 1
                refused  = Get-CaseBookDbaSchemaRefusal 'DbaApplies' @('20260301000000_Later')
                current  = Get-CaseBookDbaSchemaRefusal 'DbaApplies' @()
                app      = Get-CaseBookDbaSchemaRefusal 'AppMigrates' @('20260301000000_Later')
            })
            """);
        r.GetProperty("gmsa").GetString().Should().Be(@"CONTOSO\svc-casebook$");
        r.GetProperty("poolId").GetString().Should().Be(@"IIS APPPOOL\CaseBook");
        r.GetProperty("system").ValueKind.Should().Be(JsonValueKind.Null, "a built-in account signs in as the computer");
        r.GetProperty("sqlAuth").GetString().Should().Be("casebook_app");
        r.GetProperty("query").GetString().Should().Contain(@"SUSER_SID(N'CONTOSO\o''brien')").And.Contain("IS_ROLEMEMBER('db_owner'");

        string Mode(string name) => r.GetProperty(name).GetProperty("Mode").GetString()!;
        Mode("owner").Should().Be("AppMigrates");
        Mode("reader").Should().Be("DbaApplies");
        Mode("unknown").Should().Be("AppMigrates", "the default, which never assumes the DBA's schema is there");
        r.GetProperty("unknown").GetProperty("Note").GetString().Should().Contain("-SchemaMode DbaApplies");
        Mode("notAsked").Should().Be("AppMigrates");
        Mode("given").Should().Be("DbaApplies", "-SchemaMode wins");
        r.GetProperty("refused").GetString().Should().Contain("DbaApplies").And.Contain(@"deploy\sql\casebook-schema-sqlserver.sql")
            .And.Contain("20260301000000_Later").And.Contain("Nothing has been changed");
        r.GetProperty("current").ValueKind.Should().Be(JsonValueKind.Null);
        r.GetProperty("app").ValueKind.Should().Be(JsonValueKind.Null);

        // In the script: the mode is read before the preflight, which refuses before anything changes, and the rollback uses it.
        var script = ReadDeploy("Upgrade-CaseBook.ps1");
        int At(string s) { var i = script.IndexOf(s, StringComparison.Ordinal); i.Should().BeGreaterThan(-1, s); return i; }
        new[] { At("$schema = Get-CaseBookSchemaMode"), At("if ($dbaRefusal) { throw $dbaRefusal }"), At("BACKUP DATABASE [$DbName]") }
            .Should().BeInAscendingOrder();
        script.Should().Contain("-DbaApplies $dbaApplies -NewBuildRan").And.NotContain("-DbaApplies $false");
    }
}
