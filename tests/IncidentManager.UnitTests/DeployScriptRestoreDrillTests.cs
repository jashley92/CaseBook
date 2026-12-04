using System.Text.Json;
using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// The restore drill drops and replaces its scratch database, so it never takes the live database's name and only ever
/// drops a database an earlier drill restored; and it asks the installed build whether it can run on the restored copy.
/// </summary>
public partial class DeployScriptTests
{
    [Fact]
    public void The_restore_drill_never_takes_the_live_databases_name_whatever_the_instance_is_called()
    {
        // The drill drops its scratch database first. '.' (or localhost, or the FQDN) is the live instance by another name,
        // so comparing instance names as text let -ScratchDatabase <live name> through to DROP DATABASE.
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookBackup.ps1')
            ConvertTo-Json -Compress -InputObject ([ordered]@{
                same      = Get-CaseBookScratchRefusal 'CaseBook' 'CaseBook'
                otherCase = Get-CaseBookScratchRefusal 'casebook ' 'CaseBook'
                otherName = Get-CaseBookScratchRefusal 'CaseBook_RestoreDrill' 'CaseBook'
                blank     = Get-CaseBookScratchRefusal ' ' 'CaseBook'
            })
            """);
        r.GetProperty("same").GetString().Should().StartWith("The scratch database can't be named").And.Contain("Nothing has been changed");
        r.GetProperty("otherCase").GetString().Should().StartWith("The scratch database can't be named");
        r.GetProperty("otherName").ValueKind.Should().Be(JsonValueKind.Null);
        r.GetProperty("blank").GetString().Should().Contain("-ScratchDatabase is empty");
        ReadDeploy("Test-CaseBookRestore.ps1").Should().NotContain("$SqlInstance -eq $live.Instance", "the instance's name proves nothing");
    }

    [Fact]
    public void The_drill_drops_only_a_scratch_database_a_drill_restored_and_marks_each_one_it_restores()
    {
        // On a shared instance -ScratchDatabase CaseBook_Site2 could name another install's live database, which the drill
        // used to drop as "left by an earlier drill".
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookBackup.ps1')
            ConvertTo-Json -Compress -InputObject ([ordered]@{
                marked   = Get-CaseBookScratchDropRefusal -Scratch 'CaseBook_Site2' -SqlInstance 'SQLHOST01' -Marked $true
                unmarked = Get-CaseBookScratchDropRefusal -Scratch 'CaseBook_Site2' -SqlInstance 'SQLHOST01' -Marked $false
                mark     = Get-CaseBookDrillMarkerSql 'CaseBook]Drill'
                query    = Get-CaseBookDrillMarkerQuery 'CaseBook]Drill'
            })
            """);
        r.GetProperty("marked").ValueKind.Should().Be(JsonValueKind.Null);
        r.GetProperty("unmarked").GetString().Should().Contain("SQLHOST01 already has a database named CaseBook_Site2")
            .And.Contain("CaseBookRestoreDrill").And.Contain("Nothing has been changed");
        r.GetProperty("mark").GetString().Should().Be("EXEC [CaseBook]]Drill].sys.sp_addextendedproperty @name = N'CaseBookRestoreDrill', @value = N'1';");
        r.GetProperty("query").GetString().Should().Be("SELECT COUNT(*) FROM [CaseBook]]Drill].sys.extended_properties WHERE class = 0 AND name = N'CaseBookRestoreDrill'");

        // The order in the script: the mark is checked before the DROP, and set straight after the restore.
        var drill = ReadDeploy("Test-CaseBookRestore.ps1");
        int At(string s) { var i = drill.IndexOf(s, StringComparison.Ordinal); i.Should().BeGreaterThan(-1, s); return i; }
        var refuseName = At("if ($scratchRefusal) { throw $scratchRefusal }");
        var check = At("Get-CaseBookDrillMarkerQuery $ScratchDatabase");
        var refuse = At("if ($dropRefusal) { throw $dropRefusal }");
        var drop = At("Removing the scratch database left by an earlier drill");
        var restore = At("\"RESTORE DATABASE $(Get-SqlName $ScratchDatabase)");
        var mark = At("Get-CaseBookDrillMarkerSql $ScratchDatabase");
        var dbcc = At("DBCC CHECKDB(");
        new[] { refuseName, check, refuse, drop, restore, mark, dbcc }.Should().BeInAscendingOrder();
    }

    [Fact]
    public void The_backup_set_holds_the_chain_key_and_evidence_key_files_kept_outside_the_signing_keys_folder()
    {
        // The upgrade moves chain-key.json to <DataRoot>\keys and sets WrappedKeyPath there, but leaves SigningKeyPath in
        // the site folder when the seal key comes from the certificate store: the set copied only the signing key's
        // folder, so every nightly set lacked the wrapped chain key.
        var r = Run("""
            . (Join-Path (Join-Path $deploy 'lib') 'CaseBookBackup.ps1')
            $root = Join-Path ([IO.Path]::GetTempPath()) ('casebook-set-' + [guid]::NewGuid().ToString('N'))
            $site = Join-Path $root 'site'; $data = Join-Path $root 'data\keys'
            New-Item -ItemType Directory -Force -Path $site, $data | Out-Null
            try {
                $outside = [ordered]@{ Integrity = [ordered]@{ SigningKeyPath = 'App_Data/keys/seal-signing.pem'
                        ChainKey = [ordered]@{ Source = 'Certificate'; WrappedKeyPath = (Join-Path $data 'chain-key.json') } }
                    Storage = [ordered]@{ Encryption = [ordered]@{ EnvelopePath = (Join-Path $data 'evidence-key.json') } } }
                $outside | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $site 'appsettings.Production.json') -Encoding UTF8
                $f = @(Get-CaseBookBackupFolders (Read-CaseBookSite $site))
                $inside = [ordered]@{ Integrity = [ordered]@{ SigningKeyPath = (Join-Path $data 'seal-signing.pem')
                        ChainKey = [ordered]@{ WrappedKeyPath = (Join-Path $data 'chain-key.json') } } }
                $inside | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $site 'appsettings.Production.json') -Encoding UTF8
                $g = @(Get-CaseBookBackupFolders (Read-CaseBookSite $site))
                ConvertTo-Json -Compress -InputObject ([ordered]@{
                    chain          = "$(($f | Where-Object Label -eq 'chain-key').Path)"
                    chainIsFile    = [bool](($f | Where-Object Label -eq 'chain-key').File)
                    evidence       = "$(($f | Where-Object Label -eq 'evidence-key').Path)"
                    expectChain    = (Join-Path $data 'chain-key.json')
                    expectEvidence = (Join-Path $data 'evidence-key.json')
                    insideLabels   = @($g | ForEach-Object { $_.Label }) -join ','
                })
            } finally { Remove-Item -Recurse -Force $root }
            """);
        r.GetProperty("chain").GetString().Should().Be(r.GetProperty("expectChain").GetString());
        r.GetProperty("chainIsFile").GetBoolean().Should().BeTrue();
        r.GetProperty("evidence").GetString().Should().Be(r.GetProperty("expectEvidence").GetString());
        r.GetProperty("insideLabels").GetString().Should().NotContain("chain-key", "the keys folder already holds it");

        ReadDeploy("Backup-CaseBook.ps1").Should().Contain("if ($f.File) {");
        ReadDeploy("Test-CaseBookRestore.ps1").Should().Contain("'files\\chain-key'").And.Contain("'files\\evidence-key'");
    }

    [Fact]
    public void The_drill_asks_the_installed_build_whether_it_runs_on_the_copy_and_a_failure_fails_the_drill()
    {
        var drill = ReadDeploy("Test-CaseBookRestore.ps1");
        drill.Should().Contain("& dotnet $webDll --verify-database $b.ConnectionString")
            .And.Contain("if ($SqlCredential) { $appCheck = \"app: skipped")
            .And.Contain("if ($exit -eq 0 -and $report.passed -and -not $appFailed) {")
            .And.Contain("+ @($appFailed | Where-Object { $_ })) -join ' | '");
        // The connection string is handed over only without a SQL login, so no password ever reaches a command line.
        drill.IndexOf("if ($SqlCredential) { $appCheck", StringComparison.Ordinal).Should()
            .BeLessThan(drill.IndexOf("--verify-database $b.ConnectionString", StringComparison.Ordinal));
    }
}
