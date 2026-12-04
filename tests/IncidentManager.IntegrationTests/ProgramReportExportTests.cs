using System.Net;
using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Admin;
using IncidentManager.Application.Dashboards;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// Through the real host (Program.cs): <c>/export/program-report.csv</c> names classifications with the organization's
/// labels, as the program report page does, not hard-coded built-in names. All data lives in a temp folder, as in
/// <see cref="AccessReviewExportTests"/>. Run alone: the page labels (Ui) read the taxonomy of the host that started last
/// in the process, and a host test running alongside would swap this one's renamed label out.
/// </summary>
[Collection(nameof(ProgramReportExportTests))]
public sealed class ProgramReportExportTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "casebook-program-report", Guid.NewGuid().ToString("N"));

    public ProgramReportExportTests() => Directory.CreateDirectory(_dir);

    private WebApplicationFactory<Program> Factory() => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
    {
        b.UseEnvironment("Development");
        b.UseSetting("ConnectionStrings:Default", $"Data Source={Path.Combine(_dir, "casebook.db")}");
        b.UseSetting("Database:Provider", "Sqlite");
        b.UseSetting("EvidenceStore:RootPath", Path.Combine(_dir, "evidence"));
        b.UseSetting("ReportOutput:RootPath", Path.Combine(_dir, "reports"));
        b.UseSetting("ReportBranding:RootPath", Path.Combine(_dir, "branding"));
        b.UseSetting("Integrity:SigningKeyPath", Path.Combine(_dir, "keys", "seal-signing.pem"));
        b.UseSetting("Integrity:ExportPath", Path.Combine(_dir, "seals"));
        b.UseSetting("Integrity:AutoSeal:Enabled", "false");
        b.UseSetting(TaxonomyCatalog.LabelKey("Classification", "Breach"), "Notifiable breach");
    });

    [Fact]
    public async Task The_csv_names_classifications_with_the_organizations_labels()
    {
        var work = Task.Run(async () =>
        {
            await using var factory = Factory();
            using var client = factory.CreateClient();

            ProgramPeriod period;
            using (var scope = factory.Services.CreateScope())
            {
                var now = DateTimeOffset.UtcNow;
                period = ProgramPeriod.Containing(now, scope.ServiceProvider.GetRequiredService<IOrganizationTimeZone>().Current);
                await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContextAsync();
                db.Cases.Add(Case.Open(now.Year, 901, "renamed", "Renamed label", Classification.Breach, Severity.High,
                    CaseOrigin.InternalDetection, "ivy", now));   // at least one Breach row, whatever the demo data holds
                await db.SaveChangesAsync();
            }

            var csv = await client.GetAsync($"/export/program-report.csv?year={period.Year}&quarter={period.Quarter}");
            csv.StatusCode.Should().Be(HttpStatusCode.OK);
            var text = await csv.Content.ReadAsStringAsync();
            text.Should().Contain("Opened by classification,Notifiable breach,", "the page shows the organization's name for Breach")
                .And.NotContain("Opened by classification,Breach,");
        });
        (await Task.WhenAny(work, Task.Delay(Waits.Hang))).Should().BeSameAs(work, "the host should start and answer in time");
        await work;
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

[CollectionDefinition(nameof(ProgramReportExportTests), DisableParallelization = true)]
public sealed class ProgramReportExportCollection;
