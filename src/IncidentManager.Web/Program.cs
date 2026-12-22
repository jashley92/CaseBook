using IncidentManager.Application;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Evidence;
using IncidentManager.Application.Security;
using IncidentManager.Infrastructure;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Web.BackgroundJobs;
using IncidentManager.Web.Components;
using IncidentManager.Web.Security;
using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.EntityFrameworkCore;

// BUG-547: first, before any thread or service starts, so the server's culture never reaches a date or a number.
IncidentManager.Web.Services.AppCulture.Pin();

// --verify-database: checks a database this build would run on (the restore drill, a DBA), then exits without starting.
if (await IncidentManager.Infrastructure.Persistence.DatabaseVerifier.RunIfAskedAsync(args, Console.Out) is { } verified)
{
    Environment.Exit(verified);
}

var builder = WebApplication.CreateBuilder(args);

// Don't advertise the server implementation.
builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);

// --- Blazor Server ---
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents()
    // BUG-605: a message from the browser over SignalR's 32 KB default drops the circuit. An entry or note at its 16,000
    // character limit, read back from the Markdown editor, can pass that (non-ASCII text, escaped line breaks). 128 KB
    // covers it; anything bigger (the import box) is streamed rather than sent in one message.
    .AddHubOptions(o => o.MaximumReceiveMessageSize = 128 * 1024);
// Which transport each circuit uses (Diagnostics, Browser connection): the hub filter reads SignalR's transport feature
// on the _blazor connection, and a circuit handler keeps it for the circuit and counts it since start-up.
builder.Services.AddSignalR(o =>
{
    Microsoft.AspNetCore.SignalR.HubOptionsExtensions.AddFilter<IncidentManager.Web.Realtime.CircuitTransportHubFilter>(o);
    // S-25: whose each connection is, to drop a blocked person's (ADR 0020).
    Microsoft.AspNetCore.SignalR.HubOptionsExtensions.AddFilter<IncidentManager.Web.Security.OpenConnections>(o);
});
builder.Services.AddSingleton<IncidentManager.Web.Realtime.CircuitTransportHubFilter>();
builder.Services.AddSingleton<IncidentManager.Web.Realtime.CircuitTransportCounts>();
builder.Services.AddScoped<IncidentManager.Web.Realtime.CircuitTransportTracker>();
// Each person's Windows sign-in protocol (Kerberos, or NTLM where it falls back) since start-up, for Diagnostics:
// recorded by SignInProtocolMiddleware.
builder.Services.AddSingleton<IncidentManager.Web.Security.SignInProtocols>();
builder.Services.AddScoped<Microsoft.AspNetCore.Components.Server.Circuits.CircuitHandler>(
    sp => sp.GetRequiredService<IncidentManager.Web.Realtime.CircuitTransportTracker>());
// CAP-45: how long each event on an open page takes, for Diagnostics' "How fast it's been"; a slow one is logged (5904).
builder.Services.AddScoped<Microsoft.AspNetCore.Components.Server.Circuits.CircuitHandler, IncidentManager.Web.Ops.PageTimingCircuitHandler>();

// --- Data Protection ---
// The keyring protects antiforgery tokens and Blazor Server circuit state. By default it is ephemeral
// under an IIS app pool (no user profile / registry) so every recycle invalidates sessions. Persist it
// to a stable, ACL-restricted folder and encrypt at rest so keys survive restarts. A fixed application
// name keeps the ring stable if the content-root path ever changes. Dev (no path configured) keeps the
// framework default.
var dp = builder.Services.AddDataProtection().SetApplicationName("CaseBook");
var dpKeyPath = builder.Configuration["DataProtection:KeyPath"];
if (!string.IsNullOrWhiteSpace(dpKeyPath))
{
    // KeyPath is operator-supplied deployment config (not request input). Require an absolute path so a
    // misconfigured relative value can't silently place the keyring under the working directory, and so
    // the directory we create and persist to is canonical.
    if (!Path.IsPathRooted(dpKeyPath))
        throw new InvalidOperationException($"DataProtection:KeyPath must be an absolute path; got '{dpKeyPath}'.");
    var keyDir = Path.GetFullPath(dpKeyPath);
    Directory.CreateDirectory(keyDir);
    dp.PersistKeysToFileSystem(new DirectoryInfo(keyDir));
    // Machine-scope DPAPI works for a gMSA/app-pool identity with no loaded user profile. For stronger
    // separation (or a scaled-out farm) swap for ProtectKeysWithCertificate.
    if (OperatingSystem.IsWindows())
        dp.ProtectKeysWithDpapi(protectToLocalMachine: true);
}

// --- DB-backed operational settings layered over file/env config (A-08) ---
// Added last so administered overrides win over appsettings.json for the operational subset only.
// It reads its own connection from the already-loaded file config; on first run (pre-migration) it
// loads empty and is refreshed by a Reload() after the database is initialized below.
((Microsoft.Extensions.Configuration.IConfigurationBuilder)builder.Configuration).Add(
    new IncidentManager.Infrastructure.Configuration.DbSettingsConfigurationSource(
        builder.Configuration["Database:Provider"] ?? "Sqlite",
        builder.Configuration.GetConnectionString("Default") ?? "Data Source=App_Data/incidentmanager.db"));

// --- Application + Infrastructure ---
builder.Services.AddInfrastructure(builder.Configuration);
// The app may generate a missing seal-signing key only in Development. Set from the environment, after binding,
// so no configuration value can turn generation on for a server.
builder.Services.PostConfigure<IncidentManager.Infrastructure.Security.SealSigningOptions>(
    o => o.AllowKeyGeneration = builder.Environment.IsDevelopment());
builder.Services.AddApplication();
// CAP-28 discovery: the organization's domains found in Active Directory once, in the background after start-up (bounded),
// offered for "Your organization's domains" and in force while no administrator has set them.
builder.Services.AddSingleton<IncidentManager.Application.Abstractions.IDomainDiscoverySource, IncidentManager.Web.Security.AdDomainDiscoverySource>();
builder.Services.AddSingleton<IncidentManager.Application.Admin.OrganizationDomains>();
builder.Services.AddSingleton<IncidentManager.Application.Abstractions.IOrganizationDomains>(
    sp => sp.GetRequiredService<IncidentManager.Application.Admin.OrganizationDomains>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<IncidentManager.Application.Admin.OrganizationDomains>());

// --- One process runs the background jobs: a lease in the database. A second process on this database (a web garden,
// a second server) stands by and is shown to administrators. Registered before every job, so it starts first and stops
// last; JobStatus asks it before each run. ---
builder.Services.AddSingleton<IncidentManager.Infrastructure.Persistence.DbProcessLease>();
builder.Services.AddSingleton<IncidentManager.Application.Abstractions.IProcessLease>(
    sp => sp.GetRequiredService<IncidentManager.Infrastructure.Persistence.DbProcessLease>());
builder.Services.AddHostedService<ProcessLeaseHostedService>();
// activity.json: how many pages are open, for Upgrade-CaseBook.ps1 to warn before it stops the site.
builder.Services.AddHostedService<IncidentManager.Web.BackgroundJobs.ActivityFileHostedService>();

// --- Scheduled audit-chain verify/seal job ---
builder.Services.Configure<AutoSealOptions>(builder.Configuration.GetSection("Integrity:AutoSeal"));
builder.Services.AddHostedService<IntegritySealHostedService>();

// --- C18 / BUG-644: the one-time integrity upgrade, in the background once the app has served a while ---
builder.Services.Configure<RowHashUpgradeOptions>(builder.Configuration.GetSection("Integrity:Upgrade"));
builder.Services.AddHostedService<RowHashUpgradeHostedService>();

// --- F-17: periodic evidence-at-rest re-verification (re-hash stored bytes, alarm on drift) ---
builder.Services.Configure<EvidenceVerifyOptions>(builder.Configuration.GetSection("Integrity:EvidenceVerify"));
builder.Services.AddHostedService<EvidenceIntegrityHostedService>();
// PROD-52: deletes access-log entries older than Retention:AccessLogYears (default 3), keeping legal-hold cases' entries.
// CAP-31: and clears decided imports' stored documents after Retention:DecidedImportDays (default 90), keeping the decision.
builder.Services.Configure<RetentionOptions>(builder.Configuration.GetSection("Retention"));
builder.Services.AddHostedService<AccessLogRetentionHostedService>();
// CAP-10: the retention review reads Retention:CaseYears; a nightly count feeds Diagnostics and the optional monthly email
// to Legal (Notifications:RetentionReview:Email). It counts only: nothing is archived or deleted by a job.
builder.Services.Configure<IncidentManager.Application.Compliance.CaseRetentionOptions>(builder.Configuration.GetSection("Retention"));
builder.Services.Configure<RetentionReviewScanOptions>(builder.Configuration.GetSection("Notifications:RetentionReview"));
builder.Services.AddHostedService<RetentionReviewHostedService>();
// CAP-15: Diagnostics reminds when no access review is recorded within Governance:AccessReview:ReminderDays (default 90).
builder.Services.Configure<IncidentManager.Application.Admin.AccessReviewOptions>(builder.Configuration.GetSection("Governance:AccessReview"));
// PROD-56: clears parts of large uploads a restart cut off, and probes the evidence store (a share especially).
builder.Services.AddSingleton<EvidenceStoreStatus>();
builder.Services.AddHostedService<EvidenceStoreHostedService>();
// PROD-57: re-checks the evidence key (every 5 minutes until it's ready, then daily) and encrypts files stored before.
builder.Services.AddHostedService<EvidenceKeyHostedService>();

// --- BUG-101: retries the breach-escalation and integrity-alarm emails whose send failed ---
builder.Services.AddHostedService<CriticalAlertRetryHostedService>();

// --- E-03b: periodic overdue after-action scan (emails item owners a reminder, once per item) ---
builder.Services.Configure<OverdueScanOptions>(builder.Configuration.GetSection("Notifications:OverdueScan"));
builder.Services.AddHostedService<OverdueActionItemHostedService>();

// --- E-03d: periodic due-soon after-action scan (reminds owners ahead of the deadline, once per item) ---
builder.Services.Configure<DueSoonScanOptions>(builder.Configuration.GetSection("Notifications:DueSoonScan"));
builder.Services.AddHostedService<DueSoonActionItemHostedService>();

// --- PROD-37: periodic regulatory notification-deadline scan (reminds IC + assignees as a case's deadline
// approaches/passes, once per band). Also requires the deadline clock on; read-only, never mutates state. ---
builder.Services.Configure<DeadlineReminderScanOptions>(builder.Configuration.GetSection("Notifications:DeadlineScan"));
builder.Services.AddHostedService<NotificationDeadlineHostedService>();

// --- PROD-38: periodic stale-case nudge (open cases quiet past their severity threshold). Read-only, never
// mutates state; per-severity thresholds, off by default. ---
builder.Services.Configure<StaleCaseScanOptions>(builder.Configuration.GetSection("Notifications:StaleScan"));
builder.Services.AddHostedService<StaleCaseHostedService>();

// --- PROD-39: periodic consolidated work digest (one grouped email per opted-in user, on their cadence).
// Read-only, never mutates state; master switch off by default, per-user opt-in via the account menu. ---
builder.Services.Configure<DigestScanOptions>(builder.Configuration.GetSection("Notifications:DigestScan"));
builder.Services.AddHostedService<DigestHostedService>();

// --- PROD-15: quarterly executive report email (last quarter's program figures to managers). Off by default. ---
builder.Services.Configure<ExecutiveReportOptions>(builder.Configuration.GetSection("Notifications:ExecutiveReport"));
builder.Services.AddHostedService<ExecutiveReportHostedService>();
// RD-23: case and lessons-learned reports generate in the background, as the person who asked.
builder.Services.AddSingleton<ReportJobs>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ReportJobs>());
// CAP-29: Diagnostics' Run now for the read-only scans (Administer; the jobs' registry keeps two runs from overlapping).
builder.Services.AddScoped<JobRunNowService>();

// --- F-18: outbound security-event stream. Transports fan out from a background dispatcher. ---
builder.Services.AddHttpClient("siem");
builder.Services.AddSingleton<IncidentManager.Infrastructure.Siem.ISecurityEventTransport, IncidentManager.Web.Siem.WebhookTransport>();
builder.Services.Configure<IncidentManager.Web.Siem.SiemEventLogOptions>(builder.Configuration.GetSection("Siem:EventLog"));
builder.Services.AddSingleton<IncidentManager.Infrastructure.Siem.ISecurityEventTransport, IncidentManager.Web.Siem.EventLogTransport>();
builder.Services.AddScoped<IncidentManager.Web.Siem.SiemTestService>();
builder.Services.AddHostedService<IncidentManager.Web.BackgroundJobs.SecurityEventDispatcher>();

// --- PROD-02: team-chat (Slack/Teams) notification channel. Overrides the no-op default from Infrastructure. ---
builder.Services.AddHttpClient("chat");

// --- PROD-49: update check: which newer CaseBook releases exist, for Administration › Updates. Off by default. The
// proxy is server-side config read here, once (the app pool has no per-user proxy to fall back on). ---
builder.Services.Configure<IncidentManager.Web.Updates.UpdateCheckOptions>(builder.Configuration.GetSection("Updates"));
builder.Services.AddHttpClient("updates").ConfigurePrimaryHttpMessageHandler(() =>
{
    var proxy = builder.Configuration["Updates:Proxy"];
    return string.IsNullOrWhiteSpace(proxy)
        ? new SocketsHttpHandler()
        // WF-75: as the app pool's own account (a SOC proxy usually wants Negotiate/NTLM), as the upgrade script does.
        : new SocketsHttpHandler { Proxy = new System.Net.WebProxy(proxy) { UseDefaultCredentials = true }, UseProxy = true };
});
builder.Services.AddSingleton<IncidentManager.Web.Updates.UpdateCheckService>();
builder.Services.AddHostedService<IncidentManager.Web.Updates.UpdateCheckHostedService>();
builder.Services.AddSingleton<IncidentManager.Application.Abstractions.IChatNotifier, IncidentManager.Web.Notifications.ChatWebhookNotifier>();
// CAP-05: the relay sign-in saved in Administration (its password under Data Protection), read by the email sender per
// send when the server's configuration sets none; and the form's service, which acts as the signed-in administrator.
builder.Services.AddSingleton<IncidentManager.Web.Notifications.SmtpSignInStore>();
builder.Services.AddSingleton<IncidentManager.Infrastructure.Notifications.ISmtpSignInSource>(
    sp => sp.GetRequiredService<IncidentManager.Web.Notifications.SmtpSignInStore>());
builder.Services.AddScoped<IncidentManager.Web.Notifications.SmtpSignInAdminService>();
// CAP-40: the chat webhook URL and the SIEM webhook token saved in Administration (each under its own Data Protection
// purpose), read per send by ChatWebhookNotifier and WebhookTransport when the server's configuration sets none.
builder.Services.AddSingleton<IncidentManager.Web.Secrets.StoredSecretStore>();
builder.Services.AddScoped<IncidentManager.Web.Secrets.StoredSecretAdminService>();
builder.Services.AddScoped<IncidentManager.Web.Secrets.TeamWebhookAdminService>();   // CAP-36: a team's own chat webhook

// --- F-13: per-user rate limit on the download/export endpoints, so a compromised account can't bulk-
// scrape evidence/reports/exports. A token bucket keyed on the caller's id — bursts are fine, sustained
// volume is capped — with an immediate 429 (no queueing) past the budget. Limits are server-side config
// (RateLimiting:Downloads); a rejection is streamed to the SIEM (EventId 5306) and logged. ---
// REV-65: the most rows an audit or access-log CSV holds; a longer one says it was cut. CAP-32: they're streamed, so the
// bound is no longer memory's: what one spreadsheet sheet opens (CsvStream.MaxRows, 1,000,000), was 100,000.
const int ExportRowLimit = IncidentManager.Application.Common.CsvStream.MaxRows;
var downloadLimits = builder.Configuration.GetSection("RateLimiting:Downloads").Get<DownloadRateLimitOptions>()
    ?? new DownloadRateLimitOptions();
// REV-62: evidence thumbnails (the timeline's inline images) aren't logged as downloads (S-03), but they're still evidence
// bytes, so they're capped per user too, on a budget a page full of screenshots doesn't reach.
var uploadLimits = builder.Configuration.GetSection("RateLimiting:Uploads").Get<DownloadRateLimitOptions>()
    ?? new DownloadRateLimitOptions { TokenLimit = 240, TokensPerPeriod = 240, PeriodSeconds = 60 };   // PROD-56
var thumbnailLimits = builder.Configuration.GetSection("RateLimiting:Thumbnails").Get<DownloadRateLimitOptions>()
    ?? new DownloadRateLimitOptions { TokenLimit = 300, TokensPerPeriod = 300, PeriodSeconds = 60 };
// CAP-09: the IOC feed's scheduled pulls, per API token: a burst of 20, then one a minute (a pull every few minutes, in both
// formats, stays well inside it; a token scraping the feed in a loop doesn't).
var apiFeedLimits = builder.Configuration.GetSection("RateLimiting:ApiFeeds").Get<DownloadRateLimitOptions>()
    ?? new DownloadRateLimitOptions { TokenLimit = 20, TokensPerPeriod = 1, PeriodSeconds = 60 };
// CAP-18 review (C10): the anonymous probes that read something (/health, /health/ready, /health/alarms), per caller's
// address: a burst of 120, then 120 a minute. A load balancer or monitor polling every few seconds per node uses a small
// part of it; a script hammering them from one address is refused. /health/live reads nothing and isn't limited.
var healthLimits = builder.Configuration.GetSection("RateLimiting:Health").Get<DownloadRateLimitOptions>()
    ?? new DownloadRateLimitOptions { TokenLimit = 120, TokensPerPeriod = 120, PeriodSeconds = 60 };
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.AddPolicy("health", httpContext =>
        RateLimitPartition.GetTokenBucketLimiter(
            "probe:" + (httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown"), _ => new TokenBucketRateLimiterOptions
            {
                TokenLimit = healthLimits.TokenLimit,
                TokensPerPeriod = healthLimits.TokensPerPeriod,
                ReplenishmentPeriod = TimeSpan.FromSeconds(Math.Max(1, healthLimits.PeriodSeconds)),
                QueueLimit = 0,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                AutoReplenishment = true
            }));

    options.AddPolicy("thumbnails", httpContext =>
        RateLimitPartition.GetTokenBucketLimiter(
            httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? httpContext.User.Identity?.Name ?? "anon", _ => new TokenBucketRateLimiterOptions
            {
                TokenLimit = thumbnailLimits.TokenLimit,
                TokensPerPeriod = thumbnailLimits.TokensPerPeriod,
                ReplenishmentPeriod = TimeSpan.FromSeconds(Math.Max(1, thumbnailLimits.PeriodSeconds)),
                QueueLimit = 0,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                AutoReplenishment = true
            }));

    options.AddPolicy("downloads", httpContext =>
    {
        // REV-61: the limiter runs before the endpoint's passive-load filter, so a planted <img> or a cross-site frame
        // spent the viewer's tokens on requests then refused, and enough of them locked the viewer out and raised 5306
        // events in their name. A request the endpoint will refuse anyway isn't counted.
        if (IncidentManager.Web.Security.PassiveLoadGuard.WillBeRefused(httpContext))
            return RateLimitPartition.GetNoLimiter("refused-passive");
        // BUG-130: an anonymous request (a calendar client, the import schema) has no user, so it's partitioned by its
        // feed token, else its address; one noisy client no longer uses up every subscriber's budget.
        var key = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier)
                  ?? httpContext.User.FindFirstValue(ClaimTypes.Upn)
                  ?? httpContext.User.Identity?.Name
                  ?? (httpContext.Request.Query["token"].FirstOrDefault() is { Length: > 0 } feedToken
                      ? "feed:" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(feedToken)))[..16]
                      : "anon:" + (httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown"));
        return RateLimitPartition.GetTokenBucketLimiter(key, _ => new TokenBucketRateLimiterOptions
        {
            TokenLimit = downloadLimits.TokenLimit,
            TokensPerPeriod = downloadLimits.TokensPerPeriod,
            ReplenishmentPeriod = TimeSpan.FromSeconds(Math.Max(1, downloadLimits.PeriodSeconds)),
            QueueLimit = 0,                          // reject over-budget requests immediately (429), don't delay
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
            AutoReplenishment = true
        });
    });

    // PROD-56: the large-upload parts, per person (8 MB a part: the default is about 32 MB/s, well over a share's speed).
    options.AddPolicy("uploads", httpContext =>
    {
        if (IncidentManager.Web.Security.PassiveLoadGuard.WillBeRefused(httpContext))
            return RateLimitPartition.GetNoLimiter("refused-passive");
        var key = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? httpContext.User.Identity?.Name ?? "anon";
        return RateLimitPartition.GetTokenBucketLimiter(key, _ => new TokenBucketRateLimiterOptions
        {
            TokenLimit = uploadLimits.TokenLimit,
            TokensPerPeriod = uploadLimits.TokensPerPeriod,
            ReplenishmentPeriod = TimeSpan.FromSeconds(Math.Max(1, uploadLimits.PeriodSeconds)),
            QueueLimit = 0,
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
            AutoReplenishment = true
        });
    });

    // CAP-09: keyed by the token (the API scheme has signed it in by the time the limiter runs; an unsigned request was
    // refused before it). CAP-09 review: by the token's own id, not NameIdentifier, which is its owner: two personal tokens
    // of one user (a firewall's and a TIP's) shared one budget, so one exhausted the other. The import API stays on the
    // "downloads" bucket, per person on purpose: a personal token acts as its owner, and a user's exports and imports share
    // one budget however many tokens they mint.
    options.AddPolicy(IocFeedApiEndpoints.RateLimitPolicy, httpContext =>
        RateLimitPartition.GetTokenBucketLimiter(
            httpContext.User.FindFirstValue(IncidentManager.Application.Security.AppClaimTypes.ApiTokenId) is { Length: > 0 } tokenId
                ? "token:" + tokenId
                : "owner:" + (httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "anon"), _ => new TokenBucketRateLimiterOptions
            {
                TokenLimit = apiFeedLimits.TokenLimit,
                TokensPerPeriod = apiFeedLimits.TokensPerPeriod,
                ReplenishmentPeriod = TimeSpan.FromSeconds(Math.Max(1, apiFeedLimits.PeriodSeconds)),
                QueueLimit = 0,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                AutoReplenishment = true
            }));

    options.OnRejected = (context, _) =>
    {
        var http = context.HttpContext;
        // F-18: stream the throttle as a security event (best-effort, non-blocking) and log it.
        http.RequestServices.GetService<ISecurityEventSink>()?.Emit(SecurityEvents.DownloadRateLimited(
            http.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? http.User.Identity?.Name ?? "anonymous",
            http.User.FindFirstValue(ClaimTypes.Upn),
            http.Request.Path.Value ?? ""));
        http.RequestServices.GetService<ILoggerFactory>()?.CreateLogger("Security.RateLimit")
            .LogWarning("Download rate limit reached for {Actor} on {Path}",
                http.User.Identity?.Name ?? "anonymous", http.Request.Path.Value);
        if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
            http.Response.Headers.RetryAfter =
                ((int)retryAfter.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return ValueTask.CompletedTask;
    };
});

builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<ICurrentUser, CurrentUser>();
builder.Services.AddScoped<IncidentManager.Web.Services.ToastService>();
// U-29: per-circuit on-screen time-zone display preference (UTC / local). Display-only; stored data
// and forensic artifacts stay UTC.
builder.Services.AddScoped<IncidentManager.Web.Services.TimeDisplay>();
// Lets the top-bar search pill open the hosted command palette (see CommandPaletteController).
builder.Services.AddScoped<IncidentManager.Web.Services.CommandPaletteController>();
// RD-21: the circuit's open-case tabs and the case open beside the page.
builder.Services.AddScoped<IncidentManager.Web.Services.CaseTabsState>();
// Remembers the case list's filters so the case workspace's "Cases" breadcrumb returns to them.
builder.Services.AddScoped<IncidentManager.Web.Services.CaseListMemory>();
builder.Services.AddSingleton<IncidentManager.Web.Services.ExportSearchRefs>();   // CAP-17: a list search kept out of the export's URL
// PROD-19: lets the open CaseWorkspace publish its action verbs to the hosted command palette.
builder.Services.AddScoped<IncidentManager.Web.Services.CaseCommandRegistry>();
// BUG-578: the circuit's unsaved edits, asked before a tab switch, leaving a case or a time-display redraw hides them.
builder.Services.AddScoped<IncidentManager.Web.Services.UnsavedEdits>();

// Live case-presence (U-01b): one tracker per circuit, also wired as the circuit handler so a
// closed/crashed tab's presence is cleaned up even if the component never disposes gracefully.
builder.Services.AddScoped<IncidentManager.Web.Realtime.PresenceCircuitTracker>();
builder.Services.AddScoped<Microsoft.AspNetCore.Components.Server.Circuits.CircuitHandler>(
    sp => sp.GetRequiredService<IncidentManager.Web.Realtime.PresenceCircuitTracker>());
builder.Services.AddScoped<IncidentManager.Web.Ops.BackupHealthReader>();
builder.Services.AddScoped<IncidentManager.Web.Ops.CertificateExpiry>();   // Diagnostics: expiry of every certificate the configuration names
// What needs an administrator, for the Administration overview and Diagnostics.
builder.Services.AddScoped<IncidentManager.Web.Services.AdminHealth>();
builder.Services.AddSingleton<IncidentManager.Web.Ops.BackupSetReader>();   // CAP-19: a singleton, so its walks are one per path
builder.Services.Configure<DevAuthOptions>(builder.Configuration.GetSection("DevAuth"));

// Idle-session timeout (F-15). Bound to the "Security" section; the value is administered in-app and
// layered over appsettings, so IOptionsSnapshot gives each new circuit the current effective duration.
builder.Services.Configure<IncidentManager.Web.Security.IdleTimeoutOptions>(
    builder.Configuration.GetSection("Security"));
// F-12: optional two-person control for releasing a legal hold (admin setting, live).
// PROD-55: the evidence store's limits (Administration › Records & evidence › Evidence storage).
builder.Services.Configure<IncidentManager.Application.Evidence.EvidenceStorageOptions>(builder.Configuration.GetSection("Evidence"));
builder.Services.Configure<IncidentManager.Application.Cases.LegalHoldOptions>(builder.Configuration.GetSection("Governance:LegalHoldRelease"));
builder.Services.Configure<IncidentManager.Application.Reporting.ReportingOptions>(
    builder.Configuration.GetSection("Reporting"));

// --- Authentication: Windows integrated in production, dev fallback locally ---
// Fail safe: the passwordless dev handler runs only in Development (or a non-Production environment that opts
// in); anywhere else a missing or mistyped Auth:Mode stops startup.
var useWindows = AuthModeGuard.UseWindows(builder.Environment, builder.Configuration);

if (useWindows)
{
    builder.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate(options =>
    {
        // F-18: a failed Windows (Kerberos/NTLM) handshake is a security signal for the SIEM stream (5101). BUG-709: only
        // where this handler does the handshake itself (Kestrel on its own). Under IIS, as installed, IIS does it and
        // answers a failure with 401 before the app runs (the handler defers to the server), so this never fires there:
        // failed Windows sign-ins are in the server's Security log (4625) and the IIS log (401.1/401.2), not this stream.
        options.Events = new Microsoft.AspNetCore.Authentication.Negotiate.NegotiateEvents
        {
            OnAuthenticationFailed = ctx =>
            {
                ctx.HttpContext.RequestServices
                    .GetService<IncidentManager.Application.Security.ISecurityEventSink>()
                    ?.Emit(IncidentManager.Application.Security.SecurityEvents.AuthenticationFailed(ctx.Exception?.Message));
                return Task.CompletedTask;
            }
        };
    });
    builder.Services.AddScoped<Microsoft.AspNetCore.Authentication.IClaimsTransformation, RoleClaimsTransformer>();
}
else
{
    builder.Services.AddAuthentication(DevAuthenticationHandler.SchemeName)
        .AddScheme<AuthenticationSchemeOptions, DevAuthenticationHandler>(DevAuthenticationHandler.SchemeName, _ => { });
}

// PROD-34: the API-token scheme, registered in both auth modes. It does not change the default scheme —
// interactive requests still use Windows/Dev — endpoints opt into it via AuthenticationSchemes.
builder.Services.AddAuthentication()
    .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(ApiKeyAuthenticationHandler.SchemeName, _ => { });

builder.Services.AddAuthorization(options =>
{
    foreach (var (policy, permission) in Policies.Required)
    {
        options.AddPolicy(policy, p =>
            p.RequireClaim(AppClaimTypes.Permission, permission.ToString()));
    }
    // Everything requires an authenticated user by default.
    options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
});
builder.Services.AddCascadingAuthenticationState();
// BUG-20: with Windows sign-in, a personal API token's owner is checked in AD (enabled, current groups) on use.
if (useWindows)
    builder.Services.AddSingleton<IncidentManager.Application.ApiTokens.ITokenOwnerCheck, IncidentManager.Web.Security.AdTokenOwnerCheck>();
// BUG-416: account entities looked up in AD under Windows sign-in; a made-up directory in development; none otherwise.
if (useWindows)
    builder.Services.AddSingleton<IncidentManager.Application.Abstractions.IAccountDirectory, IncidentManager.Web.Security.AdAccountDirectory>();
else if (builder.Environment.IsDevelopment())
    builder.Services.AddSingleton<IncidentManager.Application.Abstractions.IAccountDirectory, IncidentManager.Web.Security.DevAccountDirectory>();
else
    builder.Services.AddSingleton<IncidentManager.Application.Abstractions.IAccountDirectory, IncidentManager.Web.Security.NoAccountDirectory>();
// S-10: re-derive an open session's roles/permissions from the current role directory every couple of minutes, so
// removing an AD mapping or editing a role reaches signed-in users without them reconnecting.
builder.Services.AddSingleton(sp => new SessionPermissionRefresher(
    () => sp.GetRequiredService<IncidentManager.Application.Abstractions.IRoleDirectory>(), useWindows,
    blocks: sp.GetRequiredService<LateAccessBlocks>()));
// Resolved late by what the role directory's own load needs (the auth-state provider), or startup deadlocks.
builder.Services.AddSingleton<LateAccessBlocks>();
// S-25 (ADR 0020): one person blocked at once: open connections dropped, and who's active for the AD check.
builder.Services.AddSingleton<OpenConnections>();
builder.Services.AddSingleton<ActivePeople>();
builder.Services.AddHostedService<IncidentManager.Web.BackgroundJobs.AccessReloadHostedService>();
// AD's word on whether the people using CaseBook are still enabled. A dev sign-in has no AD account to ask about.
builder.Services.Configure<BlockingOptions>(builder.Configuration.GetSection("Blocking"));
if (useWindows)
{
    builder.Services.AddSingleton<IncidentManager.Application.Abstractions.IDirectoryAccounts, DirectoryAccounts>();
    builder.Services.AddSingleton<DirectoryCheck>();
    builder.Services.AddHostedService<IncidentManager.Web.BackgroundJobs.DirectoryCheckHostedService>();
}
builder.Services.AddScoped<Microsoft.AspNetCore.Components.Authorization.AuthenticationStateProvider>(sp =>
    new PermissionRevalidatingAuthStateProvider(sp.GetRequiredService<SessionPermissionRefresher>(),
        sp.GetRequiredService<ILogger<PermissionRevalidatingAuthStateProvider>>(), sp.GetRequiredService<LateAccessBlocks>()));

// --- H-09: health/readiness probes for IIS / load balancer / uptime monitoring ---
// Two anonymous endpoints (mapped below): /health/live is a bare liveness signal (the process is up and
// serving), /health (readiness) additionally verifies DB connectivity and evidence-store reachability.
// Both return status only — no case data, no sensitive detail.
// CAP-18 review (C10): a check is made per request, so the slow reads they make (the evidence store's folder, the backup
// status file) are shared through one per app: a read in flight is joined, and its answer kept a few seconds.
builder.Services.AddSingleton(new IncidentManager.Web.HealthChecks.SharedRead<bool>(
    IncidentManager.Web.HealthChecks.EvidenceStoreHealthCheck.KeepFor));
builder.Services.AddSingleton(new IncidentManager.Web.HealthChecks.SharedRead<IncidentManager.Application.Ops.BackupHealthReport>(
    IncidentManager.Web.HealthChecks.AlarmsHealthCheck.BackupKeepFor));
builder.Services.AddHealthChecks()
    .AddCheck<IncidentManager.Web.HealthChecks.DatabaseHealthCheck>("database", tags: ["ready"])
    .AddCheck<IncidentManager.Web.HealthChecks.EvidenceStoreHealthCheck>("evidence-store", tags: ["ready"])
    // CAP-18: the alarms roll-up for /health/alarms. Never tagged "ready", so an alarm never takes the node out of rotation.
    .AddCheck<IncidentManager.Web.HealthChecks.AlarmsHealthCheck>("alarms", failureStatus: Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Degraded,
        tags: [IncidentManager.Web.HealthChecks.AlarmsHealthCheck.Tag]);

var app = builder.Build();

// Load the seal-signing key now, so a missing key outside Development stops startup with a clear message
// instead of failing later in the integrity job (and never makes the app sign with a key it made itself).
app.Services.GetRequiredService<ISealSigner>();
app.Services.GetRequiredService<IChainKeyring>();   // F-25: a chain key that can't be loaded stops startup here, too
app.Services.GetRequiredService<ITrustedBundleKeys>();   // CAP-16: as the retired seal keys, a trusted bundle key that won't read stops it
// F-27: a timestamp authority outside the organization (or that doesn't resolve) stops startup with the reason.
_ = app.Services.GetServices<IncidentManager.Application.Integrity.ISealCopier>().ToList();

// X-02: wire the (global) taxonomy display-label provider into the static Ui helpers, so every
// Ui.Label(...) call site reflects an admin rename with no per-site change.
IncidentManager.Web.Components.Shared.Ui.UseTaxonomy(
    app.Services.GetRequiredService<IncidentManager.Application.Abstractions.ITaxonomyDisplay>());

// --- Ensure the local data directory exists (SQLite won't create it) ---
// Only the file-based provider (SQLite: dev/default) needs a writable App_Data under the content root.
// Production runs on SQL Server with every file store (evidence, reports, branding, keys, seals, dp-keys,
// ops) pointed at the ACL'd DataRoot, so the web root can stay fully read-only (H-07) — don't create a
// stray App_Data there.
if (!(app.Configuration.GetValue<string>("Database:Provider") ?? "Sqlite")
        .Equals("SqlServer", StringComparison.OrdinalIgnoreCase))
    Directory.CreateDirectory(Path.Combine(app.Environment.ContentRootPath, "App_Data"));

// --- Initialize / migrate the database (and seed demo data outside production) ---
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    var clock = scope.ServiceProvider.GetRequiredService<IClock>();
    // BUG-26: before anything is appended, a missing chain key file is either a first start (save the new key) or a
    // lost key (stop, rather than make every keyed entry unverifiable).
    await IncidentManager.Infrastructure.Security.ChainKeyStartup.EnsureAsync(
        app.Services.GetRequiredService<IChainKeyring>(), db);
    await DevDataSeeder.InitializeAsync(db, clock, seedDemoData: app.Environment.IsDevelopment(),
        evidence: scope.ServiceProvider.GetService<IEvidenceStore>());
    // PROD-56: once the database is current. A store whose evidence is recorded must already be there; a missing folder
    // then is an outage, reported and never recreated empty. A fresh store's folder is made now, before the key writes
    // its envelope copy beside the evidence. (The demo seeder's files, on a fresh store, create it as they're saved.)
    var evidenceStore = scope.ServiceProvider.GetRequiredService<IEvidenceStore>();
    if (await db.Evidence.IgnoreQueryFilters().AnyAsync()) evidenceStore.HoldsEvidence();
    else evidenceStore.CreateIfNew();
    // PROD-57: the evidence key, once the database is current (it holds a copy of the envelope). It never stops start-up:
    // a key that can't be opened pauses evidence and reports, and EvidenceKeyHostedService keeps trying.
    await app.Services.GetRequiredService<IncidentManager.Infrastructure.Security.EvidenceKeyring>().LoadAsync();
    // BUG-288: a start-up fill that fails (a timeout on a large database) is retried at the next start. BUG-641: their
    // writes are audited saves now, which can also fail as a lost race, a value too long for its column, or a refused
    // change (InvalidOperationException): never a start-up that fails.
    static bool UpkeepFailed(Exception ex) =>
        ex is Microsoft.EntityFrameworkCore.DbUpdateException or System.Data.Common.DbException or TimeoutException
            or IncidentManager.Application.Cases.ConcurrentEditException or ArgumentException or InvalidOperationException;
    // BUG-657: a warning when a later start may get through (a timeout, a lock, a lost race); an error when it won't (a
    // query the database can't run, a refused change), which only a fix clears.
    void LogUpkeepFailure(Exception ex, string message)
    {
        if (RowHashUpgradeHostedService.IsDefect(ex)) app.Logger.LogError(ex, "{Message} It won't clear on its own: report it.", message);
        else app.Logger.LogWarning(ex, "{Message}", message);
    }
    // BUG-70: rows of the tables that became hashable get their row hash (a no-op once they all have one, or once the
    // integrity upgrade has run). BUG-647: a failure is logged like the fills below, not a start-up that fails.
    try
    {
        await IncidentManager.Infrastructure.Persistence.RowHashBackfill.RunAsync(db,
            scope.ServiceProvider.GetRequiredService<IHashChainService>());
    }
    catch (Exception ex) when (UpkeepFailed(ex))
    {
        LogUpkeepFailure(ex, "Couldn't record the hashes of earlier status, assignment and citation records; it's tried again at the next start.");
    }
    // WF-11: reported cases record the jurisdictions in play when they were reported (a no-op once all do). Until then
    // a case without its frozen set is judged against today's jurisdictions, as before the back-fill existed.
    try { await IncidentManager.Infrastructure.Persistence.ReportedJurisdictionsBackfill.RunAsync(db); }
    catch (Exception ex) when (UpkeepFailed(ex))
    {
        LogUpkeepFailure(ex, "Couldn't record the jurisdictions in play on earlier reported cases; it's tried again at the next start.");
    }
    // WF-77: notices recorded before their deadline was kept get it now (today's rules are the best record there is).
    try
    {
        await scope.ServiceProvider.GetRequiredService<IncidentManager.Application.Compliance.NotificationDeadlineService>()
            .FreezeNoticeDuesAsync();
    }
    // BUG-288: ExecuteUpdate throws the provider's own DbException (a timeout, a lock), not DbUpdateException; the
    // back-fill is worth a warning, not a start-up that fails and an upgrade that rolls back after its migrations.
    catch (Exception ex) when (UpkeepFailed(ex))
    {
        LogUpkeepFailure(ex, "Couldn't record the deadlines of earlier regulator notices; past quarters' notice figures use today's rules.");
    }

    // CAP-22: how Find and the case list search this database (by word with SQL Server's full-text indexes, else by
    // substring), said once it's current; the check fills the cache, so the first search doesn't wait for it.
    try
    {
        var search = await scope.ServiceProvider.GetRequiredService<IFullTextSearch>().RefreshAsync();
        app.Logger.LogInformation("{Search}{Detail}", search.Label, search.Detail is null ? "" : $" ({search.Detail})");
    }
    catch (Exception ex) when (ex is not OperationCanceledException)
    {
        app.Logger.LogWarning(ex, "Couldn't check SQL Server's full-text search; Find and the case list search by substring until it can.");
    }

    // C18: after the back-fills above (their writes are audited), RowHashUpgradeHostedService records the hash of every
    // record that matches its trail and makes the record check strict. BUG-644: not here, before the app serves: on a
    // large database it held the first start past IIS's start-up limit.

    // Seed system roles (from code) and migrate the file-based AD mapping into the DB on first run,
    // then prime the in-memory role directory so authentication resolves permissions immediately.
    var roleMapping = scope.ServiceProvider
        .GetRequiredService<Microsoft.Extensions.Options.IOptions<IncidentManager.Infrastructure.Security.RoleMappingOptions>>().Value;
    await IncidentManager.Infrastructure.Persistence.RoleSeeder.SeedAsync(db, clock, roleMapping);
    scope.ServiceProvider.GetRequiredService<IRoleDirectory>().Invalidate();

    // Prime the user directory mirror from any seeded/known users so ids resolve to names immediately.
    scope.ServiceProvider.GetRequiredService<IUserDirectory>().Invalidate();
}

// Now the schema exists, re-read the DB settings provider so any persisted operational overrides
// apply from the first request (its initial load may have run before the table existed).
(app.Configuration as Microsoft.Extensions.Configuration.IConfigurationRoot)?.Reload();

// S-02: the DB settings provider ignores any AppSettings row whose key is not an editable operational
// setting, so a tampered/injected row can never override server-side config (connection strings, auth
// mode, signing keys, the SIEM endpoint/token). Such a row can't be written through the audited
// AdminSettingsService — its presence is a tamper signal. Surface it once, post-reload: a Critical log
// line plus a non-blocking 5002 event on the SIEM stream.
{
    var rejectedKeys = IncidentManager.Infrastructure.Configuration.DbSettingsConfigurationProvider.RejectedKeys;
    if (rejectedKeys.Count > 0)
    {
        using var alertScope = app.Services.CreateScope();
        var logger = alertScope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("Security.Settings");
        var sink = alertScope.ServiceProvider.GetService<IncidentManager.Application.Security.ISecurityEventSink>();
        foreach (var key in rejectedKeys)
        {
            logger.LogCritical(
                "Non-whitelisted setting override present in AppSettings and ignored on load: {Key}. " +
                "This row bypassed the audited settings write path — investigate for tampering.", key);
            sink?.Emit(IncidentManager.Application.Security.SecurityEvents.RejectedSettingOverride(key));
        }
    }
}

// CAP-05: relay sign-in settings that can't be used together (or half a username and password) stop every email until
// fixed; say so at startup as well as on Diagnostics, and warn of a password left in plain text.
{
    var email = app.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<IncidentManager.Infrastructure.Notifications.EmailOptions>>().Value;
    var mailLog = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Email.SignIn");
    if (IncidentManager.Infrastructure.Notifications.SmtpSignIn.Problem(email) is { } problem)
        mailLog.LogError("The mail relay sign-in can't be used, so no email is sent until it's fixed: {Problem}", problem);
    foreach (var warning in IncidentManager.Infrastructure.Notifications.SmtpSignIn.Warnings(email))
        mailLog.LogWarning("{Warning}", warning);
}

// --- HTTP pipeline ---
if (!app.Environment.IsDevelopment())
{
    // FR-12: on an unhandled exception, capture the correlation id and hand off to the branded /Error page
    // with it in the query string. The page renders interactively (Routes is InteractiveServer), so the
    // cascading HttpContext — and thus TraceIdentifier — is null there; passing the id via the query is the
    // reliable way to show a Request ID for support. Development still gets the developer exception page.
    app.UseExceptionHandler(errorApp => errorApp.Run(async context =>
    {
        var id = System.Diagnostics.Activity.Current?.Id ?? context.TraceIdentifier;
        // BUG-213: an API caller (a SOAR playbook) gets an error it can act on, not a redirect to an HTML page.
        if (context.Request.Path.StartsWithSegments("/api"))
        {
            context.Response.StatusCode = StatusCodes.Status500InternalServerError;
            await context.Response.WriteAsJsonAsync(new { error = "An unexpected server error. Quote the ref when reporting it.", @ref = id });
            return;
        }
        context.Response.Redirect($"/Error?ref={Uri.EscapeDataString(id)}");
    }));
    app.UseHsts();
    app.UseHttpsRedirection();
}

// Friendly page for authenticated-but-unprovisioned users (U-28). A page's [Authorize(Policy)] is
// enforced at the Blazor endpoint, so a signed-in user with no mapped AD-group role gets a bare 403
// before any component renders (the <NotAuthorized> in Routes.razor never runs for endpoint denials).
// Turn that specific 403 into a redirect to /access-denied, which shows who they're signed in as and
// what to do. Scoped to page GETs: the Blazor circuit endpoints, non-GETs, and the target itself are
// left alone so we can't loop or disrupt the websocket.
app.UseStatusCodePages(context =>
{
    var http = context.HttpContext;
    if (http.Response.StatusCode == StatusCodes.Status403Forbidden
        && HttpMethods.IsGet(http.Request.Method)
        && !http.Request.Path.StartsWithSegments("/_blazor")
        && !http.Request.Path.StartsWithSegments("/access-denied"))
    {
        // F-18: stream the authorization denial (best-effort, non-blocking).
        var siem = http.RequestServices.GetService<IncidentManager.Application.Security.ISecurityEventSink>();
        siem?.Emit(IncidentManager.Application.Security.SecurityEvents.AuthorizationDenied(
            http.User?.Identity?.Name ?? "anonymous",
            http.User?.FindFirst(System.Security.Claims.ClaimTypes.Upn)?.Value,
            http.Request.Path.Value ?? ""));

        // S-22: pass the refused path so the page can say which permission it needs (display only, never a link).
        // CAP-09: an API caller (a feed pull, an import's status) keeps its 403: a redirect to a page is no answer for it.
        if (!http.Request.Path.StartsWithSegments("/api"))
            http.Response.Redirect("/access-denied?from=" + Uri.EscapeDataString(http.Request.Path.Value ?? ""));
    }
    // A browser asking for a page CaseBook doesn't have gets the friendly not-found page instead of a blank
    // one. Only HTML page GETs: API calls, downloads, static files and the circuit keep their plain 404.
    else if (http.Response.StatusCode == StatusCodes.Status404NotFound
        && HttpMethods.IsGet(http.Request.Method)
        && http.Request.Headers.Accept.ToString().Contains("text/html", StringComparison.OrdinalIgnoreCase)
        && !Path.HasExtension(http.Request.Path.Value)
        && !http.Request.Path.StartsWithSegments("/_blazor")
        && !http.Request.Path.StartsWithSegments("/_framework")
        && !http.Request.Path.StartsWithSegments("/api")
        && !http.Request.Path.StartsWithSegments("/export")
        && !http.Request.Path.StartsWithSegments("/not-found"))
    {
        http.Response.Redirect("/not-found?from=" + Uri.EscapeDataString(http.Request.Path.Value ?? ""));
    }
    return Task.CompletedTask;
});

// CAP-45: every request timed by its route for Diagnostics; a slow one is logged (5903). First, so it times the rest.
app.UseMiddleware<IncidentManager.Web.Ops.RequestTimingMiddleware>();
app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseStaticFiles();
app.UseAuthentication();
// S-25: someone blocked gets no further than this, on a page, an endpoint or the circuit's connection.
app.UseMiddleware<BlockedAccessMiddleware>();
app.UseMiddleware<UserMirrorMiddleware>();
app.UseMiddleware<IncidentManager.Web.Security.SignInProtocolMiddleware>();
app.UseAuthorization();
app.UseAntiforgery();
// After auth so the limiter partitions per authenticated user (F-13).
app.UseRateLimiter();

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

// --- H-09: health probes (anonymous — the default FallbackPolicy would otherwise 401 the monitor) ---
// Liveness: process is up and the pipeline responds; runs no dependency checks.
app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false }).AllowAnonymous();
// Readiness: DB + evidence-store reachable. The default response writer emits just the status word
// ("Healthy"/"Unhealthy") with 200/503 — no per-check names, paths, or exception detail.
var readyOptions = new HealthCheckOptions { Predicate = c => c.Tags.Contains("ready") };
// Not rate-limited (CAP-37 review): behind a proxy every probe shares one address, so a flood of /health from anyone
// would 429 the load balancer's own readiness probe and take every node out of rotation. SharedRead already bounds the
// slow reads behind them.
app.MapHealthChecks("/health", readyOptions).AllowAnonymous();
app.MapHealthChecks("/health/ready", readyOptions).AllowAnonymous();
// CAP-18: alarms for a monitoring tool: "Healthy" or "Degraded", always 200 (the word, never the status code, carries
// it, so nothing reads it as the node being down). No detail: which alarm is up is on Diagnostics and in the SIEM.
app.MapHealthChecks("/health/alarms", new HealthCheckOptions
{
    Predicate = c => c.Tags.Contains(IncidentManager.Web.HealthChecks.AlarmsHealthCheck.Tag),
    ResultStatusCodes =
    {
        [Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Healthy] = 200,
        [Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Degraded] = 200,
        [Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Unhealthy] = 200,
    },
}).AllowAnonymous().RequireRateLimiting("health");

// E-03b: the deployment branding logo for branded emails. Anonymous — mail clients fetch it without a
// session, and it is only the org's branding image (no case data). 404 when no logo is configured.
app.MapGet("/branding/logo", async (IncidentManager.Application.Abstractions.IReportBrandingStore branding, CancellationToken ct) =>
{
    var logo = await branding.GetLogoAsync(ct);
    return logo is null ? Results.NotFound() : Results.File(logo.Bytes, logo.ContentType);
}).AllowAnonymous();

// --- E-39: agenda calendar (ICS) feeds ---
// Shared builder: the caller's due, open after-action items as an iCalendar document.
static async Task<string> BuildAgendaIcsAsync(
    IncidentManager.Application.Work.AgendaService agenda, IConfiguration cfg, IncidentManager.Application.Abstractions.IClock clock,
    string userId, CancellationToken ct)
{
    var items = await agenda.GetFeedItemsAsync(userId, ct);
    var baseUrl = (cfg["App:BaseUrl"] ?? "").TrimEnd('/');
    var events = items.Select(i => new IncidentManager.Application.Work.IcsEvent(
        Uid: $"{i.ActionItemId}@casebook",
        StartUtc: i.DueAtUtc!.Value,
        Summary: $"[{i.CaseNumber}] {i.Title}",
        Description: i.CaseTitle,
        Url: baseUrl.Length == 0 ? null : $"{baseUrl}/cases/{i.CaseId}",
        Overdue: i.DueAtUtc!.Value < clock.UtcNow));
    return IncidentManager.Application.Work.IcsWriter.Write("CaseBook: my tasks", events, clock.UtcNow);
}

// Authenticated one-shot download for the signed-in user (import into any calendar).
app.MapGet("/agenda/agenda.ics", async (IncidentManager.Application.Work.AgendaService agenda,
    IncidentManager.Application.Abstractions.ICurrentUser user, IConfiguration cfg,
    IncidentManager.Application.Abstractions.IClock clock, CancellationToken ct) =>
{
    var ics = await BuildAgendaIcsAsync(agenda, cfg, clock, user.UserId, ct);
    return Results.File(System.Text.Encoding.UTF8.GetBytes(ics), "text/calendar", "casebook-agenda.ics");
}).RequireAuthorization(Policies.ViewCases);

// Subscribable live feed — token-authenticated (the token IS the credential), so anonymous. Disabled
// (404) until Agenda:FeedKey is configured; a forged, reset, expired (S-12) or role-less owner's token is also
// 404. Exposes only that user's own task titles + case numbers. Served inline so calendar clients can poll it.
app.MapGet("/agenda/feed.ics", async (string? token, IncidentManager.Application.Work.AgendaFeedService feeds,
    IncidentManager.Application.Work.AgendaService agenda, IConfiguration cfg,
    IncidentManager.Application.Abstractions.IClock clock, CancellationToken ct) =>
{
    if (await feeds.ResolveAsync(token, ct) is not { } userId)
        return Results.NotFound();
    var ics = await BuildAgendaIcsAsync(agenda, cfg, clock, userId, ct);
    return Results.Text(ics, "text/calendar", System.Text.Encoding.UTF8);
}).AllowAnonymous().RequireRateLimiting("downloads");

// --- Evidence download (streamed, records a chain-of-custody event) ---
IncidentManager.Web.Security.EvidenceUploadEndpoints.MapEvidenceUploads(app);   // PROD-56: large uploads in parts

IncidentManager.Web.Security.EvidenceDownloadEndpoints.MapEvidenceDownloads(app);   // the file, and PROD-58's safe zip
IncidentManager.Web.Security.EvidencePackageEndpoints.MapEvidencePackages(app);   // CAP-12: many files in one zip, for hand-over

// --- Inline evidence image (U-40): renders a linked screenshot as a timeline thumbnail ---
// Same need-to-know enforcement as the download (OpenAsync scopes to ForUser cases). Restricted to
// image/* so this can't be used to fetch arbitrary evidence unlogged; served INLINE (no attachment
// filename). Passive thumbnail views are deliberately NOT recorded — neither a C-05 access-log row nor
// (S-03) a chain-of-custody "Downloaded" event: opening the Timeline tab must not flood the access log
// or fabricate custody entries. The explicit Download button remains the logged, custody-recorded access.
app.MapGet("/evidence/{id:guid}/inline", async (Guid id, EvidenceService evidence, CancellationToken ct) =>
{
    Stream stream;
    // REV-64: an unknown or invisible id, or a thumbnail whose file is missing, is a 404 (it's an <img>), not an
    // unhandled error logged on every render and redirected to the HTML error page.
    try { (_, stream) = await evidence.OpenAsync(id, recordDownload: false, ct: ct); }
    catch (Exception ex) when (ex is IncidentManager.Application.Common.NotFoundException or FileNotFoundException or DirectoryNotFoundException
                                   or IncidentManager.Application.Abstractions.EvidenceKeyUnavailableException
                                   or System.Security.Cryptography.CryptographicException)   // BUG-712: a header that doesn't read
    {
        return Results.NotFound();
    }

    // S-04: this path renders bytes in the browser (no attachment disposition), so trust the ACTUAL
    // bytes, not the stored/client Content-Type. Sniff the header and serve only a genuine raster image,
    // with the sniffed type — an SVG (active content) or a mislabeled file is refused, so stored content
    // can't ride this endpoint as script even if the CSP were relaxed.
    var header = new byte[12];
    var read = await stream.ReadAsync(header, ct);
    var sniffed = IncidentManager.Application.Evidence.ImageSniffer.RasterContentType(header.AsSpan(0, read));
    if (sniffed is null || !stream.CanSeek)
    {
        await stream.DisposeAsync();
        return Results.NotFound();
    }
    stream.Position = 0; // rewind past the sniffed header before streaming the file
    return Results.File(stream, sniffed); // sniffed type, no download name => inline rendering
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("thumbnails");   // REV-62

// --- Report download ---
app.MapGet("/reports/{id:guid}", async (Guid id, IncidentManager.Application.Reporting.ReportService reports,
    IncidentManager.Application.Access.IAccessLogService access, CancellationToken ct) =>
{
    (IncidentManager.Domain.Entities.Report, Stream) opened;
    try { opened = await reports.OpenAsync(id, ct); }
    catch (IncidentManager.Application.Common.NotFoundException) { return Results.NotFound(); }   // REV-64
    catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
    {
        return Results.Problem("This report's file is missing from the report store. Nothing was downloaded; " +
            "generate the report again, or ask an administrator to restore it.", statusCode: StatusCodes.Status404NotFound);
    }
    catch (IncidentManager.Application.Reporting.ReportService.ReportFileAlteredException ex)
    {
        // BUG-69: never hand over bytes that don't match what was generated; say why instead.
        return Results.Problem(ex.Message, statusCode: StatusCodes.Status409Conflict, title: "Report file altered");
    }
    catch (IncidentManager.Application.Abstractions.EvidenceKeyUnavailableException ex)
    {
        // PROD-57: the file is fine; its key isn't available on this server (administrators have been alerted).
        return Results.Problem(ex.Message, statusCode: StatusCodes.Status503ServiceUnavailable);
    }
    var (report, stream) = opened;
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.ReportDownload,
        report.CaseId, report.FileName, report.Id, ct);
    var contentType = report.Format == IncidentManager.Domain.Enums.ReportFormat.Pdf
        ? "application/pdf"
        : "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    return Results.File(stream, contentType, report.FileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- E-07: per-case entity-graph export as a STIX 2.1 bundle (shareable investigation graph) ---
// Need-to-know scoped by the service (ForUser); 404 for a case the caller can't see. Audited as an Export
// (C-05) — case data leaving the system. Plain JSON attachment (no JS).
app.MapGet("/cases/{id:guid}/graph.stix.json", async (Guid id,
    IncidentManager.Application.Export.StixExportService stix,
    IncidentManager.Application.Access.IAccessLogService access, CancellationToken ct) =>
{
    var result = await stix.BuildAsync(id, ct);
    if (result is null) return Results.NotFound();
    var json = System.Text.Json.JsonSerializer.Serialize(result.Bundle,
        new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
    var fileName = $"case-{result.CaseNumber}-graph.stix.json";
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, id, fileName, null, ct);
    return Results.File(System.Text.Encoding.UTF8.GetBytes(json), "application/json", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- Campaign rollup export (E-29): the cross-case rollup for the campaign a case belongs to, as JSON ---
// Need-to-know scoped by the service (ForUser walk); 404 for a case the caller can't see. Audited as an
// Export (C-05) — campaign data leaving the system. Plain JSON attachment (no JS).
app.MapGet("/campaigns/{id:guid}/rollup.json", async (Guid id,
    IncidentManager.Application.Campaigns.CampaignService campaigns,
    IncidentManager.Application.Access.IAccessLogService access, CancellationToken ct) =>
{
    var rollup = await campaigns.GetRollupAsync(id, ct);
    if (rollup is null) return Results.NotFound();
    var anchorNumber = rollup.Members.FirstOrDefault(m => m.CaseId == rollup.AnchorCaseId)?.CaseNumber
                       ?? rollup.AnchorCaseId.ToString();
    var json = System.Text.Json.JsonSerializer.Serialize(rollup,
        new System.Text.Json.JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
        });
    var fileName = $"campaign-{anchorNumber}-rollup.json";
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, id, fileName, null, ct);
    return Results.File(System.Text.Encoding.UTF8.GetBytes(json), "application/json", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- Metrics export for board / regulatory reporting packs (E-11) ---
// Scoped to the caller's visible cases via DashboardService; plain CSV attachment (no JS).
app.MapGet("/export/metrics.csv", async (
    string? exercises,
    string? team,
    IncidentManager.Application.Dashboards.DashboardService dashboard,
    IncidentManager.Application.Admin.TeamService teams,
    IncidentManager.Application.Access.IAccessLogService access,
    IClock clock, CancellationToken ct) =>
{
    // BUG-326: with exercises when the overview that links here includes them, so the CSV says what the page said.
    var withExercises = string.Equals(exercises, "true", StringComparison.OrdinalIgnoreCase);
    // CAP-36: and the team the overview was filtered to, read as the Cases list reads team= (after need-to-know).
    var scope = await teams.ScopeAsync(team, ct);
    var metrics = await dashboard.GetAsync(withExercises, withSlaHistory: true, scope, ct);
    var teamLabel = scope.IsAny ? null : scope.Unowned ? "No team"
        : (await teams.FindByKeyAsync(team, ct))?.Name ?? "(no such team)";
    var csv = IncidentManager.Application.Dashboards.MetricsCsv.Build(metrics, clock.UtcNow, withExercises, teamLabel);
    // BUG-531: download names carry Gregorian digits whatever the server culture (here and the exports below).
    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"incident-metrics-{clock.UtcNow.UtcDateTime:yyyyMMdd-HHmm}.csv");
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null, fileName, null, ct);
    return Results.File(ExcelCsv(csv), "text/csv", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- PROD-12: the Legal/Privacy obligations register. Legal doesn't use the app — this CSV is their interface.
// Need-to-know scoped by the service; access-logged and rate-limited like every export. ---
app.MapGet("/export/legal-register.csv", async (
    IncidentManager.Application.Compliance.LegalRegisterService register,
    IncidentManager.Application.Access.IAccessLogService access,
    ISeverityLabels severityLabels, IClock clock, CancellationToken ct) =>
{
    var rows = await register.BuildAsync(ct);
    // The organization's labels, as the register page shows them, not the enum names.
    var labels = new IncidentManager.Application.Cases.MilestoneLabels(IncidentManager.Web.Components.Shared.Ui.Label,
        severityLabels.For, IncidentManager.Web.Components.Shared.Ui.Label, IncidentManager.Web.Components.Shared.Ui.Label);
    var csv = IncidentManager.Application.Compliance.LegalRegisterService.ToCsv(rows, clock.UtcNow, labels);
    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"legal-obligations-register-{clock.UtcNow.UtcDateTime:yyyyMMdd-HHmm}.csv");
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null, fileName, null, ct);
    return Results.File(ExcelCsv(csv), "text/csv", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- E-31: quarterly program-metrics report as a two-period CSV (board / exam packs). Need-to-know scoped by
// the service; access-logged and rate-limited like every export. ---
app.MapGet("/export/program-report.csv", async (
    int year, int quarter, bool? exercises,
    IncidentManager.Application.Dashboards.ProgramReportService program,
    IncidentManager.Application.Access.IAccessLogService access,
    IncidentManager.Application.Abstractions.ISeverityLabels sevLabels,
    CancellationToken ct) =>
{
    if (IncidentManager.Application.Dashboards.ProgramPeriod.TryCreate(year, quarter) is not { } period)
        return Results.BadRequest("Unknown quarter.");
    var report = await program.BuildAsync(period, exercises ?? false, ct);
    // The organization's classification labels, as the program report page shows them, not the built-in names.
    var csv = IncidentManager.Application.Dashboards.ProgramReportService.ToCsv(report,
        IncidentManager.Web.Components.Shared.Ui.Label, sevLabels.For);
    var fileName = $"program-report-{period.Year}-Q{period.Quarter}.csv";
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null, fileName, null, ct);
    return Results.File(ExcelCsv(csv), "text/csv", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- Improvement-action register (E-26/PROD-41): the cross-case follow-up register as CSV, honouring the
// page's scope + exercise filters (free-text search is deliberately not a URL parameter — it would land in
// request logs). Need-to-know scoped by LessonsService; access-logged like every export. Plain attachment.
app.MapGet("/export/improvement-actions.csv", async (
    string? scope, bool? exercises, string? team,
    IncidentManager.Application.Lessons.LessonsService lessons,
    IncidentManager.Application.Admin.TeamService teams,
    IncidentManager.Application.Access.IAccessLogService access,
    IClock clock, CancellationToken ct) =>
{
    var filter = new IncidentManager.Application.Lessons.RegisterFilter(
        IncidentManager.Domain.Common.EnumNames.TryParse<IncidentManager.Application.Lessons.RegisterScope>(scope, out var s, ignoreCase: true)   // BUG-592
            ? s : IncidentManager.Application.Lessons.RegisterScope.Open,
        null, exercises ?? false, await teams.ScopeAsync(team, ct));   // CAP-36 review: the page's team filter
    var csv = await lessons.ExportRegisterCsvAsync(filter, ct);
    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"improvement-actions-{clock.UtcNow.UtcDateTime:yyyyMMdd-HHmm}.csv");
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null, fileName, null, ct);
    return Results.File(ExcelCsv(csv), "text/csv", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- CAP-17: the Cases list as CSV, every case its filters match. The same URL filter as the page, read by the page's own
// parser (C2), through CaseService.ListAsync a page at a time (ForUser, need-to-know), bounded at 10,000 cases (a cut said in
// the file). A search comes as qref, held for this user by the page, so its text stays out of the URL; a plain q (the page's
// own URL) is read too. Access log and SIEM 5304; plain attachment.
app.MapGet("/export/cases.csv", async (HttpContext http,
    IncidentManager.Application.Cases.CaseService cases,
    IncidentManager.Web.Services.ExportSearchRefs searchRefs,
    IncidentManager.Application.Abstractions.ICurrentUser user,
    IncidentManager.Application.Sla.ISlaTargetsProvider sla,
    IncidentManager.Application.Abstractions.ISeverityLabels sevLabels,
    IncidentManager.Application.Access.IAccessLogService access,
    IncidentManager.Application.Admin.TeamService teams,
    IClock clock, CancellationToken ct) =>
{
    var query = http.Request.Query;
    var filter = IncidentManager.Web.Components.Shared.CaseListQuery.Parse(k => query.TryGetValue(k, out var v) ? v.ToString() : null);
    if (query.TryGetValue("qref", out var qref))
    {
        if (searchRefs.Read(user.UserId, qref.ToString()) is not { } search)
            return Results.Text("This export link has expired. Export again from the Cases page.", statusCode: StatusCodes.Status410Gone);
        filter.Search = search;
    }
    var (items, truncated) = await IncidentManager.Application.Cases.CaseListCsv.CollectAsync(cases, filter, ct: ct);
    var teamNames = (await teams.ListAsync(ct)).ToDictionary(t => t.Id, t => t.Name);   // CAP-36: the team column
    var targets = sla.Current;
    var now = clock.UtcNow;
    var csv = IncidentManager.Application.Cases.CaseListCsv.Build(items, now, truncated,
        IncidentManager.Web.Components.Shared.Ui.Label, IncidentManager.Web.Components.Shared.Ui.Label, sevLabels.For,
        c => IncidentManager.Application.Sla.SlaPolicy.Evaluate(c.Severity, c.Phase, c.DetectedAtUtc, c.ContainedAtUtc, c.ResolvedAtUtc,
                targets, now, c.Classification, c.ContainmentNotNeeded, c.Origin) is { State: not IncidentManager.Application.Sla.SlaState.NoTarget } st
            ? IncidentManager.Web.Components.Shared.Ui.SlaLabel(st.State) : "",
        id => id is { } t ? teamNames.GetValueOrDefault(t, "") : "");
    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"cases-{now.UtcDateTime:yyyyMMdd-HHmm}.csv");
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null,
        string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{fileName} ({items.Count} cases{(truncated ? ", cut" : "")})"), null, ct);
    return Results.File(ExcelCsv(csv), "text/csv", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- CAP-27: the Indicators page as CSV, every indicator its filters match, whatever the verdict, with case counts and each
// case's number and verdict. The page's filter, read by the page's own function (C2), through IndicatorService (ForUser: a
// restricted case's occurrences stay out, as on the page); bounded at 50,000 indicators (a cut said in the file). A search
// comes as qref, held for this user by the page, so an indicator value never rides in the URL (C7). Access log and SIEM
// 5304; plain attachment.
app.MapGet("/export/indicators.csv", async (HttpContext http,
    IncidentManager.Application.Intel.IndicatorService indicators,
    IncidentManager.Web.Services.ExportSearchRefs searchRefs,
    IncidentManager.Application.Abstractions.ICurrentUser user,
    IncidentManager.Application.Access.IAccessLogService access,
    IClock clock, CancellationToken ct) =>
{
    var query = http.Request.Query;
    string? search = null;
    if (query.TryGetValue("qref", out var qref))
    {
        if (searchRefs.Read(user.UserId, qref.ToString()) is not { } held)
            return Results.Text("This export link has expired. Export again from the Indicators page.", statusCode: StatusCodes.Status410Gone);
        search = held;
    }
    var filter = IncidentManager.Web.Components.Shared.IndicatorQuery.Parse(k => query.TryGetValue(k, out var v) ? v.ToString() : null, search);
    var export = await indicators.ExportAsync(filter, ct: ct);
    var now = clock.UtcNow;
    var csv = IncidentManager.Application.Intel.IndicatorCsv.Build(export.Rows, now, export.Truncated);
    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"indicators-{now.UtcDateTime:yyyyMMdd-HHmm}.csv");
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null,
        string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{fileName} ({export.Rows.Count} indicators{(export.Truncated ? ", cut" : "")})"), null, ct);
    return Results.File(ExcelCsv(csv), "text/csv", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- Malicious-IOC blocklist feed (E-13): curated confirmed IOCs across the caller's visible cases ---
// Flat CSV to push to SIEM / firewalls / EDR — closes the detection loop. Need-to-know scoped by the
// service (joins to ForUser cases); ViewCases-gated like the metrics export. Plain attachment (no JS).
app.MapGet("/export/iocs.csv", async (
    IncidentManager.Application.Export.IocFeedService feed,
    IncidentManager.Application.Access.IAccessLogService access,
    IClock clock, CancellationToken ct) =>
{
    var iocs = await feed.GetFeedAsync(since: null, ct: ct);   // CAP-09: bounded (C10), a cut said in the file
    var csv = IncidentManager.Application.Export.IocFeedCsv.Build(iocs, clock.UtcNow);
    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"malicious-iocs-{clock.UtcNow.UtcDateTime:yyyyMMdd-HHmm}.csv");
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null, fileName, null, ct);
    return Results.File(System.Text.Encoding.UTF8.GetBytes(csv), "text/csv", fileName);   // no BOM: machines read it (BUG-168)
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- Per-case audit-trail export (E-24): the hash-chained trail for one case, filtered, as CSV ---
// Scoped: the caller must be able to view the case (need-to-know), mirroring the workspace Audit tab.
// UTC is the exported truth; `to` is inclusive to the end of that day. Plain attachment (no JS).
app.MapGet("/export/case-audit.csv", async (
    string? @case, string? actor, string? action, string? entity, string? from, string? to,
    IncidentManager.Application.Cases.CaseService cases, IncidentManager.Application.Integrity.IntegrityService integrity,
    IncidentManager.Application.Access.IAccessLogService access, HttpContext http, ILoggerFactory logs,
    IClock clock, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(@case) || !await cases.CanViewAsync(@case, ct))
        return Results.NotFound();

    var inv = System.Globalization.CultureInfo.InvariantCulture;
    var styles = System.Globalization.DateTimeStyles.None;

    var filter = new IncidentManager.Application.Integrity.AuditQueryFilter
    {
        CaseNumber = @case,
        Actor = string.IsNullOrWhiteSpace(actor) ? null : actor,
        Action = IncidentManager.Domain.Common.EnumNames.OrNull<IncidentManager.Domain.Enums.AuditAction>(action),   // BUG-592: "99" isn't an action
        EntityType = string.IsNullOrWhiteSpace(entity) ? null : entity,
        FromUtc = DateOnly.TryParse(from, inv, styles, out var fd)
            ? new DateTimeOffset(fd.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero) : null,
        ToUtc = DateOnly.TryParse(to, inv, styles, out var td)
            ? new DateTimeOffset(td.ToDateTime(TimeOnly.MaxValue), TimeSpan.Zero) : null
    };

    var safe = @case.Replace('/', '-').Replace('\\', '-');
    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"case-audit-{safe}-{clock.UtcNow.UtcDateTime:yyyyMMdd-HHmm}.csv");
    // BUG-155: logged against the case, so the access log's case and "restricted only" filters find it.
    var caseId = await cases.FindIdByNumberAsync(@case, ct);
    // CAP-32: streamed as it's read (REV-65: says so when it's cut; CAP-03: at the end too), recorded as it begins.
    return Results.Stream(async output =>
    {
        var written = await integrity.WriteCsvAsync(filter, output, ExportRowLimit,
            (_, _) => access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, caseId, fileName, null, CancellationToken.None),
            null, ct);
        if (written.TimedOut) AbortStoppedExport(http, logs, fileName, written);
    }, "text/csv", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- CAP-03: the whole audit trail (every case the caller can see, and configuration for oversight), filtered, as CSV ---
// The Integrity page's export, as the per-case one: the same policy as the page, need-to-know scoped by the service
// (ScopedAuditLog), the cut said at the top and the end, the access log and SIEM 5304. CAP-32: streamed as it's read, up to
// 1,000,000 rows, within a time limit. `key` is one setting's history (Administration's "History" link). UTC; `to`
// inclusive to the end of that day. Plain attachment (no JS).
app.MapGet("/export/audit.csv", async (
    string? @case, string? actor, string? action, string? entity, string? key, string? from, string? to,
    IncidentManager.Application.Cases.CaseService cases, IncidentManager.Application.Integrity.IntegrityService integrity,
    IncidentManager.Application.Access.IAccessLogService access, HttpContext http, ILoggerFactory logs,
    IClock clock, CancellationToken ct) =>
{
    var inv = System.Globalization.CultureInfo.InvariantCulture;
    var styles = System.Globalization.DateTimeStyles.None;

    var filter = new IncidentManager.Application.Integrity.AuditQueryFilter
    {
        CaseNumber = string.IsNullOrWhiteSpace(@case) ? null : @case.Trim(),
        Actor = string.IsNullOrWhiteSpace(actor) ? null : actor,
        Action = IncidentManager.Domain.Common.EnumNames.OrNull<IncidentManager.Domain.Enums.AuditAction>(action),   // BUG-592
        EntityType = string.IsNullOrWhiteSpace(entity) ? null : entity,
        SettingKey = string.IsNullOrWhiteSpace(key) ? null : key,
        FromUtc = DateOnly.TryParse(from, inv, styles, out var fd)
            ? new DateTimeOffset(fd.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero) : null,
        ToUtc = DateOnly.TryParse(to, inv, styles, out var td)
            ? new DateTimeOffset(td.ToDateTime(TimeOnly.MaxValue), TimeSpan.Zero) : null
    };

    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"audit-trail-{clock.UtcNow.UtcDateTime:yyyyMMdd-HHmm}.csv");
    // BUG-155: one case's slice is logged against it (a case the caller can't see has no id, and its file holds nothing).
    var caseId = filter.CaseNumber is { } number ? await cases.FindIdByNumberAsync(number, ct) : null;
    return Results.Stream(async output =>
    {
        var written = await integrity.WriteCsvAsync(filter, output, ExportRowLimit,
            (_, _) => access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, caseId, fileName, null, CancellationToken.None),
            null, ct);
        if (written.TimedOut) AbortStoppedExport(http, logs, fileName, written);
    }, "text/csv", fileName);
}).RequireAuthorization(Policies.ViewCases).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- Access-log export (C-05): the out-of-chain read/access telemetry, filtered, as CSV ---
// Administer-gated like the console; UTC times; `to` inclusive to end of day. CAP-32: streamed as it's read, up to 1,000,000
// rows (a cut said at the top and the end), within a time limit. Plain attachment (no JS).
app.MapGet("/export/access-log.csv", (
    string? actor, string? @case, string? type, string? restricted, string? from, string? to,
    IncidentManager.Application.Access.IAccessLogService access, HttpContext http, ILoggerFactory logs, IClock clock, CancellationToken ct) =>
{
    var inv = System.Globalization.CultureInfo.InvariantCulture;
    var styles = System.Globalization.DateTimeStyles.None;

    var filter = new IncidentManager.Application.Access.AccessLogFilter
    {
        Actor = string.IsNullOrWhiteSpace(actor) ? null : actor,
        CaseNumber = string.IsNullOrWhiteSpace(@case) ? null : @case,
        AccessType = IncidentManager.Domain.Common.EnumNames.OrNull<IncidentManager.Domain.Enums.AccessType>(type),   // BUG-592
        RestrictedOnly = string.Equals(restricted, "true", StringComparison.OrdinalIgnoreCase),
        FromUtc = DateOnly.TryParse(from, inv, styles, out var fd)
            ? new DateTimeOffset(fd.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero) : null,
        ToUtc = DateOnly.TryParse(to, inv, styles, out var td)
            ? new DateTimeOffset(td.ToDateTime(TimeOnly.MaxValue), TimeSpan.Zero) : null
    };

    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"access-log-{clock.UtcNow.UtcDateTime:yyyyMMdd-HHmm}.csv");
    return Results.Stream(async output =>
    {
        // BUG-132: pulling the access log is itself an access, recorded with the slice that was pulled (as it begins).
        var written = await access.WriteCsvAsync(filter, output, ExportRowLimit,
            (_, _) => access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null,
                IncidentManager.Application.Access.AccessLogCsv.ExportLabel(fileName, filter), null, CancellationToken.None),
            null, ct);
        if (written.TimedOut) AbortStoppedExport(http, logs, fileName, written);
    }, "text/csv", fileName);
}).RequireAuthorization(Policies.Administer).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- CAP-15: the access review (Roles & access) as CSV: broad access, restricted cases, known users and working API
// tokens, with the last recorded review. Administer-gated like the page; the access log and SIEM 5304, rate-limited and
// refusing passive loads like every export. Plain attachment (no JS). ---
app.MapGet("/export/access-review.csv", async (
    IncidentManager.Application.Admin.AccessReviewService review,
    IncidentManager.Application.Access.IAccessLogService access,
    IClock clock, CancellationToken ct) =>
{
    var built = await review.BuildAsync(ct);
    var last = await review.GetLastReviewAsync(ct);
    var csv = IncidentManager.Application.Admin.AccessReviewService.ToCsv(built, last, clock.UtcNow);
    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"access-review-{clock.UtcNow.UtcDateTime:yyyyMMdd-HHmm}.csv");
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null, fileName, null, ct);
    return Results.File(ExcelCsv(csv), "text/csv", fileName);
}).RequireAuthorization(Policies.Administer).RequireRateLimiting("downloads").RefusePassiveLoads();

// --- Compliance evidence bundle (C-01): audit-chain segment + covering seals + verification, zipped ---
// Administer-gated: the package contains the whole cross-case audit record (including before/after
// values that can reference restricted-case fields), so it aligns with the existing integrity ops.
// The export is recorded in the audit trail by the service. Dates are yyyy-MM-dd (UTC); `to` inclusive.
app.MapGet("/export/compliance-bundle.zip", async (
    string? from, string? to,
    IncidentManager.Application.Compliance.ComplianceBundleService bundles,
    IncidentManager.Application.Access.IAccessLogService access,
    IClock clock, CancellationToken ct) =>
{
    var inv = System.Globalization.CultureInfo.InvariantCulture;
    var styles = System.Globalization.DateTimeStyles.None;
    var today = clock.UtcNow.UtcDateTime.Date;

    var fromDate = DateOnly.TryParse(from, inv, styles, out var fd)
        ? fd : new DateOnly(today.Year, 1, 1);           // default: start of the current year
    var toDate = DateOnly.TryParse(to, inv, styles, out var td)
        ? td : DateOnly.FromDateTime(today);             // default: today

    var fromUtc = new DateTimeOffset(fromDate.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
    var toUtc = new DateTimeOffset(toDate.ToDateTime(TimeOnly.MaxValue), TimeSpan.Zero); // inclusive end of day

    // BUG-256: built into a temp file (removed when the response is done), not in memory.
    var temp = new FileStream(Path.Combine(Path.GetTempPath(), $"casebook-bundle-{Guid.NewGuid():N}.zip"), FileMode.CreateNew,
        FileAccess.ReadWrite, FileShare.None, 81920, FileOptions.DeleteOnClose | FileOptions.Asynchronous);
    try
    {
        var (fileName, _) = await bundles.WriteAsync(fromUtc, toUtc, temp, ct);
        temp.Position = 0;
        await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null, fileName, null, ct);
        return Results.File(temp, "application/zip", fileName);
    }
    catch
    {
        await temp.DisposeAsync();
        throw;
    }
}).RequireAuthorization(Policies.Administer).RequireRateLimiting("downloads").RefusePassiveLoads();

// X-07: download the editable-configuration "seed pack" as a signed, versioned JSON bundle. The export
// is audited inside the service; SysAdmin-only like the other admin exports.
app.MapGet("/export/config-bundle.json", async (
    IncidentManager.Application.Config.ConfigBundleService config, CancellationToken ct) =>
{
    var export = await config.ExportAsync(ct);
    return Results.File(export.Content, "application/json", export.FileName);
}).RequireAuthorization(Policies.Administer).RequireRateLimiting("downloads").RefusePassiveLoads();

// CAP-19: the backup set (OPERATIONS.md §1) as JSON for backup jobs and restore drills: the database's name and every path
// with what was found there. Paths and metadata only, never key material. Administer, like Diagnostics; access-logged.
app.MapGet("/export/backup-manifest.json", async (
    IncidentManager.Web.Ops.BackupSetReader backupSet,
    IncidentManager.Application.Access.IAccessLogService access,
    IClock clock, CancellationToken ct) =>
{
    var set = await backupSet.ReadAsync(ct);
    var json = IncidentManager.Web.Ops.BackupManifest.Build(set, Environment.MachineName,
        IncidentManager.Application.Updates.AppVersionInfo.Display);
    var fileName = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"backup-manifest-{clock.UtcNow.UtcDateTime:yyyyMMdd-HHmm}.json");
    await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, null, fileName, null, ct);
    return Results.File(json, "application/json", fileName);
}).RequireAuthorization(Policies.Administer).RequireRateLimiting("downloads").RefusePassiveLoads();

// PROD-47: Word report templates — the starter template, and a profile's uploaded template (to edit and re-upload).
// Administer-gated like the other admin downloads; plain attachments.
app.MapGet("/export/report-template-starter.docx",
    (IncidentManager.Application.Reporting.IReportTemplateEngine templates) =>
        Results.File(templates.Starter(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "casebook-report-template-starter.docx"))
    .RequireAuthorization(Policies.Administer).RequireRateLimiting("downloads").RefusePassiveLoads();
app.MapGet("/export/report-template-starter-lessons.docx",
    (IncidentManager.Application.Reporting.IReportTemplateEngine templates) =>
        Results.File(templates.LessonsStarter(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "casebook-lessons-template-starter.docx"))
    .RequireAuthorization(Policies.Administer).RequireRateLimiting("downloads").RefusePassiveLoads();
app.MapGet("/export/report-templates/{id:guid}", async (Guid id,
    IncidentManager.Application.Admin.ReportTemplateService templates, CancellationToken ct) =>
    await templates.GetFileAsync(id, ct) is { } t
        ? Results.File(t.Bytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", t.FileName)
        : Results.NotFound())
    .RequireAuthorization(Policies.Administer).RequireRateLimiting("downloads").RefusePassiveLoads();
// PROD-47: a template filled with one case's data, to check it before anyone generates with it. Not stored as a
// report; the download is recorded in the access log as an export of that case's data.
app.MapGet("/export/report-templates/{id:guid}/preview", async (Guid id, Guid caseId,
    IncidentManager.Application.Reporting.ReportService reports,
    IncidentManager.Application.Access.IAccessLogService access, CancellationToken ct) =>
{
    try
    {
        var (fileName, bytes, _) = await reports.PreviewTemplateAsync(id, caseId, ct);
        await access.RecordArtifactAsync(IncidentManager.Domain.Enums.AccessType.Export, caseId, $"Word template preview: {fileName}", id, ct);
        return Results.File(bytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", fileName);
    }
    catch (InvalidOperationException) { return Results.NotFound(); }
}).RequireAuthorization(Policies.Administer).RequireRateLimiting("downloads").RefusePassiveLoads();

// PROD-33: programmatic case import. A producer (an XSIAM/SOAR playbook, a script) POSTs a case-import
// document; it is validated and STAGED as a pending import for a human to review and confirm in CaseBook —
// the API never writes case state directly (the human gate). Requires EditCases (the caller authenticates as
// a principal in the right role); rate-limited like the exports. Converges with PROD-05.
app.MapPost("/api/import/cases", async (
    HttpRequest request,
    IncidentManager.Application.Import.CaseImportService import,
    CancellationToken ct) =>
{
    // S-20: an import document is text; cap it well under the server default (~30 MB) so a producer bug or a
    // hostile token holder can't push huge bodies through the parser. Oversize → 413 before the body is read.
    const long maxImportBytes = 5 * 1024 * 1024;
    if (request.ContentLength > maxImportBytes)
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    if (request.HttpContext.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
        limit.MaxRequestBodySize = maxImportBytes;
    using var reader = new StreamReader(request.Body);
    string json;
    // BUG-213: a body sent without Content-Length (chunked) meets the limit as it's read.
    try { json = await reader.ReadToEndAsync(ct); }
    catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
    {
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }

    var parsed = IncidentManager.Application.Import.CaseImportService.Parse(json);
    if (!parsed.Ok)
        return Results.BadRequest(new { error = parsed.Error });
    // CAP-14: a case id and a detection case id that name different cases.
    if (await import.CheckTargetAsync(parsed.Document!, ct) is { } conflict)
        return Results.BadRequest(new { error = conflict });
    // CAP-35: a v2 history that breaks R4's time checks (out of order, before detection, in the future) is refused here.
    if (import.CheckHistory(parsed.Document!) is { } badHistory)
        return Results.BadRequest(new { error = badHistory });

    // BUG-217: a retry of a submission still waiting for review returns that one (200), not a second (201).
    var (id, preview, alreadyQueued) = await import.SubmitOnceAsync(json, parsed.Document!, ct);
    var body = new
    {
        pendingImportId = id,
        status = "pending",
        duplicate = alreadyQueued,
        message = alreadyQueued
            ? "Already queued for review: this identical document is waiting to be confirmed, so it wasn't queued again."
            : "Accepted for review. A human must confirm this import in CaseBook before anything is written.",
        itemCount = preview.IncludedItemCount,
        warnings = preview.Warnings
    };
    return alreadyQueued ? Results.Ok(body) : Results.Created($"/cases/import?pending={id}", body);
}).RequireAuthorization(new AuthorizeAttribute
{
    Policy = Policies.EditCases,
    AuthenticationSchemes = ApiKeyAuthenticationHandler.SchemeName
}).RequireRateLimiting("downloads");

// CAP-13: what became of a submission, for the token that sent it (or one that reviews imports, EditCases): pending,
// applied (with the case's number and id when the token can see the case) or rejected. 404 for an id it may not see, as
// for one that doesn't exist. Any valid token may ask; what it sees is the service's to decide. The guid constraint keeps
// /schema below its own route.
app.MapGet("/api/import/cases/{pendingImportId:guid}", async (Guid pendingImportId,
    IncidentManager.Application.Import.CaseImportService import, CancellationToken ct) =>
    await import.GetSubmissionStatusAsync(pendingImportId, ct) is { } status
        ? Results.Ok(status)
        : Results.NotFound(new { error = "No submission with that id that this token may see." }))
    .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = ApiKeyAuthenticationHandler.SchemeName })
    .RequireRateLimiting("downloads");

// CAP-09: the IOC feed (CSV and STIX) for a firewall, an EDR or a threat-intel platform, signed in with an API token.
app.MapIocFeedApi();

// PROD-35: the machine-readable JSON Schema for the import format, so producers can validate/generate against
// it and editors can autocomplete. A public contract (no data), served anonymously and generated from the
// model so it can never drift from what the importer accepts.
app.MapGet("/api/import/cases/schema", () =>
        Results.Text(IncidentManager.Application.Import.CaseImportSchema.Build(), "application/json"))
    .AllowAnonymous().RequireRateLimiting("downloads");

await app.RunAsync();   // S6966: async host run

// BUG-168: a CSV people open in a spreadsheet starts with the UTF-8 byte-order mark, or Excel reads it as the local code
// page ("—" shows as "â€”", accented names garble). Not the IOC feed (blocking controls read it, and a BOM would spoil its
// first value) nor the compliance bundle's files (checked byte for byte).
// CAP-32 (C10): a streamed export that ran past its time limit is logged and its response aborted, so the browser shows
// the download as failed rather than saving a file that looks whole (its last line says it isn't, if it's kept anyway).
static void AbortStoppedExport(HttpContext http, ILoggerFactory logs, string fileName, IncidentManager.Application.Common.CsvStreamResult written)
{
    logs.CreateLogger("IncidentManager.Web.Exports").LogWarning(
        "Export {FileName} stopped after {Rows} rows: it ran past its time limit. Narrower ranges export faster.", fileName, written.Rows);
    http.Abort();
}

static byte[] ExcelCsv(string csv) => [.. System.Text.Encoding.UTF8.GetPreamble(), .. System.Text.Encoding.UTF8.GetBytes(csv)];
