using IncidentManager.Application.Abstractions;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Infrastructure.Reporting;
using IncidentManager.Infrastructure.Security;
using IncidentManager.Infrastructure.Storage;
using IncidentManager.Infrastructure.Time;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IncidentManager.Infrastructure;

public static class DependencyInjection
{
    /// <summary>Registers persistence, security, storage and integrity services.</summary>
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration config)
    {
        services.Configure<EvidenceStoreOptions>(config.GetSection("EvidenceStore"));
        services.Configure<ReportOutputOptions>(config.GetSection("ReportOutput"));
        services.Configure<ReportBrandingOptions>(config.GetSection("ReportBranding"));
        services.Configure<ReportTemplateOptions>(config.GetSection("ReportTemplates"));   // PROD-47
        services.Configure<RoleMappingOptions>(config.GetSection("RoleMapping"));
        services.Configure<SealSigningOptions>(config.GetSection("Integrity"));
        services.Configure<Notifications.EmailOptions>(config.GetSection("Email"));
        services.Configure<Siem.SiemWebhookOptions>(config.GetSection("Siem:Webhook"));
        services.Configure<Siem.SiemSyslogOptions>(config.GetSection("Siem:Syslog"));
        services.Configure<Notifications.ChatOptions>(config.GetSection("Chat:Webhook"));

        // One sender that decides log-vs-send per message from the live options, so an administered
        // change to Email:Enabled / From / relay takes effect at runtime (A-08) without a restart.
        services.AddSingleton<IEmailSender, Notifications.EmailSender>();
        // BUG-576: backs off a mail relay or chat webhook that isn't answering, per target (shared by both senders).
        services.AddSingleton(_ => new Notifications.OutboundCircuit());
        // E-03b: renders branded HTML emails from admin-editable templates + the console theme.
        services.AddSingleton<IEmailComposer, Notifications.EmailComposer>();
        // PROD-16: per-user notification opt-downs, read by the singleton notifier (scope-per-lookup, like UserDirectory).
        services.AddSingleton<Application.Abstractions.INotificationPreferenceProvider, Notifications.NotificationPreferenceProvider>();
        services.AddSingleton<ICaseNotifications, Notifications.CaseNotifications>();
        services.AddSingleton<IExerciseEscalationPolicy, Notifications.ConfigurationExerciseEscalationPolicy>();   // BUG-100
        services.AddSingleton<IRelatedExclusionsProvider, Configuration.ConfigurationRelatedExclusions>();   // CAP-28 exclusions, read live
        services.AddSingleton<INotificationMarks, Notifications.DbNotificationMarks>();   // BUG-95: sent marks survive a restart
        services.AddSingleton<ICriticalAlertOutbox, Notifications.CriticalAlertOutbox>();   // BUG-101: retried alert emails
        // PROD-02: team-chat (Slack/Teams) broadcast channel. Default is a no-op; the Web project registers
        // the real HTTP-backed ChatWebhookNotifier (it needs IHttpClientFactory), which supersedes this.
        services.AddSingleton<IChatNotifier, Notifications.NullChatNotifier>();
        // F-16: raises the audit-chain tamper alarm (critical SIEM/log event + email distribution).
        services.AddSingleton<IIntegrityAlertNotifier, Notifications.IntegrityAlertNotifier>();
        // F-17: raises the evidence-at-rest drift alarm (same channels + shared recipient distribution).
        services.AddSingleton<IEvidenceIntegrityAlertNotifier, Notifications.EvidenceIntegrityAlertNotifier>();

        // F-18: outbound security-event stream. The queue enqueues (non-blocking); the Web-hosted
        // SecurityEventDispatcher fans out to the enabled transports. Syslog (CEF) lives here; the
        // webhook transport is registered in Web (it needs IHttpClientFactory).
        services.AddSingleton<Siem.ISecurityEventTransport, Siem.SyslogTransport>();
        services.AddSingleton<Siem.SecurityEventQueue>(sp => new Siem.SecurityEventQueue(
            sp.GetServices<Siem.ISecurityEventTransport>(),
            sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<Siem.SecurityEventQueue>>(),
            config.GetValue("Siem:QueueCapacity", 2048),
            sp.GetService<IDeliveryHealth>()));
        services.AddSingleton<Application.Security.ISecurityEventSink>(
            sp => sp.GetRequiredService<Siem.SecurityEventQueue>());

        // F-19: secret-resolution seam. Default is passthrough (secrets read literally from config/env);
        // enabling Secrets:CyberArk swaps in the CCP-backed provider that fetches @cyberark: references at
        // runtime so no secret need be stored in config. Opt-in and per-secret (a value stays literal unless
        // it is written as a reference).
        services.Configure<Secrets.CyberArkOptions>(config.GetSection("Secrets:CyberArk"));
        // Always registered so the Admin health panel can read it even when CyberArk is disabled.
        services.AddSingleton<ISecretResolutionHealth, SecretResolutionHealth>();
        // CAP-05 (ADR 0018): @protected: values (encrypted to a certificate in the store) open in front of either, so
        // a site without CyberArk still keeps its secrets out of plain text, and one with it can use both.
        if (config.GetValue("Secrets:CyberArk:Enabled", false))
            services.AddSingleton<Secrets.CyberArkCcpSecretProvider>();
        else
            services.AddSingleton<Secrets.PassthroughSecretProvider>();
        services.AddSingleton<ISecretProvider>(sp => new Secrets.ProtectedSecretProvider(
            config.GetValue("Secrets:CyberArk:Enabled", false)
                ? sp.GetRequiredService<Secrets.CyberArkCcpSecretProvider>()
                : sp.GetRequiredService<Secrets.PassthroughSecretProvider>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<Secrets.ProtectedSecretProvider>>()));
        // CAP-04: what each outbound channel's senders saw since start, for the Diagnostics card.
        services.AddSingleton<IDeliveryHealth, DeliveryHealth>();
        // CAP-29: each scheduled job's last run, next due and last error since start, for the Diagnostics table.
        services.AddSingleton<IJobStatus, JobStatus>();

        // Lets a settings write signal the configuration root to re-read the DB provider (A-08).
        services.AddSingleton<ISettingsReloader, Configuration.ConfigurationReloader>();
        services.AddSingleton<IServerSettingValues, Configuration.ServerSettingValues>();   // BUG-245

        services.AddSingleton<IClock, SystemClock>();
        // F-08: the organization's reporting time zone (calendar months on the dashboard), read live from config.
        services.AddSingleton<IOrganizationTimeZone, Time.ConfigurationOrganizationTimeZone>();
        // E-16: reads per-severity SLA targets from live config (appsettings + DB override) on demand.
        services.AddSingleton<Application.Sla.ISlaTargetsProvider, Sla.ConfigurationSlaTargetsProvider>();
        // PROD-07: reads the notification-deadline settings (incl. the on/off toggle) from live config on demand.
        services.AddSingleton<Application.Compliance.INotificationDeadlineSettingsProvider,
            Compliance.ConfigurationNotificationDeadlineSettingsProvider>();
        services.AddSingleton<Application.Abstractions.ISeverityLabels, Severities.ConfigurationSeverityLabels>();
        // X-02: admin-set taxonomy display labels, read live from config (same mechanism as severity labels).
        services.AddSingleton<Application.Abstractions.ITaxonomyDisplay, Taxonomy.ConfigurationTaxonomyDisplay>();
        services.AddSingleton<IChainKeyring, ChainKeyring>();   // F-25: empty unless Integrity:ChainKey:Enabled
        // F-27: optional extra seal copies, registered only when configured.
        services.Configure<SealCopyOptions>(config.GetSection("Integrity:SealCopies"));
        if (!string.IsNullOrWhiteSpace(config["Integrity:SealCopies:EmailTo"]))
            services.AddSingleton<IncidentManager.Application.Integrity.ISealCopier, EmailSealCopier>();
        if (!string.IsNullOrWhiteSpace(config["Integrity:SealCopies:TimestampAuthorityUrl"]))
            services.AddSingleton<IncidentManager.Application.Integrity.ISealCopier, TimestampSealCopier>();
        services.AddSingleton<IHashChainService, HashChainService>();
        services.AddSingleton<ICaseChangeNotifier, Realtime.CaseChangeNotifier>();
        services.AddSingleton<ICasePresenceService, Realtime.CasePresenceService>();
        services.AddSingleton<ISealSigner, RsaSealSigner>();
        // CAP-16: configuration-bundle keys trusted besides this server's own (Config:TrustedBundleKeys); none unless set.
        services.AddSingleton<ITrustedBundleKeys>(sp => new TrustedBundleKeys(sp.GetRequiredService<IConfiguration>()));
        services.AddSingleton<ISealStore, FileSealStore>();
        // PROD-57: the evidence key (Storage:Encryption); the stores encrypt new files with it once it's ready.
        services.Configure<EvidenceEncryptionOptions>(config.GetSection("Storage:Encryption"));
        services.AddSingleton<EvidenceKeyring>();
        services.AddSingleton<IEvidenceKeyring>(sp => sp.GetRequiredService<EvidenceKeyring>());
        services.AddSingleton<EvidenceConversionStatus>();
        services.AddSingleton<EvidenceConversion>();   // PROD-57: plain files stored before encryption, encrypted in batches
        services.AddSingleton<IEvidenceStore, FileEvidenceStore>();
        services.AddSingleton<IReportStore, FileReportStore>();
        services.AddScoped<ICaseContentPurger, Persistence.CaseContentPurger>();   // a removed case's purge
        services.AddSingleton<IReportBrandingStore, FileReportBrandingStore>();
        services.AddSingleton<IReportGenerator, ReportGenerator>();
        services.AddSingleton<Application.Reporting.IReportDiagrams, SkiaReportDiagrams>();   // PROD-46: attack chain + entity graph pictures
        services.AddSingleton<Application.Reporting.IReportTemplateEngine, WordTemplateEngine>();   // PROD-47
        services.AddSingleton<Application.Reporting.IReportTemplateStore, FileReportTemplateStore>();
        // S-25: one object answers for both, so the access blocks and the roles are always of one load.
        services.AddSingleton<Security.RoleDirectory>();
        services.AddSingleton<IRoleDirectory>(sp => sp.GetRequiredService<Security.RoleDirectory>());
        services.AddSingleton<IAccessBlocks>(sp => sp.GetRequiredService<Security.RoleDirectory>());
        services.AddSingleton<IUserDirectory, Security.UserDirectory>();
        // E-39: signs/validates the per-user agenda calendar (ICS) feed token. Stateless (HMAC over the
        // user id, keyed by Agenda:FeedKey); disabled until the secret is set.
        services.AddSingleton<IAgendaFeedTokens, Agenda.AgendaFeedTokenService>();

        services.AddScoped<AuditChainInterceptor>();
        // CAP-45: times every command for Diagnostics and logs a slow one (Diagnostics:SlowSqlMs), its text without values.
        services.AddSingleton<Application.Ops.PerformanceMonitor>();
        services.Configure<Application.Ops.PerformanceOptions>(config.GetSection("Diagnostics"));
        services.AddSingleton<SlowCommandInterceptor>();
        services.AddScoped<ICaseNumberGenerator>(sp => new CaseNumberGenerator(sp.GetRequiredService<IAppDbContextFactory>()));   // REV-20
        services.AddScoped<IAuditWriter, Security.AuditWriter>();

        // C-05 access/read log: policy reads live config (scope + window); the service records
        // out-of-chain view-sessions. Scoped so the recorder sees the current user.
        services.AddSingleton<Application.Access.IAccessLogPolicy, Access.ConfigurationAccessLogPolicy>();
        services.AddScoped<Application.Access.IAccessLogService, Access.AccessLogService>();

        var provider = config.GetValue<string>("Database:Provider") ?? "Sqlite";
        var connectionString = config.GetConnectionString("Default");

        // H-08: a context FACTORY, not a shared context. Blazor Server shares one DI scope for a whole
        // circuit, so a held context is used concurrently by components rendering in the same pass ->
        // "A second operation was started on this context" (DbContext isn't thread-safe). Services take
        // IAppDbContextFactory and create a short-lived context per operation instead. The factory is
        // registered scoped so the delegate's `sp` is the circuit's scoped provider and each created
        // context carries the scoped audit-chain interceptor (which reads the current user).
        void ConfigureProvider(IServiceProvider sp, DbContextOptionsBuilder options)
        {
            if (provider.Equals("SqlServer", StringComparison.OrdinalIgnoreCase))
            {
                options.UseSqlServer(
                    connectionString
                        ?? throw new InvalidOperationException("A SqlServer connection string is required."),
                    // Production migrations live in their own assembly (see AppDbContextFactory) so the
                    // startup MigrateAsync() applies the SQL Server set, not the SQLite dev set.
                    sql => sql.MigrationsAssembly(Persistence.AppDbContextFactory.SqlServerMigrationsAssembly));
            }
            else
            {
                options.UseSqlite(connectionString ?? "Data Source=App_Data/incidentmanager.db");
                // A long read no longer holds off every write (the "database is locked" flaky tests).
                options.AddInterceptors(new Persistence.SqliteWalInterceptor());
            }

            options.AddInterceptors(sp.GetRequiredService<AuditChainInterceptor>(), sp.GetRequiredService<SlowCommandInterceptor>());
        }

        services.AddDbContextFactory<AppDbContext>(ConfigureProvider, lifetime: ServiceLifetime.Scoped);
        services.AddScoped<IAppDbContextFactory, Persistence.AppDbContextFactoryAdapter>();
        services.AddScoped<ILedgerStatus, Persistence.SqlLedgerStatus>(); // E-10: shows whether the SQL Server ledger is on
        // CAP-22: full-text search on SQL Server: the status is kept app-wide, read through each scope's own context factory.
        services.AddSingleton<Persistence.FullTextStatusCache>();
        services.AddScoped<IFullTextSearch, Persistence.SqlFullTextSearch>();

        // A scoped context bridge for the few Infrastructure consumers that still resolve AppDbContext
        // directly and manage their own short scopes (RoleDirectory/UserDirectory create a scope per
        // refresh; AuditWriter runs inside one operation). They are not part of the
        // shared-context concurrency problem, so they keep a per-scope context unchanged.
        services.AddScoped<AppDbContext>(sp => sp.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContext());
        services.AddScoped<IAppDbContext>(sp => sp.GetRequiredService<AppDbContext>());

        return services;
    }
}
