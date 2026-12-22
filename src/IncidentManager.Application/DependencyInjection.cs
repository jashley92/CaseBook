using FluentValidation;
using IncidentManager.Application.Cases;
using IncidentManager.Application.Content;
using IncidentManager.Application.Dashboards;
using IncidentManager.Application.Evidence;
using IncidentManager.Application.Integrity;
using IncidentManager.Application.Reporting;
using Microsoft.Extensions.DependencyInjection;

namespace IncidentManager.Application;

public static class DependencyInjection
{
    public static IServiceCollection AddApplication(this IServiceCollection services)
    {
        services.AddScoped<CaseService>();
        services.AddScoped<ActionItemCommentService>();      // append-only commentary on follow-up tasks
        services.AddScoped<Accounts.AccountDirectoryService>();   // BUG-416: account details from the directory
        services.AddScoped<Lessons.LessonsService>();         // E-26/PROD-41: post-incident review + improvement-action register
        services.AddScoped<Admin.AdminSettingsService>();
        services.AddScoped<Admin.RoleService>();
        services.AddScoped<Admin.CaseTemplateService>();
        services.AddScoped<Admin.ReportProfileService>();
        services.AddScoped<Admin.ReportTemplateService>();   // PROD-47: the Word template library
        services.AddScoped<Admin.StageGateService>();
        services.AddScoped<Admin.AccessReviewService>();
        services.AddScoped<Admin.CaseRemovalService>();     // an archived case removed by an administrator, restored or purged
        services.AddScoped<Admin.AccessBlockService>();   // S-25: blocking one person (Administer)
        services.AddScoped<Admin.AccessBlockUpkeep>();    // S-25: expiry, learned SIDs, AD-disabled blocks (the system)
        services.AddScoped<Admin.OffboardingService>();   // CAP-30: one page per leaver (Administer)
        services.AddScoped<Access.AccessLogRetention>();      // PROD-52: deletes access-log entries past retention
        services.AddScoped<Import.DecidedImportRetention>();  // CAP-31: clears decided imports' stored documents
        // BUG-591: finds role names with a comma at start-up, so every role list reads them whole.
        services.AddSingleton<Admin.LegacyRoleNameCheck>();
        services.AddHostedService(sp => sp.GetRequiredService<Admin.LegacyRoleNameCheck>());
        services.AddScoped<Admin.TaxonomyAdminService>();
        services.AddScoped<Admin.EmailTemplateAdminService>();
        services.AddScoped<Admin.DataElementService>();
        services.AddScoped<Admin.CaseOutcomeService>();    // HR-01: outcomes offered when closing a case
        services.AddScoped<Admin.TeamService>();           // CAP-36: teams that own cases (routing and filters only)
        services.AddScoped<Admin.NotificationRuleService>();          // PROD-07: per-jurisdiction deadline rules
        services.AddScoped<Compliance.NotificationDeadlineService>(); // PROD-07: per-case deadline evaluation
        services.AddScoped<Compliance.LegalRegisterService>();        // PROD-12: Legal/Privacy obligations register export
        services.AddScoped<Compliance.RetentionReviewService>();      // CAP-10: closed cases past retention, archived by a person
        services.AddScoped<Config.ConfigBundleService>();
        services.AddScoped<Import.CaseImportService>();    // PROD-31: structured case import (schema + importer)
        services.AddScoped<Import.PendingImportQueue>();   // CAP-01: the review queue on the Desk, the badge and the digest
        services.AddSingleton<Import.PendingImportSignal>();   // CAP-01: the queue changed, so the badges count again
        services.AddScoped<ApiTokens.ApiTokenService>();   // PROD-34: API-token auth (personal + system tokens)
        services.AddScoped<EvidenceService>();
        services.AddSingleton<EvidenceUploadSessions>();   // PROD-56: large uploads in progress (one instance)
        services.AddSingleton<EvidencePackageTickets>();   // CAP-12: evidence packages prepared and waiting to download
        services.AddScoped<DashboardService>();
        services.AddScoped<Work.MyWorkService>();
        services.AddScoped<Work.DeskService>();   // RD-16
        services.AddScoped<Search.FindService>();   // RD-20
        services.AddScoped<Search.FullTextAdminService>();   // CAP-22: Diagnostics' search row and its action
        services.AddScoped<Cases.CaseTabsService>();   // RD-21
        services.AddScoped<Work.TeamWorkloadService>();
        services.AddScoped<Work.AgendaService>();
        services.AddScoped<Work.AgendaFeedService>();
        services.AddScoped<Campaigns.CampaignService>();   // E-29: cross-case campaign rollup + export
        services.AddScoped<Views.SavedViewService>();      // PROD-09: named/shared case-queue filter views
        services.AddScoped<CaseShortcutService>();         // PROD-20: recent + pinned cases for the palette / My Work
        services.AddScoped<Activity.ActivityFeedService>();
        services.AddScoped<IntegrityService>();
        services.AddSingleton<Integrity.OnDemandVerificationGate>();   // S-20: one shared "Verify now" gate per process
        services.AddSingleton<Integrity.IntegrityCheckState>();        // BUG-257: the monitor carries on between cycles
        services.AddSingleton<Integrity.SealCopyStatus>();             // F-26: how each seal copy last fared, for Diagnostics
        // F-17: re-hashes evidence at rest and alarms on drift. Scoped (creates a DbContext per pass);
        // driven by the EvidenceIntegrityHostedService and reusable by a future "verify now" action.
        services.AddScoped<Integrity.EvidenceIntegrityVerifier>();
        services.AddSingleton<Integrity.EvidenceFileGate>();   // PROD-57: the re-check and the conversion take turns
        services.AddScoped<Compliance.ComplianceBundleService>();
        services.AddScoped<Export.IocFeedService>();
        services.AddScoped<Intel.IndicatorService>();        // PROD-10: cross-case indicator pivot
        services.AddScoped<Mitre.AttackCoverageService>();   // PROD-42: program-wide ATT&CK heatmap
        services.AddScoped<Dashboards.ProgramReportService>();  // E-31: quarterly program-metrics report
        services.AddScoped<Dashboards.VendorCasesService>();    // the Program overview's vendor-case panel
        services.AddScoped<Dashboards.NeedsActionService>();    // the Program overview's Needs action list and notification clocks
        services.AddScoped<Export.StixExportService>();   // E-07: per-case entity graph → STIX 2.1 bundle
        services.AddScoped<ReportService>();
        // E-03b: overdue after-action scan. Scoped (creates a DbContext per pass, driven by the hosted
        // service); the notify-once tracker is a singleton so "already reminded" survives between passes.
        services.AddScoped<Notifications.OverdueActionItemScanner>();
        services.AddScoped<Notifications.UndeliveredAlertService>();   // BUG-101
        // BUG-596/597: the one audience filter for notifications from user actions (CaseService), asking the directory
        // of record (ITokenOwnerCheck, when registered) as the reminder scans do.
        services.AddTransient<Notifications.ReminderAudience>();
        services.AddSingleton<Notifications.IOverdueActionItemTracker, Notifications.OverdueActionItemTracker>();
        // E-03d: due-soon after-action scan (fires ahead of the deadline). Same shape as the overdue scan;
        // a separate tracker so the "due soon" and "overdue" reminders for one item are independent episodes.
        services.AddScoped<Notifications.DueSoonActionItemScanner>();
        services.AddSingleton<Notifications.IDueSoonActionItemTracker, Notifications.DueSoonActionItemTracker>();
        // PROD-37: regulatory notification-deadline scan (the deadline-clock sibling of the two above). Scoped
        // (a DbContext + a scoped NotificationDeadlineService per pass); a singleton tracker so "already
        // reminded for this band" survives between passes, like the other reminder trackers.
        services.AddScoped<Notifications.NotificationDeadlineScanner>();
        services.AddSingleton<Notifications.IDeadlineReminderTracker, Notifications.DeadlineReminderTracker>();
        // PROD-38: stale-case nudge (open cases that have gone quiet past their severity's threshold). Same
        // shape as the reminder scanners above; a singleton tracker so "already nudged this quiet spell"
        // survives between passes and re-arms when the case sees new activity.
        services.AddScoped<Notifications.StaleCaseScanner>();
        services.AddSingleton<Notifications.IStaleCaseTracker, Notifications.StaleCaseTracker>();
        // PROD-39: per-user consolidated work digest. The preferences service backs the self-service opt-in;
        // the scanner assembles each subscriber's agenda and sends one grouped email on their cadence. Scoped
        // (DbContext + scoped AgendaService per pass); a singleton tracker so "already sent this period"
        // survives between passes.
        services.AddScoped<Notifications.UserNotificationPreferenceService>();
        services.AddScoped<Preferences.UserDisplayPreferenceService>();
        services.AddScoped<Notifications.DigestScanner>();
        services.AddSingleton<Notifications.IDigestTracker, Notifications.DigestTracker>();
        services.AddScoped<Notifications.ExecutiveReportScanner>();       // PROD-15: quarterly executive report email
        services.AddSingleton<Notifications.IExecutiveReportTracker, Notifications.ExecutiveReportTracker>();
        // CAP-10: the nightly retention count (Diagnostics) and the monthly email to Legal; counts only, never archives.
        services.AddScoped<Notifications.RetentionReviewScanner>();
        services.AddSingleton<Notifications.RetentionReviewState>();
        services.AddSingleton<Notifications.IRetentionReviewTracker, Notifications.RetentionReviewTracker>();

        services.AddSingleton<IMarkdownService, MarkdownService>();

        // Stage-gate evaluation is stateless (operates on a passed-in context), so a singleton is fine.
        services.AddSingleton<StageGates.IStageGateEvaluator, StageGates.StageGateEvaluator>();

        // App-wide latest-integrity-status holder for the tamper-alert banner (F-16). Singleton so the
        // background monitor and every circuit share one view of the chain's health.
        services.AddSingleton<Integrity.IIntegrityMonitor, Integrity.IntegrityMonitor>();

        // F-17: app-wide latest evidence-at-rest verification status, for the drift banner/panel. Singleton
        // so the background verifier and every circuit share one view.
        services.AddSingleton<Integrity.IEvidenceIntegrityMonitor, Integrity.EvidenceIntegrityMonitor>();

        services.AddScoped<IValidator<CreateCaseRequest>, CreateCaseValidator>();

        return services;
    }
}
