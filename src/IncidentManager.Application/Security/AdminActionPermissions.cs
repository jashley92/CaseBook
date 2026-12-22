using System.Runtime.CompilerServices;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Access;
using IncidentManager.Application.Admin;
using IncidentManager.Application.ApiTokens;
using IncidentManager.Application.Compliance;
using IncidentManager.Application.Integrity;
using IncidentManager.Domain.Enums;

namespace IncidentManager.Application.Security;

/// <summary>
/// F-23: the admin/config sibling of <see cref="Cases.CaseActionPermissions"/>. The one reviewed source of
/// truth for the <see cref="Permission"/> each admin/config <em>write</em> requires, asserted at the service
/// boundary via <see cref="Require{TService}"/> — belt-and-suspenders behind the <c>Administer</c> page
/// policy, and the guarantee any future non-UI caller (a management API, bulk-config import, scripted
/// seeding) inherits for free.
/// <para>
/// Keys are <c>Service.Method</c>. Reads are mostly absent: several (active templates, data elements,
/// report profiles, the effective taxonomy) feed ordinary case pages, so they are never gated here. The exception
/// is the administrator-only oversight reads (the compliance bundle, the access log, every API token), mapped so
/// a future non-UI caller can't reach them without <c>Administer</c>. A write with no entry fails closed, and a
/// unit test asserts every public method on the <see cref="GuardedServices"/> is either mapped or explicitly
/// read-only, so a newly added write can't ship unguarded.
/// </para>
/// </summary>
public static class AdminActionPermissions
{
    /// <summary>The admin/config services whose writes are asserted here (the unit test walks these).</summary>
    public static readonly IReadOnlyList<Type> GuardedServices =
    [
        typeof(AdminSettingsService), typeof(CaseTemplateService), typeof(DataElementService), typeof(CaseOutcomeService),
        typeof(EmailTemplateAdminService), typeof(NotificationRuleService), typeof(ReportProfileService), typeof(ReportTemplateService),
        typeof(RoleService), typeof(StageGateService), typeof(TaxonomyAdminService), typeof(IntegrityService),
        typeof(Config.ConfigBundleService), typeof(ComplianceBundleService), typeof(IAccessLogService),
        typeof(ApiTokenService), typeof(AccessReviewService), typeof(RetentionReviewService), typeof(OffboardingService), typeof(CaseRemovalService),
        typeof(Search.FullTextAdminService),
        typeof(TeamService),   // CAP-36
        typeof(AccessBlockService),   // S-25
    ];

    public static readonly IReadOnlyDictionary<string, Permission> Required =
        new Dictionary<string, Permission>(StringComparer.Ordinal)
        {
            // Operational settings (A-02)
            [Key<AdminSettingsService>(nameof(AdminSettingsService.SetAsync))] = Permission.Administer,
            [Key<AdminSettingsService>(nameof(AdminSettingsService.ResetAsync))] = Permission.Administer,
            [Key<AdminSettingsService>(nameof(AdminSettingsService.DiscoverDomainsAsync))] = Permission.Administer,   // CAP-28 discovery

            // Roles & AD-group mapping
            [Key<RoleService>(nameof(RoleService.CreateRoleAsync))] = Permission.Administer,
            [Key<RoleService>(nameof(RoleService.UpdateRoleAsync))] = Permission.Administer,
            [Key<RoleService>(nameof(RoleService.DeleteRoleAsync))] = Permission.Administer,
            [Key<RoleService>(nameof(RoleService.AddMappingAsync))] = Permission.Administer,
            [Key<RoleService>(nameof(RoleService.RemoveMappingAsync))] = Permission.Administer,

            // Reference data & templates
            [Key<DataElementService>(nameof(DataElementService.SaveAsync))] = Permission.Administer,
            [Key<CaseOutcomeService>(nameof(CaseOutcomeService.SaveAsync))] = Permission.Administer,          // HR-01
            [Key<CaseOutcomeService>(nameof(CaseOutcomeService.SetArchivedAsync))] = Permission.Administer,
            [Key<CaseOutcomeService>(nameof(CaseOutcomeService.DeleteAsync))] = Permission.Administer,
            [Key<TeamService>(nameof(TeamService.CreateAsync))] = Permission.Administer,                      // CAP-36
            [Key<TeamService>(nameof(TeamService.UpdateAsync))] = Permission.Administer,
            [Key<TeamService>(nameof(TeamService.SetActiveAsync))] = Permission.Administer,
            [Key<DataElementService>(nameof(DataElementService.SetArchivedAsync))] = Permission.Administer,
            [Key<DataElementService>(nameof(DataElementService.DeleteAsync))] = Permission.Administer,
            [Key<CaseTemplateService>(nameof(CaseTemplateService.CreateAsync))] = Permission.Administer,
            [Key<CaseTemplateService>(nameof(CaseTemplateService.UpdateAsync))] = Permission.Administer,
            [Key<CaseTemplateService>(nameof(CaseTemplateService.DeleteAsync))] = Permission.Administer,
            [Key<ReportProfileService>(nameof(ReportProfileService.CreateAsync))] = Permission.Administer,
            [Key<ReportProfileService>(nameof(ReportProfileService.UpdateAsync))] = Permission.Administer,
            [Key<ReportProfileService>(nameof(ReportProfileService.DeleteAsync))] = Permission.Administer,
            [Key<ReportTemplateService>(nameof(ReportTemplateService.UploadAsync))] = Permission.Administer,
            [Key<ReportTemplateService>(nameof(ReportTemplateService.ReplaceFileAsync))] = Permission.Administer,
            [Key<ReportTemplateService>(nameof(ReportTemplateService.RenameAsync))] = Permission.Administer,
            [Key<ReportTemplateService>(nameof(ReportTemplateService.SetActiveAsync))] = Permission.Administer,   // BUG-350
            [Key<ReportTemplateService>(nameof(ReportTemplateService.DeleteAsync))] = Permission.Administer,
            [Key<ReportTemplateService>(nameof(ReportTemplateService.SetLessonsDefaultAsync))] = Permission.Administer,
            [Key<StageGateService>(nameof(StageGateService.CreateAsync))] = Permission.Administer,
            [Key<StageGateService>(nameof(StageGateService.UpdateAsync))] = Permission.Administer,
            [Key<StageGateService>(nameof(StageGateService.DeleteAsync))] = Permission.Administer,
            [Key<TaxonomyAdminService>(nameof(TaxonomyAdminService.SetLabelAsync))] = Permission.Administer,
            [Key<TaxonomyAdminService>(nameof(TaxonomyAdminService.SetVisibilityOrderAsync))] = Permission.Administer,
            [Key<TaxonomyAdminService>(nameof(TaxonomyAdminService.ResetAsync))] = Permission.Administer,

            // Notification rules & email templates
            [Key<NotificationRuleService>(nameof(NotificationRuleService.SaveAsync))] = Permission.Administer,
            [Key<NotificationRuleService>(nameof(NotificationRuleService.SetArchivedAsync))] = Permission.Administer,
            [Key<NotificationRuleService>(nameof(NotificationRuleService.DeleteAsync))] = Permission.Administer,
            [Key<EmailTemplateAdminService>(nameof(EmailTemplateAdminService.SaveAsync))] = Permission.Administer,
            [Key<EmailTemplateAdminService>(nameof(EmailTemplateAdminService.ResetAsync))] = Permission.Administer,

            // Integrity ops: an on-demand seal. (SealIfDueAsync is the background job's system path — see the
            // read-only/system allowlist in the unit test.)
            [Key<IntegrityService>(nameof(IntegrityService.SealAsync))] = Permission.Administer,

            // Configuration bundle (S-18): import can grant roles and AD mappings; export carries the whole config.
            [Key<Config.ConfigBundleService>(nameof(Config.ConfigBundleService.ImportAsync))] = Permission.Administer,
            [Key<Config.ConfigBundleService>(nameof(Config.ConfigBundleService.ExportAsync))] = Permission.Administer,

            // Administrator-only oversight reads: behind Administer pages and endpoints, asserted here as well.
            [Key<ComplianceBundleService>(nameof(ComplianceBundleService.BuildAsync))] = Permission.Administer,
            [Key<ComplianceBundleService>(nameof(ComplianceBundleService.WriteAsync))] = Permission.Administer,   // BUG-256
            [Key<AccessReviewService>(nameof(AccessReviewService.BuildAsync))] = Permission.Administer,
            [Key<AccessReviewService>(nameof(AccessReviewService.GetLastReviewAsync))] = Permission.Administer,   // CAP-15
            [Key<AccessReviewService>(nameof(AccessReviewService.RecordReviewAsync))] = Permission.Administer,    // CAP-15
            // CAP-10: the retention review and its archive batch (each case through CaseService.SetArchivedAsync too).
            [Key<RetentionReviewService>(nameof(RetentionReviewService.BuildAsync))] = Permission.Administer,
            [Key<RetentionReviewService>(nameof(RetentionReviewService.ArchiveAsync))] = Permission.Administer,
            // CAP-30: the offboarding page: what a leaver holds, their tokens revoked, their calendar link voided.
            [Key<OffboardingService>(nameof(OffboardingService.BuildAsync))] = Permission.Administer,
            // Removing an archived case opened by mistake (or a bad import), undoing it, purging it.
            [Key<CaseRemovalService>(nameof(CaseRemovalService.ListAsync))] = Permission.Administer,
            [Key<CaseRemovalService>(nameof(CaseRemovalService.RemoveAsync))] = Permission.Administer,
            [Key<CaseRemovalService>(nameof(CaseRemovalService.RestoreAsync))] = Permission.Administer,
            [Key<CaseRemovalService>(nameof(CaseRemovalService.PurgeNowAsync))] = Permission.Administer,
            [Key<OffboardingService>(nameof(OffboardingService.RevokeTokensAsync))] = Permission.Administer,
            // S-25: blocking one person, and letting them back in; and who's blocked.
            [Key<AccessBlockService>(nameof(AccessBlockService.ListAsync))] = Permission.Administer,
            [Key<AccessBlockService>(nameof(AccessBlockService.BlockAsync))] = Permission.Administer,
            [Key<AccessBlockService>(nameof(AccessBlockService.LiftAsync))] = Permission.Administer,
            [Key<OffboardingService>(nameof(OffboardingService.VoidCalendarLinkAsync))] = Permission.Administer,
            [Key<IAccessLogService>(nameof(IAccessLogService.QueryAsync))] = Permission.Administer,
            [Key<IAccessLogService>(nameof(IAccessLogService.WriteCsvAsync))] = Permission.Administer,   // CAP-32: the export
            [Key<IAccessLogService>(nameof(IAccessLogService.ActorsAsync))] = Permission.Administer,
            [Key<ApiTokenService>(nameof(ApiTokenService.ListAllAsync))] = Permission.Administer,
            [Key<ApiTokenService>(nameof(ApiTokenService.CreateSystemAsync))] = Permission.Administer,
            // CAP-22: Diagnostics' "Create full-text indexes" (schema DDL on SQL Server).
            [Key<Search.FullTextAdminService>(nameof(Search.FullTextAdminService.CreateIndexesAsync))] = Permission.Administer,
        };

    /// <summary>
    /// Asserts the current user holds the permission mapped for <typeparamref name="TService"/>.<paramref name="action"/>.
    /// Fails closed: an unmapped action throws <see cref="InvalidOperationException"/>; a missing permission
    /// throws <see cref="ForbiddenException"/>.
    /// </summary>
    /// <param name="siem">When given, a refusal is streamed to the SIEM (S-19).</param>
    public static void Require<TService>(ICurrentUser user, ISecurityEventSink? siem = null, [CallerMemberName] string action = "")
    {
        var key = Key<TService>(action);
        if (!Required.TryGetValue(key, out var permission))
            throw new InvalidOperationException(
                $"No admin-action permission is defined for '{key}'. Add it to {nameof(AdminActionPermissions)}.");
        if (!user.Has(permission))
        {
            siem?.Emit(SecurityEvents.ActionRefused(user.UserId, user.UserPrincipalName, permission, key));
            throw new ForbiddenException(permission, key);
        }
    }

    public static string Key<TService>(string action) => Key(typeof(TService), action);

    public static string Key(Type service, string action) => $"{service.Name}.{action}";
}
