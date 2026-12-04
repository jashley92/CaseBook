using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Cases;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace IncidentManager.Application.Admin;

/// <summary>One template's admin view: its metadata + tokens, defaults, current overrides and effective values.</summary>
public sealed record EmailTemplateView(
    string Id, string Title, string Description,
    IReadOnlyList<EmailToken> Tokens,
    string DefaultSubject, string DefaultBody,
    string EffectiveSubject, string EffectiveBody,
    bool IsOverridden, string? CtaLabel, string Stamp = "");

/// <summary>
/// Reads and writes the admin-editable email templates (E-03b). Overrides are stored as
/// <c>EmailTemplate:{id}:{Subject|Body}</c> rows in the same audited settings table as operational settings
/// and taxonomy labels, so each edit is attributable and hash-chained. A value equal to the built-in default
/// is removed rather than stored (so reset = revert to code default). A write reloads configuration so the
/// composer picks up the change at runtime with no restart. Mirrors <see cref="TaxonomyAdminService"/>.
/// </summary>
public sealed class EmailTemplateAdminService
{
    // BUG-460: both are stored in AppSettings.Value, which holds 8,000 characters (AppSettingConfiguration); a longer
    // limit let a body through to the column check, which refused it with an internal message.
    private const int ValueColumnLength = 8000;
    private const int MaxSubjectLength = 200;
    private const int MaxBodyLength = ValueColumnLength;

    private readonly IAppDbContextFactory _factory;
    private readonly IClock _clock;
    private readonly ICurrentUser _user;
    private readonly ISettingsReloader _reloader;
    private readonly ISecurityEventSink? _siem;   // CAP-06

    public EmailTemplateAdminService(IAppDbContextFactory factory, IClock clock, ICurrentUser user, ISettingsReloader reloader,
        ISecurityEventSink? siem = null)
    {
        _factory = factory;
        _clock = clock;
        _user = user;
        _reloader = reloader;
        _siem = siem;
    }

    public async Task<IReadOnlyList<EmailTemplateView>> GetAllAsync(CancellationToken ct = default)
    {
        using var db = _factory.CreateDbContext();
        var overrides = await db.AppSettings.AsNoTracking()
            .Where(s => s.Key.StartsWith(EmailTemplateCatalog.KeyPrefix))
            .ToDictionaryAsync(s => s.Key, s => s.Value, StringComparer.OrdinalIgnoreCase, ct);

        return EmailTemplateCatalog.Templates.Select(t => View(t, overrides)).ToList();
    }

    public async Task<EmailTemplateView> GetAsync(string id, CancellationToken ct = default)
    {
        var def = EmailTemplateCatalog.ById(id) ?? throw new InvalidOperationException($"'{id}' is not a known email template.");
        using var db = _factory.CreateDbContext();
        var overrides = await db.AppSettings.AsNoTracking()
            .Where(s => s.Key == EmailTemplateCatalog.SubjectKey(def.Id) || s.Key == EmailTemplateCatalog.BodyKey(def.Id))
            .ToDictionaryAsync(s => s.Key, s => s.Value, StringComparer.OrdinalIgnoreCase, ct);
        return View(def, overrides);
    }

    private static EmailTemplateView View(EmailTemplateDefinition t, IReadOnlyDictionary<string, string?> overrides)
    {
        overrides.TryGetValue(EmailTemplateCatalog.SubjectKey(t.Id), out var subjOv);
        overrides.TryGetValue(EmailTemplateCatalog.BodyKey(t.Id), out var bodyOv);
        var subj = string.IsNullOrWhiteSpace(subjOv) ? null : subjOv;
        var body = string.IsNullOrWhiteSpace(bodyOv) ? null : bodyOv;
        return new EmailTemplateView(
            t.Id, t.Title, t.Description, t.Tokens,
            t.DefaultSubject, t.DefaultBodyHtml,
            subj ?? t.DefaultSubject, body ?? t.DefaultBodyHtml,
            IsOverridden: subj is not null || body is not null,
            t.CtaLabel, StampOf(subjOv, bodyOv));
    }

    // BUG-396: the stored overrides the editor opened with (a hash: a body can be 8,000 characters).
    private static string StampOf(string? subject, string? body) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes((subject ?? "") + "" + (body ?? ""))));

    /// <summary>Saves a template's subject + body. A value equal to the default is stored as no override. Audited.
    /// REV-27 / BUG-396: <paramref name="expectedStamp"/> is the template's <see cref="EmailTemplateView.Stamp"/> when the
    /// editor opened; the save writes the whole template, so one someone changed since is refused. Null skips the check
    /// (a config import).</summary>
    public async Task SaveAsync(string id, string subject, string body, string? expectedStamp = null, CancellationToken ct = default)
    {
        AdminActionPermissions.Require<EmailTemplateAdminService>(_user);
        var def = EmailTemplateCatalog.ById(id) ?? throw new InvalidOperationException($"'{id}' is not a known email template.");
        subject = (subject ?? "").Trim();
        body = (body ?? "").Trim();
        if (subject.Length == 0) throw new ArgumentException("Enter a subject.");
        if (subject.Length > MaxSubjectLength) throw new ArgumentException($"Subject must be {MaxSubjectLength} characters or fewer.");
        if (body.Length > MaxBodyLength) throw new ArgumentException($"Body must be {MaxBodyLength} characters or fewer.");
        // CAP-42: a token this email doesn't fill went out as a gap, and a brace left open went out as written.
        if (EmailTemplateCheck.Check(def, subject, body) is { Count: > 0 } problems)
            throw new ArgumentException(problems.Count == 1 ? problems[0].Message
                : $"{problems[0].Message} The template has {problems.Count - 1} more problem{(problems.Count == 2 ? "" : "s")} with its tokens.");

        using var db = _factory.CreateDbContext();
        var subjectKey = EmailTemplateCatalog.SubjectKey(def.Id);
        var bodyKey = EmailTemplateCatalog.BodyKey(def.Id);
        var rows = await db.AppSettings.Where(s => s.Key == subjectKey || s.Key == bodyKey).ToListAsync(ct);
        AppSetting? Row(string key) => rows.FirstOrDefault(r => string.Equals(r.Key, key, StringComparison.OrdinalIgnoreCase));
        if (expectedStamp is not null && !string.Equals(StampOf(Row(subjectKey)?.Value, Row(bodyKey)?.Value), expectedStamp, StringComparison.Ordinal))
            throw new InvalidOperationException($"Someone changed the email template \"{def.Title}\" since you opened it, so nothing was saved: " +
                "it would have undone that. Reload the page, then make your change again.");

        var subjectAdded = UpsertOrClear(db, Row(subjectKey), subjectKey, subject, def.DefaultSubject);
        var bodyAdded = UpsertOrClear(db, Row(bodyKey), bodyKey, body, def.DefaultBodyHtml);   // both always run
        var added = subjectAdded || bodyAdded;
        try { await db.SaveChangesAsync(ct); }
        // BUG-437: an override this changes or removes went between the read above and this save (the context reports
        // it as a ConcurrentEditException, whose message is about cases).
        catch (ConcurrentEditException ex)
        {
            throw new InvalidOperationException($"Someone changed the email template \"{def.Title}\" since you opened it, so nothing was saved: " +
                "it would have undone that. Reload the page, then make your change again.", ex);
        }
        catch (DbUpdateException ex) when (added)
        {
            // BUG-393: another administrator's first override of this template was saved between the read above and this
            // insert (the unique index refused it).
            using var recheck = _factory.CreateDbContext();
            if (await recheck.AppSettings.AnyAsync(s => s.Key == subjectKey || s.Key == bodyKey, ct))
                throw new InvalidOperationException($"Another administrator saved the email template \"{def.Title}\" at the same moment, " +
                    "so nothing was saved. Reload the page to see their change, then make yours again.", ex);
            throw;
        }
        // CAP-06: saved, so streamed before the reload (which can report it isn't in effect yet). The template's id, not its text.
        _siem.ReferenceDataChanged(_user, ReferenceDataKinds.EmailTemplate, def.Id, ReferenceDataAction.Changed);
        _reloader.ReloadOrThrow();   // BUG-270
    }

    /// <summary>Removes both overrides so the template reverts to its built-in default. Audited; no-op if unset.
    /// <paramref name="expectedStamp"/> is the template's <see cref="EmailTemplateView.Stamp"/> when the page loaded: a
    /// reset from a page opened before a colleague's save would delete their wording for good (the audit keeps only the
    /// id), so it is refused, as SaveAsync does. Null skips the check.</summary>
    public async Task ResetAsync(string id, string? expectedStamp = null, CancellationToken ct = default)
    {
        AdminActionPermissions.Require<EmailTemplateAdminService>(_user);
        var def = EmailTemplateCatalog.ById(id) ?? throw new InvalidOperationException($"'{id}' is not a known email template.");
        // BUG-437: an override another reset or save removed meanwhile makes the context refuse the delete (as a
        // ConcurrentEditException) and roll it all back, so go again from a fresh read; nothing left means it's reset.
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                await ResetOnceAsync(def, expectedStamp, ct);
                return;
            }
            catch (ConcurrentEditException) when (attempt < 2) { }
        }
    }

    private async Task ResetOnceAsync(EmailTemplateDefinition def, string? expectedStamp, CancellationToken ct)
    {
        using var db = _factory.CreateDbContext();
        var subjectKey = EmailTemplateCatalog.SubjectKey(def.Id);
        var bodyKey = EmailTemplateCatalog.BodyKey(def.Id);
        var rows = await db.AppSettings.Where(s => s.Key == subjectKey || s.Key == bodyKey).ToListAsync(ct);
        if (rows.Count == 0) return;
        string? Value(string key) => rows.FirstOrDefault(r => string.Equals(r.Key, key, StringComparison.OrdinalIgnoreCase))?.Value;
        // A change landing between this read and the delete fails the delete; the retry reads again and is refused here.
        if (expectedStamp is not null && !string.Equals(StampOf(Value(subjectKey), Value(bodyKey)), expectedStamp, StringComparison.Ordinal))
            throw new InvalidOperationException($"Someone changed the email template \"{def.Title}\" since you opened it, so it wasn't reset: " +
                "that would have deleted their change. Reload the page, then reset it again if you still want to.");
        db.AppSettings.RemoveRange(rows);
        await db.SaveChangesAsync(ct);
        _siem.ReferenceDataChanged(_user, ReferenceDataKinds.EmailTemplate, $"{def.Id} (reset to the built-in)", ReferenceDataAction.Changed);   // CAP-06
        _reloader.ReloadOrThrow();   // BUG-270
    }

    // Stores the value, unless it equals the built-in default (then any existing override row is removed). True when a
    // row was added.
    private bool UpsertOrClear(IAppDbContext db, AppSetting? existing, string key, string value, string defaultValue)
    {
        if (string.Equals(value, defaultValue, StringComparison.Ordinal))
        {
            if (existing is not null) db.AppSettings.Remove(existing);
            return false;
        }
        if (existing is null)
        {
            db.AppSettings.Add(new AppSetting { Key = key, Value = value, UpdatedAtUtc = _clock.UtcNow, UpdatedBy = _user.UserId });
            return true;
        }
        existing.Value = value;
        existing.UpdatedAtUtc = _clock.UtcNow;
        existing.UpdatedBy = _user.UserId;
        return false;
    }
}
