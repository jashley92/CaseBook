using IncidentManager.Domain.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace IncidentManager.Infrastructure.Persistence.Configurations;

public sealed class ClassificationChangeConfiguration : IEntityTypeConfiguration<ClassificationChange>
{
    public void Configure(EntityTypeBuilder<ClassificationChange> b)
    {
        b.ToTable("ClassificationChanges");
        b.Property(x => x.RowHash).HasMaxLength(70);   // BUG-70
        b.Property(x => x.Reason).HasMaxLength(2000);
        b.Property(x => x.ChangedBy).HasMaxLength(200);
        b.HasIndex(x => x.CaseId);
    }
}

public sealed class StatusChangeConfiguration : IEntityTypeConfiguration<StatusChange>
{
    public void Configure(EntityTypeBuilder<StatusChange> b)
    {
        b.ToTable("StatusChanges");
        b.Property(x => x.RowHash).HasMaxLength(70);   // BUG-70
        b.Property(x => x.Reason).HasMaxLength(2000);
        b.Property(x => x.OutcomeKey).HasMaxLength(64);   // HR-01
        b.Property(x => x.ChangedBy).HasMaxLength(200);
        b.HasIndex(x => x.CaseId);
    }
}

public sealed class MaterialityChangeConfiguration : IEntityTypeConfiguration<MaterialityChange>
{
    public void Configure(EntityTypeBuilder<MaterialityChange> b)
    {
        b.ToTable("MaterialityChanges");
        b.Property(x => x.RowHash).HasMaxLength(70);   // BUG-70
        b.Property(x => x.DecisionMaker).HasMaxLength(300);
        b.Property(x => x.Rationale).HasMaxLength(4000);
        b.Property(x => x.ChangedBy).HasMaxLength(200);
        b.HasIndex(x => x.CaseId);
    }
}

public sealed class SeverityChangeConfiguration : IEntityTypeConfiguration<SeverityChange>
{
    public void Configure(EntityTypeBuilder<SeverityChange> b)
    {
        b.ToTable("SeverityChanges");
        b.Property(x => x.RowHash).HasMaxLength(70);   // BUG-70
        b.Property(x => x.Reason).HasMaxLength(2000);
        b.Property(x => x.ChangedBy).HasMaxLength(200);
        b.HasIndex(x => x.CaseId);
    }
}

public sealed class TimelineEntryConfiguration : IEntityTypeConfiguration<TimelineEntry>
{
    public void Configure(EntityTypeBuilder<TimelineEntry> b)
    {
        // INV-06: a Decision entry's details.
        b.Property(x => x.Rationale).HasMaxLength(4000);
        b.Property(x => x.OptionsConsidered).HasMaxLength(2000);
        b.Property(x => x.DecidedBy).HasMaxLength(300);
        b.Property(x => x.PromotedFrom).HasMaxLength(64);   // INV-07
        b.Property(x => x.MoreEvidenceIds).HasMaxLength(400);   // BUG-722: up to nine ids after the first
        b.Property(x => x.FormerEvidenceIds);   // BUG-722 follow-up: every screenshot an edit took off, however many
        b.Ignore(x => x.FormerScreenshotIds);
        b.Ignore(x => x.ScreenshotIds);
        b.Property(x => x.HandedToUserId).HasMaxLength(200);   // CAP-20 review
        b.Property(x => x.RetractedBy).HasMaxLength(200);   // BUG-413
        b.Property(x => x.RetractReason).HasMaxLength(2000);
        b.ToTable("TimelineEntries");
        b.Property(x => x.Description).HasMaxLength(16000).IsRequired();
        b.Property(x => x.Source).HasMaxLength(200);
        b.Property(x => x.TechniqueId).HasMaxLength(20);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
        b.HasIndex(x => x.OccurredAtUtc);
        // Investigation entries are versioned (supersede on edit); most reads want only the current row.
        b.HasIndex(x => new { x.CaseId, x.Kind, x.IsCurrent });

        // Event-step attribution: multi-tactic children, plus actor/target links into the case's IOCs.
        // Restrict so a referenced entity can't be deleted out from under the attack record.
        b.HasMany(x => x.Tactics).WithOne().HasForeignKey(x => x.TimelineEntryId).OnDelete(DeleteBehavior.Cascade);
        b.HasOne<CaseEntity>().WithMany().HasForeignKey(x => x.ActorEntityId).OnDelete(DeleteBehavior.Restrict);
        b.HasOne<CaseEntity>().WithMany().HasForeignKey(x => x.TargetEntityId).OnDelete(DeleteBehavior.Restrict);
        b.HasIndex(x => x.ActorEntityId);
        b.HasIndex(x => x.TargetEntityId);
    }
}

public sealed class EventStepTacticConfiguration : IEntityTypeConfiguration<EventStepTactic>
{
    public void Configure(EntityTypeBuilder<EventStepTactic> b)
    {
        b.ToTable("EventStepTactics");
        b.HasIndex(x => x.TimelineEntryId);
    }
}

public sealed class AnalystNoteConfiguration : IEntityTypeConfiguration<AnalystNote>
{
    public void Configure(EntityTypeBuilder<AnalystNote> b)
    {
        b.ToTable("AnalystNotes");
        b.Property(x => x.Body).HasMaxLength(16000).IsRequired();
        b.Property(x => x.MentionsCsv).HasMaxLength(2000).IsRequired();
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => new { x.CaseId, x.IsCurrent });
    }
}

public sealed class EvidenceConfiguration : IEntityTypeConfiguration<Evidence>
{
    public void Configure(EntityTypeBuilder<Evidence> b)
    {
        b.ToTable("Evidence");
        b.Property(x => x.OriginalFileName).HasMaxLength(500).IsRequired();
        b.Property(x => x.ContentType).HasMaxLength(200);
        b.Property(x => x.Sha256).HasMaxLength(64).IsRequired();
        b.Property(x => x.StoragePath).HasMaxLength(500).IsRequired();
        b.Property(x => x.Description).HasMaxLength(2000);
        b.Property(x => x.CollectedFrom).HasMaxLength(Evidence.MaxCollectedFromLength);   // CAP-08
        b.Property(x => x.CollectedBy).HasMaxLength(Evidence.MaxCollectedByLength);
        b.Property(x => x.WithdrawnBy).HasMaxLength(200);   // CAP-21
        b.Property(x => x.WithdrawnReason).HasMaxLength(Evidence.MaxWithdrawnReasonLength);
        b.Property(x => x.PurgedBy).HasMaxLength(200);
        b.Property(x => x.PurgedReason).HasMaxLength(Evidence.MaxWithdrawnReasonLength);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
        b.HasIndex(x => x.Sha256);
        b.HasMany(x => x.CustodyEvents).WithOne().HasForeignKey(x => x.EvidenceId).OnDelete(DeleteBehavior.Cascade);
    }
}

public sealed class ChainOfCustodyEventConfiguration : IEntityTypeConfiguration<ChainOfCustodyEvent>
{
    public void Configure(EntityTypeBuilder<ChainOfCustodyEvent> b)
    {
        b.ToTable("ChainOfCustodyEvents");
        b.Property(x => x.Actor).HasMaxLength(200);
        b.Property(x => x.Action).HasMaxLength(100);
        b.Property(x => x.Details).HasMaxLength(2000);
        b.HasIndex(x => x.EvidenceId);
    }
}

public sealed class ActionItemConfiguration : IEntityTypeConfiguration<ActionItem>
{
    public void Configure(EntityTypeBuilder<ActionItem> b)
    {
        b.ToTable("ActionItems");
        b.Property(x => x.Title).HasMaxLength(ActionItem.MaxTitleLength).IsRequired();
        b.Property(x => x.AboutRef).HasMaxLength(64);
        b.Property(x => x.Description).HasMaxLength(ActionItem.MaxDescriptionLength);
        b.Property(x => x.Owner).HasMaxLength(ActionItem.MaxOwnerLength);
        b.Property(x => x.CompletedBy).HasMaxLength(200);   // HR-02
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => new { x.CaseId, x.Status });
    }
}

public sealed class AssignmentChangeConfiguration : IEntityTypeConfiguration<AssignmentChange>
{
    public void Configure(EntityTypeBuilder<AssignmentChange> b)
    {
        b.ToTable("AssignmentChanges");
        b.Property(x => x.RowHash).HasMaxLength(70);   // BUG-70
        b.Property(x => x.UserId).HasMaxLength(200).IsRequired();
        b.Property(x => x.UserDisplayName).HasMaxLength(200);
        b.Property(x => x.ChangedBy).HasMaxLength(200);
        b.HasIndex(x => x.CaseId);
    }
}

/// <summary>HR-05: entity verdict changes (the findings history). No foreign key to the entity: the row outlives it.</summary>
public sealed class EntityVerdictChangeConfiguration : IEntityTypeConfiguration<EntityVerdictChange>
{
    public void Configure(EntityTypeBuilder<EntityVerdictChange> b)
    {
        b.ToTable("EntityVerdictChanges");
        b.Property(x => x.RowHash).HasMaxLength(70);   // BUG-70
        b.Property(x => x.EntityLabel).HasMaxLength(400).IsRequired();
        b.Property(x => x.Reason).HasMaxLength(2000);
        b.Property(x => x.ChangedBy).HasMaxLength(200);
        b.HasIndex(x => x.CaseId);
        b.HasIndex(x => x.EntityId);
    }
}

/// <summary>BUG-416: an account's directory details as kept with the case. No foreign key to the entity: the row outlives it.</summary>
public sealed class AccountDirectorySnapshotConfiguration : IEntityTypeConfiguration<AccountDirectorySnapshot>
{
    public void Configure(EntityTypeBuilder<AccountDirectorySnapshot> b)
    {
        b.ToTable("AccountDirectorySnapshots");
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.Property(x => x.LookedUp).HasMaxLength(400).IsRequired();
        b.Property(x => x.SamAccountName).HasMaxLength(256);
        b.Property(x => x.UserPrincipalName).HasMaxLength(400);
        b.Property(x => x.DisplayName).HasMaxLength(400);
        b.Property(x => x.Title).HasMaxLength(400);
        b.Property(x => x.Department).HasMaxLength(400);
        b.Property(x => x.Manager).HasMaxLength(400);
        b.Property(x => x.Email).HasMaxLength(400);
        b.Property(x => x.DistinguishedName).HasMaxLength(1000);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ModifiedBy).HasMaxLength(200);
        b.HasIndex(x => new { x.CaseId, x.EntityId });
    }
}

public sealed class CaseAssignmentConfiguration : IEntityTypeConfiguration<CaseAssignment>
{
    public void Configure(EntityTypeBuilder<CaseAssignment> b)
    {
        b.ToTable("CaseAssignments");
        b.Property(x => x.RowHash).HasMaxLength(70);   // BUG-70
        b.Property(x => x.UserId).HasMaxLength(200).IsRequired();
        b.Property(x => x.UserDisplayName).HasMaxLength(200);
        b.Property(x => x.AssignedBy).HasMaxLength(200);
        b.HasIndex(x => new { x.CaseId, x.UserId }).IsUnique();
        b.HasIndex(x => x.UserId);
    }
}

public sealed class CaseEntityConfiguration : IEntityTypeConfiguration<CaseEntity>
{
    public void Configure(EntityTypeBuilder<CaseEntity> b)
    {
        b.ToTable("CaseEntities");
        b.Property(x => x.Value).HasMaxLength(2000).IsRequired();
        b.Property(x => x.Label).HasMaxLength(400);
        b.Property(x => x.Description).HasMaxLength(4000);
        b.Property(x => x.Source).HasMaxLength(200);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
        // BUG-63: Value (nvarchar(2000)) can't be an index key on SQL Server, whose nonclustered key limit is 1700 bytes:
        // an IOC over ~840 characters failed to save. Key on case and type; SQL Server carries Value as an included column.
        b.HasIndex(x => new { x.CaseId, x.Type }).IncludeProperties(x => x.Value);
    }
}

public sealed class EntityRelationshipConfiguration : IEntityTypeConfiguration<EntityRelationship>
{
    public void Configure(EntityTypeBuilder<EntityRelationship> b)
    {
        b.ToTable("EntityRelationships");
        b.Property(x => x.Description).HasMaxLength(2000);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
        b.HasIndex(x => x.SourceEntityId);
        b.HasIndex(x => x.TargetEntityId);
    }
}

public sealed class CaseLinkConfiguration : IEntityTypeConfiguration<CaseLink>
{
    public void Configure(EntityTypeBuilder<CaseLink> b)
    {
        b.ToTable("CaseLinks");
        b.Property(x => x.Description).HasMaxLength(2000);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
        b.HasIndex(x => x.RelatedCaseId);
        // No FK navigations (a link spans two Case aggregates); columns are indexed and the exact
        // (source, target, type) triple is unique. The service additionally rejects the reverse
        // direction so a pair is never linked twice. Cases are archived, never hard-deleted, so
        // dangling references aren't a concern in practice.
        b.HasIndex(x => new { x.CaseId, x.RelatedCaseId, x.Type }).IsUnique();
    }
}

public sealed class CaseTemplateConfiguration : IEntityTypeConfiguration<CaseTemplate>
{
    public void Configure(EntityTypeBuilder<CaseTemplate> b)
    {
        b.ToTable("CaseTemplates");
        b.Property(x => x.Name).HasMaxLength(200).IsRequired();
        b.Property(x => x.Description).HasMaxLength(2000);
        b.Property(x => x.DefaultDataTypes).HasMaxLength(2000);
        b.Property(x => x.SummaryBoilerplate).HasMaxLength(8000);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.Name).IsUnique();
        // Steps are cascade-owned by the template row (deleting a template removes its playbook steps).
        b.HasMany(x => x.Steps).WithOne().HasForeignKey(x => x.TemplateId).OnDelete(DeleteBehavior.Cascade);
    }
}

public sealed class CaseTemplateStepConfiguration : IEntityTypeConfiguration<CaseTemplateStep>
{
    public void Configure(EntityTypeBuilder<CaseTemplateStep> b)
    {
        b.ToTable("CaseTemplateSteps");
        b.Property(x => x.Title).HasMaxLength(400).IsRequired();
        b.Property(x => x.Description).HasMaxLength(4000);
        b.Property(x => x.OwnerHint).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.TemplateId);
    }
}

public sealed class ReportProfileConfiguration : IEntityTypeConfiguration<ReportProfile>
{
    public void Configure(EntityTypeBuilder<ReportProfile> b)
    {
        b.ToTable("ReportProfiles");
        b.Property(x => x.Name).HasMaxLength(200).IsRequired();
        b.Property(x => x.Description).HasMaxLength(2000);
        b.Property(x => x.SectionLayout).HasMaxLength(1000);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.Name).IsUnique();
        // PROD-47: the default Word template. Restrict: a template in use as a default can't be deleted.
        b.HasOne<ReportTemplate>().WithMany().HasForeignKey(x => x.TemplateId).OnDelete(DeleteBehavior.Restrict);
    }
}

public sealed class ReportTemplateConfiguration : IEntityTypeConfiguration<ReportTemplate>
{
    public void Configure(EntityTypeBuilder<ReportTemplate> b)
    {
        b.ToTable("ReportTemplates");
        b.Property(x => x.Name).HasMaxLength(200).IsRequired();
        b.Property(x => x.FileName).HasMaxLength(260).IsRequired();
        b.Property(x => x.Sha256).HasMaxLength(64).IsRequired();
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
    }
}

/// <summary>HR-01: case outcomes, admin-managed reference data keyed (like data elements) by a stable Key.</summary>
public sealed class CaseOutcomeConfiguration : IEntityTypeConfiguration<CaseOutcome>
{
    public void Configure(EntityTypeBuilder<CaseOutcome> b)
    {
        b.ToTable("CaseOutcomes");
        b.Property(x => x.Key).HasMaxLength(64).IsRequired();
        b.Property(x => x.Label).HasMaxLength(200).IsRequired();
        b.Property(x => x.Description).HasMaxLength(500);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ModifiedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.Key).IsUnique();
    }
}

/// <summary>CAP-36: teams, admin-managed reference data keyed by a stable Key (a case holds the id, without a foreign key,
/// like its report profile: teams are retired, never deleted).</summary>
public sealed class TeamConfiguration : IEntityTypeConfiguration<Team>
{
    public void Configure(EntityTypeBuilder<Team> b)
    {
        b.ToTable("Teams");
        b.Property(x => x.Key).HasMaxLength(Team.KeyMax).IsRequired();
        b.Property(x => x.Name).HasMaxLength(Team.NameMax).IsRequired();
        b.Property(x => x.DetectionSourceLabel).HasMaxLength(Team.LabelMax);
        b.Property(x => x.DetectionLinkTemplate).HasMaxLength(Team.LinkTemplateMax);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ModifiedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.Key).IsUnique();
        b.HasIndex(x => x.Name).IsUnique();
    }
}

/// <summary>CAP-36: who is in a team (once each).</summary>
public sealed class TeamMemberConfiguration : IEntityTypeConfiguration<TeamMember>
{
    public void Configure(EntityTypeBuilder<TeamMember> b)
    {
        b.ToTable("TeamMembers");
        b.Property(x => x.UserId).HasMaxLength(200).IsRequired();
        b.Property(x => x.AddedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasOne<Team>().WithMany().HasForeignKey(x => x.TeamId).OnDelete(DeleteBehavior.Cascade);
        b.HasIndex(x => new { x.TeamId, x.UserId }).IsUnique();
        b.HasIndex(x => x.UserId);
    }
}

public sealed class DataElementConfiguration : IEntityTypeConfiguration<DataElement>
{
    public void Configure(EntityTypeBuilder<DataElement> b)
    {
        b.ToTable("DataElements");
        b.Property(x => x.Key).HasMaxLength(100).IsRequired();
        b.Property(x => x.Label).HasMaxLength(200).IsRequired();
        b.Property(x => x.NotificationJurisdictions).HasMaxLength(400);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ModifiedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        // Key is the stable identity referenced by cases and matched by imports â€” unique, never renamed.
        b.HasIndex(x => x.Key).IsUnique();
    }
}

public sealed class NotificationRuleConfiguration : IEntityTypeConfiguration<NotificationRule>
{
    public void Configure(EntityTypeBuilder<NotificationRule> b)
    {
        b.ToTable("NotificationRules");
        b.Property(x => x.Code).HasMaxLength(16).IsRequired();
        b.Property(x => x.Label).HasMaxLength(200).IsRequired();
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ModifiedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        // Code is the stable jurisdiction identity matched against DataElement.NotificationJurisdictions.
        b.HasIndex(x => x.Code).IsUnique();
    }
}

public sealed class CaseDataElementConfiguration : IEntityTypeConfiguration<CaseDataElement>
{
    public void Configure(EntityTypeBuilder<CaseDataElement> b)
    {
        b.ToTable("CaseDataElements");
        b.Property(x => x.ElementKey).HasMaxLength(100).IsRequired();
        // A case references each element key at most once. The key is a loose stable reference to
        // DataElement.Key (the X-02 taxonomy pattern) â€” no FK, so archiving a reference element never
        // dangles a historical case; the display label is resolved by key at read time.
        b.HasIndex(x => new { x.CaseId, x.ElementKey }).IsUnique();
    }
}

public sealed class StageGateConfiguration : IEntityTypeConfiguration<StageGate>
{
    public void Configure(EntityTypeBuilder<StageGate> b)
    {
        b.ToTable("StageGates");
        b.Property(x => x.Name).HasMaxLength(200).IsRequired();
        b.Property(x => x.Description).HasMaxLength(2000);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        // At most one active gate per transition. BUG-139: that is enforced by StageGateService (an admin-only check
        // before save), not by this index, which only speeds up finding the active gate for a transition.
        b.HasIndex(x => new { x.Trigger, x.IsActive });
        // Requirements are cascade-owned by the gate row.
        b.HasMany(x => x.Requirements).WithOne().HasForeignKey(x => x.GateId).OnDelete(DeleteBehavior.Cascade);
    }
}

public sealed class StageGateRequirementConfiguration : IEntityTypeConfiguration<StageGateRequirement>
{
    public void Configure(EntityTypeBuilder<StageGateRequirement> b)
    {
        b.ToTable("StageGateRequirements");
        b.Property(x => x.CheckKey).HasMaxLength(100);
        b.Property(x => x.Label).HasMaxLength(400).IsRequired();
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.GateId);
    }
}

public sealed class GatePassageConfiguration : IEntityTypeConfiguration<GatePassage>
{
    public void Configure(EntityTypeBuilder<GatePassage> b)
    {
        b.ToTable("GatePassages");
        b.Property(x => x.PassedBy).HasMaxLength(200);
        b.Property(x => x.OverrideJustification).HasMaxLength(2000);
        b.Property(x => x.Commentary).HasMaxLength(4000);
        b.Property(x => x.Detail).HasMaxLength(8000);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
        // Owned by the case aggregate: deleting a case (archival is the norm) removes its passages.
        b.HasOne<Case>().WithMany(c => c.GatePassages).HasForeignKey(x => x.CaseId).OnDelete(DeleteBehavior.Cascade);
    }
}

public sealed class CaseTechniqueConfiguration : IEntityTypeConfiguration<CaseTechnique>
{
    public void Configure(EntityTypeBuilder<CaseTechnique> b)
    {
        b.ToTable("CaseTechniques");
        b.Property(x => x.TechniqueId).HasMaxLength(20).IsRequired();
        b.Property(x => x.Name).HasMaxLength(400);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
        b.HasIndex(x => new { x.CaseId, x.TechniqueId }).IsUnique();
    }
}

public sealed class EntityLayoutConfiguration : IEntityTypeConfiguration<EntityLayout>
{
    public void Configure(EntityTypeBuilder<EntityLayout> b)
    {
        b.ToTable("EntityLayouts");
        b.HasIndex(x => x.CaseId);
        b.HasIndex(x => x.EntityId).IsUnique();
    }
}

public sealed class ReportConfiguration : IEntityTypeConfiguration<Report>
{
    public void Configure(EntityTypeBuilder<Report> b)
    {
        b.ToTable("Reports");
        b.Property(x => x.FileName).HasMaxLength(400);
        b.Property(x => x.StoragePath).HasMaxLength(500);
        b.Property(x => x.ContentSha256).HasMaxLength(64);
        b.Property(x => x.ApprovedBy).HasMaxLength(200);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.TemplateName).HasMaxLength(200);   // PROD-47
        b.Property(x => x.TemplateSha256).HasMaxLength(64);
        b.Property(x => x.RowHash).HasMaxLength(70);   // BUG-633
        b.HasIndex(x => x.CaseId);
    }
}

public sealed class AppUserConfiguration : IEntityTypeConfiguration<AppUser>
{
    public void Configure(EntityTypeBuilder<AppUser> b)
    {
        b.ToTable("Users");
        b.Property(x => x.Sid).HasMaxLength(200).IsRequired();
        b.Property(x => x.UserPrincipalName).HasMaxLength(200);
        b.Property(x => x.DisplayName).HasMaxLength(200);
        b.Property(x => x.Email).HasMaxLength(300);
        b.Property(x => x.RolesCsv).HasMaxLength(4000);   // BUG-216: several roles of up to 100 characters each
        b.HasIndex(x => x.Sid).IsUnique();
    }
}

public sealed class AuditLogEntryConfiguration : IEntityTypeConfiguration<AuditLogEntry>
{
    public void Configure(EntityTypeBuilder<AuditLogEntry> b)
    {
        b.ToTable("AuditLog");
        b.Property(x => x.Actor).HasMaxLength(200);
        b.Property(x => x.EntityType).HasMaxLength(100);
        b.Property(x => x.EntityId).HasMaxLength(100);
        b.Property(x => x.CaseNumber).HasMaxLength(200);
        b.Property(x => x.EntityLabel).HasMaxLength(300);
        b.Property(x => x.Summary).HasMaxLength(2000);
        b.Property(x => x.Reason).HasMaxLength(2000);
        b.Property(x => x.PrevHash).HasMaxLength(64);
        b.Property(x => x.EntryHash).HasMaxLength(64);
        b.Property(x => x.HashKeyId).HasMaxLength(16);   // F-25: null = plain SHA-256
        b.HasIndex(x => x.Sequence).IsUnique();
        b.HasIndex(x => x.CaseNumber);
        b.HasIndex(x => x.AtUtc);
        // BUG-203: a record's own entries (its close, a report's creation) are looked up by type and id, on every
        // closed-case load and report download; without it, each is a scan of the largest table.
        b.HasIndex(x => new { x.EntityType, x.EntityId });
    }
}

public sealed class CaseAccessEventConfiguration : IEntityTypeConfiguration<CaseAccessEvent>
{
    public void Configure(EntityTypeBuilder<CaseAccessEvent> b)
    {
        b.ToTable("CaseAccessEvents");
        b.Property(x => x.ActorUserId).HasMaxLength(200).IsRequired();
        b.Property(x => x.CaseNumber).HasMaxLength(200);
        b.Property(x => x.TargetLabel).HasMaxLength(500);
        // Coalesce/lookup: find the most recent matching session for (actor, case, type, target).
        b.HasIndex(x => new { x.ActorUserId, x.CaseId, x.AccessType, x.LastSeenUtc });
        // Console + per-case panel reads.
        b.HasIndex(x => x.LastSeenUtc);
        b.HasIndex(x => x.CaseId);
        // No FK to Case: CaseId is a soft reference so archival/purge never trips on the access log.
    }
}

public sealed class IntegritySealConfiguration : IEntityTypeConfiguration<IntegritySeal>
{
    public void Configure(EntityTypeBuilder<IntegritySeal> b)
    {
        b.ToTable("IntegritySeals");
        b.Property(x => x.ChainHeadHash).HasMaxLength(64);
        b.Property(x => x.Signature).HasMaxLength(1024);
        b.Property(x => x.Algorithm).HasMaxLength(50);
        b.Property(x => x.KeyId).HasMaxLength(100);
        b.Property(x => x.SealedBy).HasMaxLength(200);
        b.HasIndex(x => x.SealedAtUtc);
    }
}

public sealed class AppSettingConfiguration : IEntityTypeConfiguration<AppSetting>
{
    public void Configure(EntityTypeBuilder<AppSetting> b)
    {
        b.ToTable("AppSettings");
        b.Property(x => x.Key).HasMaxLength(200).IsRequired();
        b.Property(x => x.Value).HasMaxLength(8000);
        b.Property(x => x.UpdatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.Key).IsUnique();
    }
}

public sealed class RoleConfiguration : IEntityTypeConfiguration<Role>
{
    public void Configure(EntityTypeBuilder<Role> b)
    {
        b.ToTable("Roles");
        b.Property(x => x.Name).HasMaxLength(100).IsRequired();
        b.Property(x => x.Description).HasMaxLength(400);
        b.Property(x => x.PermissionsCsv).HasMaxLength(1000);
        b.Property(x => x.UpdatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.Name).IsUnique();
    }
}

/// <summary>S-25: the per-person access blocks. Read every 30 seconds for the few not lifted.</summary>
public sealed class AccessBlockConfiguration : IEntityTypeConfiguration<AccessBlock>
{
    public void Configure(EntityTypeBuilder<AccessBlock> b)
    {
        b.ToTable("AccessBlocks");
        b.Property(x => x.UserId).HasMaxLength(AccessBlock.MaxUserId).IsRequired();
        b.Property(x => x.WindowsSid).HasMaxLength(AccessBlock.MaxSid);
        b.Property(x => x.DisplayName).HasMaxLength(256).IsRequired();
        b.Property(x => x.Reason).HasMaxLength(AccessBlock.MaxReason).IsRequired();
        b.Property(x => x.BlockedBy).HasMaxLength(256).IsRequired();
        b.Property(x => x.LiftedBy).HasMaxLength(256);
        b.HasIndex(x => x.LiftedAtUtc);
    }
}

public sealed class AdGroupRoleMappingConfiguration : IEntityTypeConfiguration<AdGroupRoleMapping>
{
    public void Configure(EntityTypeBuilder<AdGroupRoleMapping> b)
    {
        b.ToTable("AdGroupRoleMappings");
        b.Property(x => x.AdGroup).HasMaxLength(400).IsRequired();
        b.Property(x => x.RoleName).HasMaxLength(100).IsRequired();
        b.Property(x => x.UpdatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => new { x.AdGroup, x.RoleName }).IsUnique();
        b.HasIndex(x => x.RoleName);
    }
}

public sealed class EvidenceCitationConfiguration : IEntityTypeConfiguration<EvidenceCitation>
{
    public void Configure(EntityTypeBuilder<EvidenceCitation> b)
    {
        // INV-10. Only the case is a foreign key: a second cascade path through timeline entries would be refused
        // by SQL Server, and evidence is never deleted.
        b.ToTable("EvidenceCitations");
        b.Property(x => x.RowHash).HasMaxLength(70);   // BUG-70
        b.HasIndex(x => x.CaseId);
        b.HasIndex(x => new { x.TimelineEntryId, x.EvidenceId }).IsUnique();
        b.HasIndex(x => x.EvidenceId);
    }
}

public sealed class CaseBriefConfiguration : IEntityTypeConfiguration<CaseBrief>
{
    public void Configure(EntityTypeBuilder<CaseBrief> b)
    {
        b.ToTable("CaseBriefs");
        b.Property(x => x.Summary).HasMaxLength(CaseBrief.MaxPartLength);   // INV-36: was Situation
        b.Property(x => x.WorkingAssessment).HasMaxLength(CaseBrief.MaxPartLength);
        b.Property(x => x.Known).HasMaxLength(CaseBrief.MaxPartLength);
        b.Property(x => x.OpenQuestions).HasMaxLength(CaseBrief.MaxPartLength);
        b.Property(x => x.NextSteps).HasMaxLength(CaseBrief.MaxPartLength);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ConfirmedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
        // BUG-113: one current brief per case, even if two revisions race. Keyed on IsCurrent too, so EF orders the old
        // version's demotion before the new one's insert in the same save.
        b.HasIndex(x => new { x.CaseId, x.IsCurrent }, "IX_CaseBriefs_OneCurrent").IsUnique().HasFilter("IsCurrent = 1");
    }
}

public sealed class TransitionTimeCorrectionConfiguration : IEntityTypeConfiguration<TransitionTimeCorrection>
{
    public void Configure(EntityTypeBuilder<TransitionTimeCorrection> b)
    {
        b.ToTable("TransitionTimeCorrections");
        b.Property(x => x.Reason).HasMaxLength(2000).IsRequired();
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
    }
}

public sealed class JurisdictionNoticeConfiguration : IEntityTypeConfiguration<JurisdictionNotice>
{
    public void Configure(EntityTypeBuilder<JurisdictionNotice> b)
    {
        b.ToTable("JurisdictionNotices");   // BUG-09
        b.Property(x => x.Jurisdiction).HasMaxLength(JurisdictionNotice.MaxJurisdictionLength).IsRequired();
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.Reference).HasMaxLength(JurisdictionNotice.MaxReferenceLength);     // CAP-07
        b.Property(x => x.NotifiedBy).HasMaxLength(JurisdictionNotice.MaxNotifiedByLength);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => new { x.CaseId, x.Jurisdiction }).IsUnique();
    }
}

public sealed class CasePartyConfiguration : IEntityTypeConfiguration<CaseParty>
{
    public void Configure(EntityTypeBuilder<CaseParty> b)
    {
        b.ToTable("CaseParties");   // CAP-34
        b.Property(x => x.Name).HasMaxLength(CaseParty.MaxNameLength).IsRequired();
        b.Property(x => x.Contact).HasMaxLength(CaseParty.MaxContactLength);
        b.Property(x => x.Reference).HasMaxLength(CaseParty.MaxReferenceLength);
        b.Property(x => x.Notes).HasMaxLength(CaseParty.MaxNotesLength);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ModifiedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.CaseId);
    }
}

public sealed class PostIncidentReviewConfiguration : IEntityTypeConfiguration<PostIncidentReview>
{
    public void Configure(EntityTypeBuilder<PostIncidentReview> b)
    {
        b.ToTable("PostIncidentReviews");
        b.Property(x => x.WhatHappened).HasMaxLength(4000);
        b.Property(x => x.ContributingFactors).HasMaxLength(4000);
        b.Property(x => x.WhatWorkedWell).HasMaxLength(4000);
        b.Property(x => x.OpportunitiesToImprove).HasMaxLength(4000);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ModifiedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasOne<Case>().WithMany().HasForeignKey(x => x.CaseId).OnDelete(DeleteBehavior.Cascade);
        b.HasIndex(x => x.CaseId).IsUnique();   // one review per case
    }
}

public sealed class ImprovementActionConfiguration : IEntityTypeConfiguration<ImprovementAction>
{
    public void Configure(EntityTypeBuilder<ImprovementAction> b)
    {
        b.ToTable("ImprovementActions");
        b.Property(x => x.Title).HasMaxLength(400).IsRequired();
        b.Property(x => x.RelatedArea).HasMaxLength(200);
        b.Property(x => x.Details).HasMaxLength(4000);
        b.Property(x => x.Owner).HasMaxLength(200);
        b.Property(x => x.OutcomeNote).HasMaxLength(4000);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.ModifiedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasOne<Case>().WithMany().HasForeignKey(x => x.CaseId).OnDelete(DeleteBehavior.Cascade);
        b.HasIndex(x => x.CaseId);
        b.HasIndex(x => new { x.Status, x.TargetDateUtc });   // the register's open / past-target view
    }
}

public sealed class ActionItemCommentConfiguration : IEntityTypeConfiguration<ActionItemComment>
{
    public void Configure(EntityTypeBuilder<ActionItemComment> b)
    {
        b.ToTable("ActionItemComments");
        b.Property(x => x.Body).HasMaxLength(8000).IsRequired();
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);
        b.HasIndex(x => x.ActionItemId);
        b.HasIndex(x => x.CaseId);
    }
}

public sealed class SavedViewConfiguration : IEntityTypeConfiguration<SavedView>
{
    public void Configure(EntityTypeBuilder<SavedView> b)
    {
        b.ToTable("SavedViews");
        b.Property(x => x.OwnerUserId).HasMaxLength(200).IsRequired();
        b.Property(x => x.Name).HasMaxLength(120).IsRequired();
        b.Property(x => x.Query).HasMaxLength(2000);
        b.HasIndex(x => x.OwnerUserId);
        b.HasIndex(x => x.IsShared);
        b.HasIndex(x => x.TeamId);   // CAP-36: a view shared with one team
        // A user can't have two views with the same name; shared views still live under their owner.
        b.HasIndex(x => new { x.OwnerUserId, x.Name }).IsUnique();
    }
}

public sealed class PinnedCaseConfiguration : IEntityTypeConfiguration<PinnedCase>
{
    public void Configure(EntityTypeBuilder<PinnedCase> b)
    {
        b.ToTable("PinnedCases");
        b.Property(x => x.UserId).HasMaxLength(200).IsRequired();
        b.HasIndex(x => x.UserId);
        // A case is pinned at most once per user (toggling is idempotent).
        b.HasIndex(x => new { x.UserId, x.CaseId }).IsUnique();
    }
}

public sealed class OpenCaseTabConfiguration : IEntityTypeConfiguration<OpenCaseTab>
{
    public void Configure(EntityTypeBuilder<OpenCaseTab> b)
    {
        b.ToTable("OpenCaseTabs");
        b.Property(x => x.UserId).HasMaxLength(200).IsRequired();
        b.HasIndex(x => x.UserId);
        // A case is open at most once per user.
        b.HasIndex(x => new { x.UserId, x.CaseId }).IsUnique();
    }
}

/// <summary>BUG-95: the scans' sent marks. The key is the primary key, so two processes can't both record one.</summary>
public sealed class NotificationMarkConfiguration : IEntityTypeConfiguration<NotificationMark>
{
    public void Configure(EntityTypeBuilder<NotificationMark> b)
    {
        b.ToTable("NotificationMarks");
        b.HasKey(x => x.Key);
        b.Property(x => x.Key).HasMaxLength(NotificationMark.MaxKeyLength);
        b.HasIndex(x => x.SentAtUtc);   // pruning
    }
}

/// <summary>The background jobs' lease and each process's heartbeat. The name is the primary key, so two processes can't
/// both insert the lease.</summary>
public sealed class ProcessLeaseConfiguration : IEntityTypeConfiguration<ProcessLease>
{
    public void Configure(EntityTypeBuilder<ProcessLease> b)
    {
        b.ToTable("ProcessLeases");
        b.HasKey(x => x.Name);
        b.Property(x => x.Name).HasMaxLength(ProcessLease.MaxName);
        b.Property(x => x.Holder).HasMaxLength(ProcessLease.MaxHolder).IsRequired();
    }
}

/// <summary>BUG-101: breach-escalation and integrity-alarm emails whose send failed, for retry and notice.</summary>
public sealed class AlertDeliveryConfiguration : IEntityTypeConfiguration<AlertDelivery>
{
    public void Configure(EntityTypeBuilder<AlertDelivery> b)
    {
        b.ToTable("AlertDeliveries");
        b.Property(x => x.Kind).HasMaxLength(40).IsRequired();
        b.Property(x => x.CaseNumber).HasMaxLength(200);
        b.Property(x => x.Recipients).HasMaxLength(4000).IsRequired();
        b.Property(x => x.Subject).HasMaxLength(1000).IsRequired();
        b.Property(x => x.HtmlBody).IsRequired();   // nvarchar(max): a composed email
        b.Property(x => x.TextBody).IsRequired();
        b.Property(x => x.DismissedBy).HasMaxLength(200);
        b.Ignore(x => x.RecipientList);
        b.HasIndex(x => x.CaseId);
    }
}

/// <summary>BUG-617: user-action emails the relay didn't take, kept to send when it answers (oldest first, by Id).</summary>
public sealed class HeldEmailConfiguration : IEntityTypeConfiguration<HeldEmail>
{
    public void Configure(EntityTypeBuilder<HeldEmail> b)
    {
        b.ToTable("HeldEmails");
        // nvarchar(max): the email is kept as it would have been sent, so nothing is cut to fit a column.
        b.Property(x => x.Recipients).IsRequired();
        b.Property(x => x.Subject).IsRequired();
        b.Property(x => x.TextBody).IsRequired();
        b.Ignore(x => x.RecipientList);
        b.Ignore(x => x.RecipientUserIdList);   // BUG-654
    }
}

/// <summary>PROD-57: the database's copy of each evidence-key envelope (ciphertext only), so database backups carry it.</summary>
public sealed class KeyEnvelopeRecordConfiguration : IEntityTypeConfiguration<KeyEnvelopeRecord>
{
    public void Configure(EntityTypeBuilder<KeyEnvelopeRecord> b)
    {
        b.ToTable("KeyEnvelopes");
        b.HasKey(x => x.KeyId);
        b.Property(x => x.KeyId).HasMaxLength(16).IsRequired();
        b.Property(x => x.EnvelopeJson).IsRequired();   // nvarchar(max): a few KB with several recovery certificates
    }
}

/// <summary>CAP-05: the mail relay sign-in saved in Administration (one row; the password Data Protection ciphertext only).</summary>
public sealed class SmtpSignInRecordConfiguration : IEntityTypeConfiguration<SmtpSignInRecord>
{
    public void Configure(EntityTypeBuilder<SmtpSignInRecord> b)
    {
        b.ToTable("SmtpSignIns");
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).ValueGeneratedNever();
        b.Property(x => x.Mode).HasMaxLength(16).IsRequired();
        b.Property(x => x.Username).HasMaxLength(SmtpSignInRecord.UsernameMax).IsRequired();
        b.Property(x => x.ProtectedPassword);   // nvarchar(max): Data Protection's payload grows with the password
        b.Property(x => x.PasswordSetBy).HasMaxLength(256);
        b.Property(x => x.UpdatedBy).HasMaxLength(256).IsRequired();
    }
}

/// <summary>CAP-40: secrets entered in Administration in place of server configuration (a row each; Data Protection ciphertext only).</summary>
public sealed class StoredSecretRecordConfiguration : IEntityTypeConfiguration<StoredSecretRecord>
{
    public void Configure(EntityTypeBuilder<StoredSecretRecord> b)
    {
        b.ToTable("StoredSecrets");
        b.HasKey(x => x.Name);
        b.Property(x => x.Name).HasMaxLength(StoredSecretRecord.NameMax).IsRequired();
        b.Property(x => x.ProtectedValue);   // nvarchar(max): Data Protection's payload grows with the value
        b.Property(x => x.SetBy).HasMaxLength(256);
        b.Property(x => x.UpdatedBy).HasMaxLength(256).IsRequired();
    }
}

public sealed class UserNotificationPreferenceConfiguration : IEntityTypeConfiguration<UserNotificationPreference>
{
    public void Configure(EntityTypeBuilder<UserNotificationPreference> b)
    {
        b.ToTable("UserNotificationPreferences");
        b.Property(x => x.UserId).HasMaxLength(200).IsRequired();
        b.HasIndex(x => x.UserId).IsUnique(); // one preference row per user
    }
}

public sealed class UserDisplayPreferenceConfiguration : IEntityTypeConfiguration<UserDisplayPreference>
{
    public void Configure(EntityTypeBuilder<UserDisplayPreference> b)
    {
        b.ToTable("UserDisplayPreferences");
        b.Property(x => x.UserId).HasMaxLength(200).IsRequired();
        b.Property(x => x.KeyBindings).HasMaxLength(2000);   // RD-24
        b.HasIndex(x => x.UserId).IsUnique(); // one preference row per user
    }
}

public sealed class ApiTokenConfiguration : IEntityTypeConfiguration<ApiToken>
{
    public void Configure(EntityTypeBuilder<ApiToken> b)
    {
        b.ToTable("ApiTokens");
        b.Property(x => x.Name).HasMaxLength(100).IsRequired();
        b.Property(x => x.OwnerUserId).HasMaxLength(200).IsRequired();
        b.Property(x => x.OwnerDisplayName).HasMaxLength(200);
        b.Property(x => x.RolesCsv).HasMaxLength(4000);   // BUG-246: as Users.RolesCsv (BUG-216)
        b.Property(x => x.TokenHash).HasMaxLength(64).IsRequired();
        b.Property(x => x.Prefix).HasMaxLength(20);
        b.Property(x => x.CreatedBy).HasMaxLength(200);
        b.Property(x => x.RevokedBy).HasMaxLength(200);
        b.Property(x => x.RowHash).HasMaxLength(70);   // REV-05
        b.HasIndex(x => x.TokenHash).IsUnique(); // the lookup key
        b.HasIndex(x => x.CreatedBy);
    }
}

public sealed class PendingImportConfiguration : IEntityTypeConfiguration<PendingImport>
{
    public void Configure(EntityTypeBuilder<PendingImport> b)
    {
        b.ToTable("PendingImports");
        b.Property(x => x.SubmittedBy).HasMaxLength(200).IsRequired();
        b.Property(x => x.Origin).HasMaxLength(200);
        b.Property(x => x.Summary).HasMaxLength(300);
        b.Property(x => x.RawJsonSha256).HasMaxLength(64);   // WF-23
        b.HasIndex(x => new { x.SubmittedBy, x.RawJsonSha256 });   // WF-23: the retry check
        b.Property(x => x.RawJson).IsRequired(); // document body â€” unbounded (nvarchar(max) / TEXT)
        b.Property(x => x.DecidedBy).HasMaxLength(200);
        b.Property(x => x.DecisionNote).HasMaxLength(2000);
        b.Property(x => x.ResolvedCaseNumber).HasMaxLength(200);
        // BUG-146: unbounded like RawJson (the reviewed preview holds the same document).
        // The queue reads Pending, newest first.
        b.HasIndex(x => new { x.Status, x.SubmittedAtUtc });
    }
}
