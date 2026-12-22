using System.Linq.Expressions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace IncidentManager.Application.Admin;

/// <summary>
/// S-25 (ADR 0020): what CaseBook does to access blocks by itself, as the system and with no one's permission checked:
/// ends the expired ones, learns a blocked person's SID, and sets and lifts the ones that follow AD
/// (<see cref="BlockOrigin.Directory"/>). Never called for a person's request; that's <see cref="AccessBlockService"/>.
/// Each change is audited (the entity is) and is a SIEM event.
/// </summary>
public sealed class AccessBlockUpkeep(IAppDbContextFactory factory, IAccessBlocks blocks, IClock clock, ISecurityEventSink? siem = null)
{
    /// <summary>Marks the blocks whose expiry has passed as lifted, so their end is audited and is a SIEM event. They
    /// stopped applying at that moment, whenever this runs.</summary>
    public async Task CloseExpiredAsync(CancellationToken ct = default)
    {
        var now = clock.UtcNow;
        await LiftAsync(b => b.ExpiresAtUtc <= now, AccessBlock.ByExpiry, "expired", ct);
    }

    /// <summary>Keeps the SID a blocked person signed in with, for a block made by name alone.</summary>
    public async Task FillSidAsync(Guid id, string sid, CancellationToken ct = default)
    {
        if (await FillAsync(factory, id, sid, null, ct) is not null) blocks.Reload();
    }

    /// <summary>The block with its SID now kept, and the person's name as AD gives it when <paramref name="account"/> is
    /// passed; null when it had a SID, or is gone.</summary>
    internal static async Task<AccessBlock?> FillAsync(IAppDbContextFactory factory, Guid id, string sid, string? account, CancellationToken ct)
    {
        using var db = factory.CreateDbContext();
        if (await db.AccessBlocks.FirstOrDefaultAsync(b => b.Id == id && b.WindowsSid == null, ct) is not { } row) return null;
        row.WindowsSid = sid;
        if (account is not null) (row.UserId, row.DisplayName) = (account, await NameAsync(db, account, ct));
        await db.SaveChangesAsync(ct);
        return row;
    }

    /// <summary>The blocks CaseBook set for a disabled account and hasn't lifted.</summary>
    public async Task<IReadOnlyList<AccessBlock>> FromDirectoryAsync(CancellationToken ct = default)
    {
        using var db = factory.CreateDbContext();
        return await LiveFromDirectoryAsync(db, ct);
    }

    /// <summary>Blocks someone whose AD account is disabled, unless CaseBook already has.</summary>
    public async Task BlockFromDirectoryAsync(string userId, string? sid, string reason, CancellationToken ct = default)
    {
        AccessBlock row;
        // Read and written as one, so two checks at once don't make two.
        using (await GuardGate.EnterAsync(ct))
        {
            using var db = factory.CreateDbContext();
            if ((await LiveFromDirectoryAsync(db, ct)).Exists(b => b.IsOf(userId, sid))) return;
            row = new AccessBlock
            {
                UserId = userId, WindowsSid = sid, DisplayName = await NameAsync(db, userId, ct), Reason = reason,
                Origin = BlockOrigin.Directory, BlockedAtUtc = clock.UtcNow, BlockedBy = AccessBlock.BySystem,
            };
            db.AccessBlocks.Add(row);
            await db.SaveChangesAsync(ct);
        }
        blocks.Enforce(row);
        siem.EmitSafely(() => SecurityEvents.UserBlocked(row.UserId, nameof(BlockOrigin.Directory), null, AccessBlock.BySystem, null));
    }

    /// <summary>Lifts a block CaseBook set, its account being enabled again. An administrator's is never lifted here.</summary>
    public async Task LiftFromDirectoryAsync(Guid id, CancellationToken ct = default) =>
        await LiftAsync(b => b.Id == id && b.Origin == BlockOrigin.Directory, AccessBlock.BySystem, "enabled", ct);

    private static async Task<string> NameAsync(IAppDbContext db, string userId, CancellationToken ct) =>
        await db.Users.AsNoTracking().Where(u => u.Sid == userId).Select(u => u.DisplayName).FirstOrDefaultAsync(ct) is { } name
            && !string.IsNullOrWhiteSpace(name) ? name : userId;

    private static Task<List<AccessBlock>> LiveFromDirectoryAsync(IAppDbContext db, CancellationToken ct) =>
        db.AccessBlocks.AsNoTracking().Where(b => b.LiftedAtUtc == null && b.Origin == BlockOrigin.Directory).ToListAsync(ct);

    private async Task LiftAsync(Expression<Func<AccessBlock, bool>> which, string by, string how, CancellationToken ct)
    {
        using (var read = factory.CreateDbContext())
            if (!await read.AccessBlocks.Where(b => b.LiftedAtUtc == null).AnyAsync(which, ct)) return;   // nearly always
        List<AccessBlock> rows;
        // Read and written as one, so an end is recorded once, and as whoever's it was.
        using (await GuardGate.EnterAsync(ct))
        {
            using var db = factory.CreateDbContext();
            rows = await db.AccessBlocks.Where(b => b.LiftedAtUtc == null).Where(which).ToListAsync(ct);
            foreach (var row in rows) (row.LiftedAtUtc, row.LiftedBy) = (clock.UtcNow, by);
            await db.SaveChangesAsync(ct);
        }
        if (rows.Count == 0) return;
        blocks.Reload();
        foreach (var row in rows) siem.EmitSafely(() => SecurityEvents.UserUnblocked(row.UserId, how, AccessBlock.BySystem, null));
    }
}
