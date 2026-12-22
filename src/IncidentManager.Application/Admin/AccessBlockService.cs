using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using Microsoft.EntityFrameworkCore;

namespace IncidentManager.Application.Admin;

/// <summary>S-25: an account neither CaseBook nor AD could vouch for. Blocked only once the administrator says it's
/// right, as a mistyped name would otherwise look like a working block.</summary>
public sealed class UnknownAccountException(string message) : InvalidOperationException(message);

/// <summary>
/// S-25 (ADR 0020): keeps one person out of CaseBook, whatever their AD groups grant, and lets them back in. A block is
/// in force as soon as it's saved: in memory at once (<see cref="IAccessBlocks.Enforce"/>), on every request, sign-in,
/// permission check and open page. Each change is in the audit chain (the entity is audited like any other) and is a
/// SIEM event (5407, 5408). <c>Administer</c> for all of it. The blocks CaseBook sets and ends by itself are
/// <see cref="AccessBlockUpkeep"/>'s.
/// </summary>
public sealed class AccessBlockService(
    IAppDbContextFactory factory,
    ICurrentUser user,
    IAccessBlocks blocks,
    IClock clock,
    ISecurityEventSink? siem = null,
    IDirectoryAccounts? directory = null)
{
    /// <summary>The longest a block with an expiry may last.</summary>
    public static readonly TimeSpan MaxLasts = TimeSpan.FromDays(366);

    /// <summary>The blocks in force, newest first.</summary>
    public async Task<IReadOnlyList<AccessBlock>> ListAsync(CancellationToken ct = default)
    {
        AdminActionPermissions.Require<AccessBlockService>(user, siem);
        using var db = factory.CreateDbContext();
        return [.. (await LiveAsync(db, ct)).OrderByDescending(b => b.BlockedAtUtc)];
    }

    /// <summary>
    /// Blocks <paramref name="account"/> (a person's id as CaseBook has it, or <c>DOMAIN\name</c>) for
    /// <paramref name="lasts"/>, or until it's lifted. Someone CaseBook has seen is blocked before AD is asked anything;
    /// AD is then asked their SID, and without an answer the block stands by name (its <see cref="AccessBlock.WindowsSid"/>
    /// null, learned at their next request). Any other name is checked with AD first, and unless it's found there needs
    /// <paramref name="confirmed"/>.
    /// </summary>
    /// <exception cref="UnknownAccountException">The name needs confirming.</exception>
    public async Task<AccessBlock> BlockAsync(string account, string reason, TimeSpan? lasts = null, bool confirmed = false,
        CancellationToken ct = default)
    {
        AdminActionPermissions.Require<AccessBlockService>(user, siem);
        account = (account ?? "").Trim();
        reason = (reason ?? "").Trim();
        if (account.Length is 0 or > AccessBlock.MaxUserId) throw new ArgumentException("Choose a person, or type their account as DOMAIN\\name.");
        if (reason.Length is 0 or > AccessBlock.MaxReason)
            throw new ArgumentException($"Say why, in at most {AccessBlock.MaxReason} characters: it's kept in the audit trail.");
        if (lasts is { } l && (l <= TimeSpan.Zero || l > MaxLasts))
            throw new ArgumentException($"A block lasts up to {MaxLasts.TotalDays:0} days, or until it's lifted.");
        RefuseSelf(account, null);

        var person = await PersonAsync(account, ct);
        string? sid = null;
        if (person is null)
        {
            if (directory is not null && !account.Contains('\\')) throw new ArgumentException("Type the account with its domain: DOMAIN\\name.");
            var found = directory is null ? null : await directory.LookAsync(account);
            if (found?.Sid is not null)
            {
                // As a sign-in names it: a domain typed another way (its DNS name) would match nobody.
                (account, sid) = (found.Account ?? account, found.Sid);
                RefuseSelf(account, sid);
                person = await PersonAsync(account, ct);
            }
            else if (!confirmed) throw new UnknownAccountException(Unknown(account, found));
        }

        var userId = person?.Sid ?? account;
        var name = string.IsNullOrWhiteSpace(person?.DisplayName) ? userId : person.DisplayName;
        AccessBlock block;
        using (await GuardGate.EnterAsync(ct))
        {
            using var db = factory.CreateDbContext();
            var live = await LiveAsync(db, ct);
            // Two administrators blocking each other at once: the second reads the first's here, and is refused.
            RefuseBlocked(live);
            if (live.Any(b => b.Origin == BlockOrigin.Manual && b.IsOf(userId, sid))) throw new InvalidOperationException($"{name} is already blocked.");
            var now = clock.UtcNow;
            block = new AccessBlock
            {
                UserId = userId, WindowsSid = sid, DisplayName = name, Reason = reason,
                Origin = BlockOrigin.Manual, BlockedAtUtc = now, BlockedBy = user.UserId, ExpiresAtUtc = now + lasts,
            };
            db.AccessBlocks.Add(block);
            await db.SaveChangesAsync(ct);
        }
        blocks.Enforce(block);
        siem.EmitSafely(() => SecurityEvents.UserBlocked(block.UserId, nameof(BlockOrigin.Manual), block.ExpiresAtUtc, user.UserId, user.UserPrincipalName));

        // It's in force: a closed tab or a directory that doesn't answer takes nothing back from here.
        if (sid is not null || directory is null || await directory.LookAsync(userId) is not { Sid: { } known } late) return block;
        if (string.Equals(known, user.WindowsSid, StringComparison.OrdinalIgnoreCase))
        {
            // Their own account by another name, which AD didn't say when it was typed.
            await LiftAsync(block.Id, CancellationToken.None);
            RefuseSelf(account, known);
        }
        // A name CaseBook didn't know is kept as a sign-in gives it, which is what the pickers and senders go by.
        if (await AccessBlockUpkeep.FillAsync(factory, block.Id, known, person is null ? late.Account : null, CancellationToken.None) is not { } filled)
            return block;
        blocks.Reload();
        return filled;
    }

    /// <summary>Ends a block. One CaseBook set comes back at the next check while the account is still disabled in AD.</summary>
    public async Task LiftAsync(Guid id, CancellationToken ct = default)
    {
        AdminActionPermissions.Require<AccessBlockService>(user, siem);
        AccessBlock row;
        using (await GuardGate.EnterAsync(ct))
        {
            using var db = factory.CreateDbContext();
            RefuseBlocked(await LiveAsync(db, ct));
            row = await db.AccessBlocks.FirstOrDefaultAsync(b => b.Id == id, ct) ?? throw new KeyNotFoundException("That block no longer exists.");
            if (row.LiftedAtUtc is not null) return;
            (row.LiftedAtUtc, row.LiftedBy) = (clock.UtcNow, user.UserId);
            await db.SaveChangesAsync(ct);
        }
        blocks.Reload();
        siem.EmitSafely(() => SecurityEvents.UserUnblocked(row.UserId, "lifted", user.UserId, user.UserPrincipalName));
    }

    private static string Unknown(string account, AccountStanding? found) =>
        $"CaseBook has never seen {account}" + found?.State switch
        {
            null => "",
            AccountState.NotFound => ", and Active Directory has no such account",
            _ => ", and Active Directory didn't answer, so the name can't be checked",
        } + ". A mistyped name blocks nobody.";

    private async Task<List<AccessBlock>> LiveAsync(IAppDbContext db, CancellationToken ct)
    {
        var now = clock.UtcNow;
        return [.. (await db.AccessBlocks.AsNoTracking().Where(b => b.LiftedAtUtc == null).ToListAsync(ct)).Where(b => b.IsLive(now))];
    }

    private async Task<AppUser?> PersonAsync(string account, CancellationToken ct)
    {
        using var db = factory.CreateDbContext();
        var lower = account.ToLowerInvariant();
#pragma warning disable CA1304, CA1311, CA1862 // EF Core translates ToLower() to SQL LOWER(); the invariant overload doesn't translate.
        return await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Sid.ToLower() == lower, ct);
#pragma warning restore CA1304, CA1311, CA1862
    }

    private void RefuseSelf(string account, string? sid)
    {
        if (string.Equals(account, user.UserId, StringComparison.OrdinalIgnoreCase)
            || (sid is not null && string.Equals(sid, user.WindowsSid, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("You can't block yourself. Ask another administrator.");
    }

    private void RefuseBlocked(List<AccessBlock> live)
    {
        if (live.Any(b => b.IsOf(user.UserId, user.WindowsSid)))
        {
            siem.EmitSafely(() => SecurityEvents.ActionRefused(user.UserId, user.UserPrincipalName, Permission.Administer, nameof(AccessBlockService)));
            throw new ForbiddenException(Permission.Administer, nameof(AccessBlockService));
        }
    }
}
