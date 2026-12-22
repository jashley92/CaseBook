using IncidentManager.Domain.Entities;

namespace IncidentManager.Application.Abstractions;

/// <summary>
/// S-25 (ADR 0020): the access blocks in force, in memory. Loaded in one snapshot with the roles and AD-group mappings
/// (<see cref="IRoleDirectory"/>), so roles are never live without them.
/// </summary>
public interface IAccessBlocks
{
    /// <summary>Whether anyone is blocked at all: nearly always no, and asked before working out who someone is.</summary>
    bool Any { get; }

    /// <summary>The block in force on the person with this id and (when known) Windows SID, or null.</summary>
    AccessBlock? Find(string? userId, string? windowsSid);

    /// <summary>Puts a block just committed in force at once, then reloads: a reload that fails doesn't delay it.</summary>
    void Enforce(AccessBlock block);

    /// <summary>Reads the blocks, roles and mappings again. A block lifted in the database ends only when this succeeds,
    /// so a failure leaves the person blocked.</summary>
    void Reload();

    /// <summary>The blocks in force changed. Raised on a pool thread with nothing of the caller's context, never on the
    /// flow of whoever made the change.</summary>
    event Action? Changed;
}

/// <summary>S-25: what AD says of an account, for an access block.</summary>
public enum AccountState
{
    /// <summary>It didn't answer, failed, or wouldn't show whether the account is enabled. Says nothing about the account.</summary>
    NoAnswer,
    NotFound,
    Enabled,
    Disabled,

    /// <summary>Past the account's own expiry date (not its password's).</summary>
    Expired,
}

/// <summary>AD's answer about an account's standing: its state, and its name (<c>DOMAIN\sam</c>) and SID when it was found.</summary>
public sealed record AccountStanding(AccountState State, string? Account = null, string? Sid = null);

/// <summary>Asks AD about an account, afresh each time and for a bounded time. Registered only with Windows sign-in.</summary>
public interface IDirectoryAccounts
{
    /// <summary>The account with <paramref name="sid"/>, or, without one, named <paramref name="account"/>
    /// (<c>DOMAIN\sam</c>). Never throws for a directory's failure: that's <see cref="AccountState.NoAnswer"/>.</summary>
    Task<AccountStanding> LookAsync(string account, string? sid = null);
}
