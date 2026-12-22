# 0020. One person can be blocked, and a disabled AD account is

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

Access comes from AD groups through the role mappings ([0003](0003-permissions-as-code-atoms.md)). The only way to take
it from someone at once was to remove a mapping, which takes it from everyone in the group. Disabling the person's AD
account didn't work quickly either: with Windows sign-in the server goes on accepting a logon it has already made for
about 20 minutes, a Blazor circuit keeps the principal it started with, and the S-10 re-check of an open session reads
the mappings, never whether the account is still enabled. A walked-out analyst kept their open case pages, and could
reload them, for that long (S-25).

The design follows a related application's ADR 0034, which closed the same gap in the same Windows-sign-in and
role-mapping model. It's adapted here to CaseBook's audit chain, SIEM catalog, permission atoms and admin pages.

## Decision

- **A block is a row about one person** (`AccessBlocks`): who, why, by whom, and optionally until when (up to a year).
  It overrides every role. Lifted rows are kept. Both changes are in the audit chain, as every entity is, and are SIEM
  events 5407 and 5408. The reason is in the audit trail, not the stream.
- **It matches the account's SID when both sides know it, and otherwise the id CaseBook knows the person by**
  (`DOMAIN\sam`). A renamed account stays blocked, and a newcomer given its old name isn't. A block made while AD didn't
  answer stands by name and learns the SID at the person's next request.
- **It's enforced where permissions are made and again where they're used, from memory**: as a sign-in is given its
  roles (`RoleClaimsTransformer`), as an open session's are re-derived (`SessionPermissionRefresher`), and on every
  `ICurrentUser.Has`, `Permissions` and `Roles`. Each asks before AD is asked anything, so a slow domain controller can't
  keep someone in. The blocks load in one snapshot with the roles and mappings (`RoleDirectory`); a new one is in memory
  as it's saved, whether or not the reload that follows succeeds.
- **A 403 at the door, and the connection dropped.** `BlockedAccessMiddleware` refuses every request, `/_blazor` among
  them. `OpenConnections`, a filter on Blazor's hub, aborts the person's open connections two seconds after the block;
  meanwhile the session re-checks at once (no two-minute tick) and the page goes to the no-access page.
- **They see the ordinary no-access page,** drawn without a circuit. Nothing tells them they were blocked.
- **CaseBook asks AD** every two minutes (`Blocking:DirectoryCheckMinutes`) about the people using it, and as someone
  arrives. Disabled or expired blocks them; enabled again lifts that block, and only a block CaseBook set itself. "Not
  found" needs two checks to agree. A locked account or an expired password does nothing: anyone can lock a colleague
  out by mistyping. No answer does nothing, and is logged. When three or more people, and more than a quarter of those
  checked within ten minutes, would be blocked, none is: that's more likely a fault, and it's logged as one.
- **API tokens aren't blocked.** They belong to a tool, not a session, and the token-owner check already stops a
  personal token whose owner's account is disabled. The person's offboarding page, where the block is also made, lists
  their tokens to revoke.
- **Where it's made:** Administration > Roles & access > Blocked people (anyone, by account) and a person's offboarding
  page. `Administer` for both, asserted at the service (`AdminActionPermissions`).

## Alternatives considered

- **Wait for Windows.** The logon cache is the server's, not something the app can flush, and an open circuit never
  signs in again.
- **Remove the person from their AD groups.** Doesn't reach a session until a new Windows logon, and needs the AD team.
- **Check AD on every request.** Slow, and a domain controller that's down would either lock everyone out or let
  everyone in. The periodic check is bounded and only a clear answer acts; the manual block needs no AD at all.
- **Row-hash the blocks like other access records.** The way back in when no administrator can sign in is a row
  changed in SQL (below), which the record check would then report as tampering. The rows are audited when CaseBook
  writes them; a change in SQL is visible as a block without its audit entry.

## Consequences

- An administrator can't block themselves, and of two blocking each other the second is refused. A rogue administrator
  who acts first can still lock the rest out: the way back is to set `LiftedAtUtc` on the row in SQL, which CaseBook reads
  within 30 seconds ([administration.md](../workflows/administration.md#when-no-administrator-can-get-in)).
- Blazor can't end a circuit from outside. A blocked person's circuit stays in memory, without a connection or a
  permission, until its retention ends.
- Leaving an AD group still reaches a session only with a new Windows sign-in. That's not covered here.
- A block covers CaseBook. It doesn't disable the AD account, and an email already sent still arrives. Pickers and
  notification senders still go by the user mirror, so a blocked person can still be named on a case or sent a digest;
  they can't open what it points to.
- An older version of CaseBook doesn't know the table: rolled back, blocked people get in again.
- The AD check needs the app pool account to read `userAccountControl` and `accountExpires`, which any authenticated
  account can by default.
