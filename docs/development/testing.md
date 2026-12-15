# Testing

What's tested, how to run it, what isn't covered, and what to check by hand before shipping.

## Test projects

| Project | Tests | References | Runs against |
|---|---|---|---|
| `tests/IncidentManager.UnitTests` | ~490 test methods (plus ~160 `InlineData` rows) | Domain, Application, Infrastructure | Plain objects |
| `tests/IncidentManager.IntegrationTests` | ~495 test methods | Application, Infrastructure, Web | In-memory SQLite per test class; some also on SQL Server; `HostStartupSmokeTests` and `ApiEndpointTests` boot the real host; Razor component tests (bUnit) in `Components/` |

Packages: xUnit 2.9, AwesomeAssertions 9 (the Apache-2.0 fork of FluentAssertions, same `.Should()` API),
coverlet (coverage isn't collected in CI), `Microsoft.AspNetCore.Mvc.Testing` for the host test, and bUnit 2 for
component tests (see [Component tests](#component-tests-bunit)). There's no mocking library; fakes are hand-written.
There are **no** browser end-to-end tests.

### Helpers (`tests/IncidentManager.IntegrationTests/TestDoubles.cs` and nearby)

| Helper | Use |
|---|---|
| `TestDbContextFactory` | A new `AppDbContext` per call over a shared SQLite connection, like production's per-operation contexts |
| `FixedClock` | Settable time, so SLA, deadline and seal-cadence tests are deterministic |
| `TestCurrentUser` | Default `analyst1` with the Analyst role; override permissions for custom roles |
| `CapturingSecurityEventSink` | Assert SIEM events |
| `NoOpAuditWriter`, `NoOpCaseNotifications`, `TestSlaTargets`, `TestOptionsMonitor` | Stub out side effects and live settings |
| `Waits.Until`, `Waits.Hang` (`tests/Shared`, both projects) | Wait for a condition rather than a fixed time; the generous limit for anything that should finish (see below) |
| `ManualClock` (`tests/Shared`) | A `TimeProvider` whose timers fire only when the test calls `Advance`, for code that waits with `Task.Delay(delay, time)` |
| `HandlerClientFactory` | An `IHttpClientFactory` whose clients all send through one stub or capturing handler |
| `GateArrivals` (Application, internal) | Counts a test's own calls that have reached `GuardGate` or the template file gate, so a "still waiting behind the gate" check knows they got there |
| `[SqlServerFact]` | Runs only when `CASEBOOK_TEST_SQL` is set |
| `[SqlServerFullTextFact]` | CAP-22: runs only when that server also has Full-Text Search (`SERVERPROPERTY('IsFullTextInstalled') = 1`); skipped, saying so, otherwise. The `mssql/server` image doesn't have it, so the full-text path runs only against a full SQL Server install; the substring fallback is tested everywhere |

The usual setup: open `SqliteConnection("Data Source=:memory:")` in the test class constructor, build options
with `UseSqlite`, often add the real `AuditChainInterceptor`, call `EnsureCreated()`, and frequently seed the three
demo cases with `DevDataSeeder.SeedAsync`. Because of `EnsureCreated`, most tests don't run migrations.

## Running tests

```bash
dotnet test                                                     # everything (SQL Server tests skip)
dotnet test tests/IncidentManager.UnitTests                     # one project
dotnet test --filter "FullyQualifiedName~StageGate"             # by class or namespace fragment
dotnet test --filter "DisplayName~audit"                        # by test name
```

There are no `[Trait]` categories.

**SQL Server tests** (the production engine):

```bash
docker run -d --name casebook-sql -e ACCEPT_EULA=Y -e 'MSSQL_SA_PASSWORD=Local!Test2026' -p 14333:1433 mcr.microsoft.com/mssql/server:2022-latest
export CASEBOOK_TEST_SQL='Server=localhost,14333;User Id=sa;Password=Local!Test2026;TrustServerCertificate=True;Encrypt=False'
dotnet test tests/IncidentManager.IntegrationTests --filter "DisplayName~SqlServer"
```

Each test creates and drops its own database. There are two kinds:

- `[SqlServerFact]` tests in a SQL Server class (the dashboard parity tests, the measured `*ThroughputTests`, which
  write their figures to the test output: `IntegrityCheckThroughputTests` with `CASEBOOK_CHECK_ROWS`,
  `FindThroughputTests` with `CASEBOOK_FIND_ROWS`).
- Theories over `TestDatabase.Providers` (Find, open-case tabs, live updates, the Desk). They run once on SQLite, and
  again on SQL Server when `CASEBOOK_TEST_SQL` is set, as a row named `provider: "SqlServer"`. Without a server the row
  doesn't exist rather than passing as a skip. To put a test on both engines, take `string provider`, start with
  `TestDatabase.Open(provider)` and build contexts from it.

### Component tests (bUnit)

A component test renders a `.razor` component with its injected services, types and clicks in it as a user would,
and checks what it draws and what it calls back. Use one for logic that lives in the page: a type-ahead, a guard that
drops a stale result, a banner that comes and goes, a bulk toggle. Skip components that are only layout.

They live in `tests/IncidentManager.IntegrationTests/Components/`, in the integration project because that project
already references Web and has the SQLite helpers, so a page can run on the real services. Derive from
`ComponentTest` (`Components/ComponentTest.cs`), which registers what pages commonly inject: `ToastService`
(`Toasts`), `TimeDisplay`, `UnsavedEdits`, `IClock` (`Clock`), `ICurrentUser` (`User`, a SysAdmin), `IUserDirectory`,
`ISeverityLabels`, `IMarkdownService`, `ISlaTargetsProvider`, the organization's time zone (UTC), `CaseListMemory`, an
empty `IConfiguration`, bUnit's fake `NavigationManager`, `IJSRuntime` in loose mode (every call answers the default), a
user who meets every policy (so `AuthorizeView` shows its content; narrow it with `Auth`), and the real `CaseService`,
`CaseImportService`, `TeamService`, `NotificationDeadlineService`, `LessonsService` and `NotificationRuleService` over
in-memory SQLite, opened only when one is first asked for. A page that injects something else fails on its first
render naming the missing service: add it to the base if other pages will want it, or register it in the test.

```csharp
public sealed class MyPickerTests : ComponentTest
{
    [Fact]
    public async Task Typing_finds_a_case()
    {
        var open = await CreateCaseAsync("Phishing at the front desk");   // through the real CaseService
        var cut = Render<MyPicker>(p => p.Add(x => x.CaseId, open.Id));
        cut.Find("input").Input("phish");
        cut.WaitForAssertion(() => cut.FindAll("li").Should().ContainSingle());
    }
}
```

- **Fake a service** by registering your own in the test's constructor, `Services.AddSingleton<IFoo>(new FakeFoo())`:
  the last registration wins. Do it before the first `Render` or `Cases`, since bUnit locks the services once one is
  resolved. A script a component reads a value from needs `JSInterop.Setup<T>("name").SetResult(...)`.
- **Make one query slow** to test a stale-result guard (BUG-482, BUG-601): add a `GatedReadInterceptor("text in the
  SQL")` to `Interceptors` in the constructor, `Arm()` it, start the first search without awaiting it
  (`cut.InvokeAsync(() => cut.Find("input").InputAsync(new ChangeEventArgs { Value = "..." }))`), await `Held`, type
  the newer search, then `Release()` and check the newer results stayed (`CaseLinkPickerTests`). It awaits rather
  than blocking, so the renderer stays free; `HeldReadInterceptor` blocks its thread, which would block bUnit's
  renderer too.
- **Use the async event forms** (`await el.ClickAsync(new MouseEventArgs())`, `InputAsync`, `ChangeAsync`) once the
  component has awaited anything (a load, a search, an upload). They finish when the render the event caused has; the
  sync `Click()` doesn't wait for a renderer still busy with earlier work, so an assertion right after it can see the
  page before the click. A component with no awaits (`AttackStepPicker`) is fine with the sync forms.
- **Work that finishes on its own** (a debounced search, an upload, a load started in `OnParametersSetAsync`) is
  checked with `cut.WaitForAssertion(..., Waits.Hang)` or `cut.WaitForElement(...)`. Find elements again rather than
  holding one across a render.
- **A page's address** (`[SupplyParameterFromQuery]`): navigate the fake first,
  `Services.GetRequiredService<NavigationManager>().NavigateTo("cases/import?into=...")`, then render. **An upload**:
  `cut.FindComponent<InputFile>().UploadFiles(InputFileContent.CreateFromText(json, "case.json"))`.
- **A write that fails partway** (to get rows an interrupted apply already wrote): a `DbCommandInterceptor` that
  throws on the matching command once armed (`CaseImportPageTests.RefusedInsert`).
- **What a keystroke renders**: `cut.RenderCount` counts a component's renders, so a test can check that a keystroke
  waiting out its typing pause draws nothing, and the box's `value` attribute shows whether a render sent older text
  over what was typed (`AttackMatrixPickerTests`).
- **bUnit's `NavigationManager` raises `LocationChanged`** on every `NavigateTo`. To test what a component does when
  the address has changed without it being told (on the server that arrives after a round trip to the browser),
  register a `NavigationManager` of your own that only sets `Uri` (`DataTablePageAddressTests.QuietNavigation`).

### Writing tests that don't flake

A test that passes on an idle machine has to pass on a busy one too: CI, or several suites at once. The integration
tests take about 1 m 45 s with roughly 15 running at a time, and were checked by running four copies of the
integration project and two of the unit project at once, with `-- xUnit.MaxParallelThreads=-1`, three times. That
found every flake fixed here; repeat it after a change to timing-sensitive tests:

```bash
for i in 1 2 3 4; do dotnet test tests/IncidentManager.IntegrationTests --no-build -- xUnit.MaxParallelThreads=-1 & done
for i in 1 2; do dotnet test tests/IncidentManager.UnitTests --no-build -- xUnit.MaxParallelThreads=-1 & done; wait
```

- **Wait for a condition, never a fixed time.** `await Waits.Until(() => cond, what: "...")` checks every 10 ms and
  throws a `TimeoutException` naming what it waited for after 30 s. There are overloads for an async check and for
  "the next value that passes". Don't hand-roll a `while (... && DateTime.UtcNow < deadline) await Task.Delay(20)`
  loop, and don't `Task.Delay(200)` and hope the other thread got there.
- **A limit on something that should finish is a hang guard: make it `Waits.Hang` (3 minutes).** A save, a host
  starting, a signal from another thread. A healthy run never waits it out, so a long limit costs nothing, and a
  tight one (5 s was common) fails tests that are fine on a slow machine. `Task.WhenAny(work, Task.Delay(Waits.Hang))`
  and `.WaitAsync(Waits.Hang)` are both fine.
- **A timeout the code under test applies isn't a hang guard.** Where a test gives a lookup a short time before it
  counts as hung (`SidNames`, `WindowsNames`), a fake that hangs should wait for the test to release it, and the
  timeout should be long enough for a call that doesn't hang to answer on a busy machine: 1 s, not 150 ms.
- **Code that waits takes an optional `TimeProvider`,** and its test passes a `ManualClock` and calls `Advance`
  instead of sleeping through the delay (`RowHashUpgradeHostedService`, `CyberArkCcpSecretProvider`'s cache, the
  ATT&CK picker's typing pause). `ManualClock.Pending` tells the test when the code has started its delay.
- **"Still waiting behind the gate" waits for the calls to arrive first.** The gates are static, so other tests share
  them. Start `using var arrivals = GateArrivals.Watch();` just after the test takes the gate, start the calls, then
  `await Waits.Until(() => arrivals.At(GateArrivals.Guard) >= 2)` before asserting they haven't finished. Without it,
  a check that ran before they got there passed without proving anything. A new way of taking a gate goes through
  `GateArrivals.Arrive` (`ImportWriterGateTests` reads the gate calls from source).
- **"Nothing happens" checks** (a backed-off relay isn't called again, a second upgrade waits for the first) can only
  wait a while and look. Keep those short and one-sided: they can pass when they shouldn't on a slow machine, but
  never fail when they shouldn't.
- **A test hook that changes behavior applies to the test's own flow, not the process.** Test classes run in
  parallel in one process, so a static a test sets reaches every other test running at the time. When
  `EmailSender.SendTimeoutOverride` was a plain static, the timeout tests' 1 s limit timed out other email tests'
  sends under load; it's an `AsyncLocal` now, like `DeliveryWatch` and `GateArrivals`. A setting the code reads on a
  timer is better as a constructor argument. (`RoleDirectory.RetryEvery` is still a static; it only makes other
  tests' retries faster.)
- **Don't put an assertion under an `if` the test doesn't control.** If a precondition makes the check meaningful,
  assert the precondition (`noOutcomes.CaseOutcomes.Should().NotBeEmpty(...)`). An `if` on a theory's own parameter
  is fine.
- **Don't order rows by sleeping.** Windows' clock moves in ~15 ms steps, so two stamps a `Task.Delay(5)` apart can
  tie. Move a `FixedClock` or `ManualClock`, or backdate the older row.
- **A tuple subject is typed explicitly.** AwesomeAssertions checks a tuple with a typed `Be(T)`, and `T` picks up the
  compiler's null-state from earlier lines, so `(a, b).Should().Be((null, "x"))` can warn CS8620 once `a` is known to
  be non-null. Write `(string? A, string? B) s = (a, b); s.Should().Be((null, "x"));`.

**Why each test still builds its own schema:** `EnsureCreated` on a fresh in-memory SQLite database takes about
45 ms, and copying a ready one (`SqliteConnection.BackupDatabase`) about 0.2 ms. Over ~2,000 tests that's ~90 s of
CPU, but with ~15 running at once it's a few seconds of a 1 m 45 s run, not worth moving ~100 test classes onto a
shared template. Measure again if the suite's time grows.

### The query budget

Timings are too noisy to fail a PR on, but the regressions that matter have signatures that don't vary: a query or a
save per row, a read of a whole table to show a page of it. `QueryBudget/QueryBudgetTests.Hot_paths_stay_within_their_query_budget`
(CAP-46) measures those on every change, in the `build-test` job's `dotnet test`. It seeds a fixed set of cases
(`QueryBudget/Seed.cs`: 60 cases with entries, notes, tasks, indicators and a colleague's audit trail, written through
the audit chain) on in-memory SQLite and a fixed clock, then runs each hot page's service calls as the page makes them
and counts, through `QueryBudget/QueryCounter.cs` (an EF Core command and save interceptor):

| Number | What it counts | What grows it |
|---|---|---|
| `roundTrips` | Every command sent: queries, scalars, a save's batches, `ExecuteUpdate`/`ExecuteDelete` | A query per row |
| `saves` | `SaveChanges` calls | A save per row |
| `rowsWritten` | Entries each save wrote, plus rows an `ExecuteUpdate`, `ExecuteDelete` or raw statement changed | Writing on a read path |
| `rowsRead` | Rows read back through each reader (a save's own batches left out) | An unbounded read, paging in memory |

The pages are the Desk (`Desk`), opening a case (`Case.Open`, and `Case.Reopen` past the access log's window), Find
(`Find(word)`, `Find(in:notes)`, `Find(indicator)`) and the Cases list (`Cases.List` as the page opens, then closed
too, a search, and mine). Each is compared with `tests/IncidentManager.IntegrationTests/Golden/query-budget.json`. A
number may go over by a tenth, and at least by one round trip or save or ten rows (`QueryBudgetTests.Allowance`),
before the test fails, naming each page and number that grew. A number that fell well below its budget is noted in
the test's output, so the budget can be tightened. It counts, never times, so it's the same on every run and machine;
keep it that way (a hot read that takes the system's time rather than `IClock` would make it drift with the calendar).

To accept a deliberate change (a query that earns its place, data a page now needs), rewrite the budget, review the
diff and commit it with the change, saying why in the PR:

```bash
CASEBOOK_UPDATE_BUDGET=1 dotnet test tests/IncidentManager.IntegrationTests -c Release --filter "FullyQualifiedName~QueryBudgetTests"
git diff tests/IncidentManager.IntegrationTests/Golden/query-budget.json
```

The reviewer sees the numbers that moved in that diff. A new hot page is added to `QueryBudgetTests.MeasureAsync` and
gets its budget the same way: until it has one, the test fails naming it. The budget is SQLite's only: SQL Server
batches saves differently and isn't measured.

### Upgrade-path test

`tools/upgrade-test/upgrade-path.sh <from-tag> [<to-ref>]` installs an old release into a fresh SQL Server
database (migrated and seeded with demo cases and an audit chain), then starts your working tree against the same
database. It passes when the new build comes up healthy with every migration applied and every case and audit row
intact.

```bash
export CASEBOOK_TEST_SQL='Server=localhost,14333;User Id=sa;Password=Local!Test2026;TrustServerCertificate=True;Encrypt=False'
export SQLCMD='docker exec casebook-sql /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P Local!Test2026'
tools/upgrade-test/upgrade-path.sh v1.0.0
```

Run it from Git Bash on Windows (`MSYS_NO_PATHCONV=1` may be needed for the docker paths).

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main` and on pull requests, **except** when only Markdown, `docs/`,
`LICENSE` or `.gitignore` changed.

| Job | Step | Guards against |
|---|---|---|
| `build-test` | `dotnet build -c Release`, `dotnet test` | Regressions (SQLite), and the hot paths' query budget ([above](#the-query-budget)) |
| | SonarQube Cloud analysis (main and PRs, when `SONAR_TOKEN` is set), waiting for the quality gate | A red quality gate (fails the build) |
| | `tools/ci/check-migrations-immutable.sh` | Editing, deleting, renaming or squashing a migration that shipped in a `v*` tag |
| | `tools/ci/check-asset-versions.sh <base>` | A changed script, stylesheet or component stylesheet (`*.razor.css`) whose `?v=` in `App.razor` didn't change, so browsers keep the cached copy; or a line `App.razor` loaded at the base dropped (by a merge, say). Run it locally with no argument to check work in progress against `origin/main` |
| | `dotnet ef migrations has-pending-model-changes` (SQL Server and SQLite) | A model change without a migration, which would stop the upgraded app from starting |
| | `dotnet list package --vulnerable --include-transitive` | Known-vulnerable packages (fails the build) |
| | deprecated package report | Information only |
| `upgrade-path` (SQL Server 2022 service container) | SQL Server tests | Provider-specific behavior |
| | `upgrade-path.sh` from the three newest release tags **and** the first release (v1.0.0) | Upgrades breaking existing databases |

The immutability, model and vulnerable-package checks run even when the Sonar step or a test failed, so a SonarQube
Cloud outage doesn't hide them.

CodeQL runs through GitHub's default setup, not a workflow file. Dependabot proposes weekly NuGet and GitHub
Actions updates (EF Core and `Microsoft.Extensions.*` majors are held back). EF Core packages are pinned to an exact
version, and they and the `dotnet-ef` tool arrive in one grouped PR so the tool always matches the packages.

`.github/workflows/release.yml` runs on a `v*` tag. It first runs every CI job above on the tagged commit, except
Sonar, which only analyses `main` and PRs. Instead, `tools/ci/check-sonar-quality-gate.sh` finds SonarQube Cloud's
analysis of the tagged commit on `main` and refuses the release unless its quality gate passed. It waits up to 15
minutes for that analysis, so a tag pushed with the commit is fine. Commits that differ from the tagged one only in
paths CI ignores (`*.md`, `docs/`, `LICENSE`, `.gitignore`) hold the same code, so an analysis of any of them counts:
the newest code commit before a release-notes tag, and a docs commit pushed after it in the same push. A commit with
none of these is refused: one that isn't on `main`, or one whose CI on `main` failed before Sonar or was cancelled by
a newer push. Tag a commit whose CI on `main` passed, with the release notes already in. Without `SONAR_TOKEN` (a fork) the check warns and is skipped. The job then
re-checks migration immutability, publishes the app and builds `casebook-<tag>.zip` (`app/`, `deploy/`,
`migrations-sqlserver.txt`, `VERSION.txt`) with a `.sha256`, signs it with the `RELEASE_SIGNING_KEY` secret (failing
without it, or when the key isn't pinned in `deploy/lib/CaseBookReleaseKeys.ps1`), checks the signed bundle with
`deploy/Test-CaseBookBundle.ps1 -Offline`, then creates the GitHub release with the zip, `.sha256` and `.sig`
([releasing.md](releasing.md)).

To check a commit by hand: `SONAR_TOKEN=... SONAR_WAIT_SECONDS=0 bash tools/ci/check-sonar-quality-gate.sh <sha>`.

## What is covered

| Area | Unit | Integration | Notes |
|---|---|---|---|
| Integrity: hash chain, seals, tamper detection, evidence re-hash, ledger script, compliance bundle | 42 | 23 | Includes direct-database tampering and a "competent rewrite" only the seal catches |
| Authorization, need-to-know, roles, API tokens, access log | 27 | 56 | `CaseActionPermissionsTests` checks every mutating method is mapped |
| Case lifecycle: numbering, classification, reopen, concurrency, legal hold, materiality, exercises, templates, transition times | 87 | 78 | |
| Stage gates | 12 | 15 | Including the close-gate data migration |
| Timeline, narrative, entities, mentions, citations | 21 | 8 | |
| Tasks | 4 | 21 | |
| Import (case documents, STIX, CSV) | 7 | 21 | Including that the committed schema matches the code |
| Threat intel: IOCs, STIX, ATT&CK, campaigns, TLP | 30 | 24 | |
| Reporting: Word, templates, diagrams, defanging, Markdown, CSV, lessons, program report | 67 | 42 | |
| Dashboards, SLA, workload | 35 | 16 | Includes SQLite/SQL Server parity |
| Settings, configuration bundle, secrets, taxonomy, data elements, preferences | 33 | 82 | |
| SIEM | 15 | 15 | |
| Deadlines and reminder scanners | 19 | 36 | |
| Notifications (email, chat) | 52 | 9 | |
| Real-time, activity, agenda and ICS | 20 | 21 | |
| Evidence upload, search | 8 | 19 | |
| Health, host startup, error messages | 9 | 9 | `HostStartupSmokeTests` boots the real host and fetches `/health/live` and `/cases` |

## What is not covered

- **The browser.** No end-to-end tests. Component tests cover a few pieces of page logic (the ATT&CK step picker, the
  related-case picker, the import page's target picker, banner and Check all / Uncheck all); most UI logic in `.razor` files (dialogs, forms, the workspace) is exercised only through its
  services.
- **HTTP endpoints**, mostly. `HostStartupSmokeTests` covers a few downloads (passive loads, the download budget, 404s,
  CAP-12's evidence package once by its ticket)
  and `ApiEndpointTests` the `/api` endpoints of CAP-09, CAP-13 and CAP-14 (token sign-in, scoping, the 304 and
  `since`, the feed's rate limit, the access log and SIEM 5304). The import POST's 5 MB limit, security headers and
  the page redirects have no request-level tests; their services do.
- **Windows authentication** and real AD group resolution (CI runs on Linux).
- **Background-service wrappers** (the scanners they call are tested).
- **SQL Server** beyond the tests above and the upgrade test; most tests use SQLite with `EnsureCreated`, not the SQL
  Server migrations.
- **PowerShell deploy scripts** (no Pester tests).

## Manual checks before a release

Work through these in the browser against a freshly seeded demo database (and, ideally, SQL Server):

1. Create a case with indicators that match an open case; confirm the duplicate prompt, then link.
2. Promote a Complex Event; check the gate, the renumbering and the milestone.
3. Add an investigation entry, a decision and an event step with actor and target; edit the entry and check the
   version history; correct a transition time.
4. Upload evidence, preview it, download it, record a transfer; check the custody list.
5. Add a note with an @mention and a `[[` tag; put it on the timeline.
6. Add, complete (with result to the timeline) and comment on a task; apply a playbook.
7. Close the case through the gate with an override; check the flagged milestone; reopen it.
8. Restrict a case; confirm it disappears for a second identity (`?as=`) without the clearance, and reappears
   when assigned.
9. Generate a report draft, approve it, verify its hash; generate with a Word template.
10. Integrity → Verify now reports VALID; the compliance bundle downloads.
11. Administration: change a setting and see it take effect; edit a role and see a signed-in tab update within
    two minutes.
12. Light and dark themes, and phone width, on the pages you changed.

## Critical paths: always test when touching

| If you touch | Make sure a test covers |
|---|---|
| `AuditChainInterceptor`, `HashChainService`, any `BuildCanonicalContent` | Chain verification still passes on existing data; tampering is still detected |
| `CaseQueryExtensions`, `CaseRestrictionPolicy`, `CaseAudience` | A restricted case stays invisible to an unassigned, uncleared user, including in exports, search and campaigns |
| `CaseActionPermissions`, `AdminActionPermissions`, `RoleDefinitions` | The permission each action needs; a refusal |
| `DbSettingsConfiguration`, `SettingsCatalog` | A non-whitelisted row is still rejected on load |
| Evidence endpoints and `ImageSniffer` | Non-images aren't served inline |
| `Csv` | Formula-injection characters are still neutralized |
| Migrations | Both providers; the upgrade test; a data-migration test if you change existing rows |
| `CaseMilestones`, report timeline | Screen and report agree |
