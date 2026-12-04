# Frontend architecture

The UI is Blazor Server: Razor components rendered on the server, with the browser connected over a SignalR
circuit. There's no separate SPA or client build step. Styling conventions and the component vocabulary are in
[STYLE-GUIDE.md](../STYLE-GUIDE.md); this page covers structure and behavior.

All paths are under `src/IncidentManager.Web/`.

## Rendering model

- **One render mode for everything:** `Components/App.razor` renders `<Routes @rendermode="InteractiveServer">`,
  so every page is interactive over the circuit. No page sets its own render mode.
- Because pages render inside the circuit, `HttpContext` isn't available in components. Code that needs the
  user uses `ICurrentUser` or the cascading `AuthenticationState`.
- `App.razor` is the static host document. It writes the user's saved display preferences onto `<html>`
  (theme, sidebar, density, time zone, clock) so the right theme applies before first paint. It loads CSS and
  scripts from `wwwroot` (nothing from a CDN), injects the white-label brand palette, and holds the reconnect
  dialog.
- **Cache busting:** every CSS and JS reference carries `?v=…`. When you change `app.css` or a script, bump its
  `?v=` in `App.razor` in the same commit, or browsers keep the old file.

## Routing

`Components/Routes.razor` uses `AuthorizeRouteView` with `MainLayout`; unauthorized in-circuit navigation
renders `AccessDenied`, and focus moves to the page's `<h1>` after navigation. A refused first GET of a page is
caught by the server and redirected to `/access-denied?from=…`; an unknown page goes to `/not-found?from=…`.

| Route | Page | Policy | Purpose |
|---|---|---|---|
| `/` | `Home` | ViewCases | Sends roles with `ViewAllCases` to `/program`, everyone else to `/desk` |
| `/program` | `ProgramOverviewPage` | ViewAllCases | Program › Overview, the leadership dashboard. Every Program page carries `Shared/ProgramNav` |
| `/program/team` | `TeamWorkloadPage` | ViewAllCases | Program › Team: open caseload per analyst, unassigned queue |
| `/program/legal` | `LegalRegisterPage` | ViewCases | Program › Legal register: the obligations register on screen (rows open the case's Briefing), beside its CSV |
| `/desk` | `DeskPage` | ViewCases | The Desk (`DeskService`, on `MyWorkService`): since you last looked, what needs you (API imports waiting for review included, CAP-01), your cases with your part, your tasks with why, clocks, quiet changes, pinned, recent escalations |
| `/program/due` | `AgendaPage` | ViewAllCases | Program › Due work: open tasks by due date. `?owner=` |
| `/cases`, `/cases/mine` | `Cases` | ViewCases | Case list ([query parameters](#lists-filters-and-url-state)) |
| `/cases/new` | `CreateCase` | EditCases | New case form |
| `/cases/import` | `CaseImport` | EditCases | Structured import; pending-import queue. `?into=` (existing case), `?pending=` |
| `/cases/{Id:guid}` | `CaseWorkspace` | ViewCases | The case workspace. `?tab=`, `?entity=`, `?evidence=`, `?note=`, `?entry=` (brings one record entry into view) |
| `/cases/{Number}` | `CaseByNumber` | ViewCases | Resolves `2026-14` or `2026-14_Name` and redirects |
| `/find` | `FindPage` | ViewCases | Find: typed results across the cases you can see. `?q=` holds the query, grammar in [workflows/find.md](../workflows/find.md) |
| `/intel/indicators` | `IndicatorsPage` | ViewCases | Intel › Indicators: cross-case indicators, each one's cases and verdicts, paged from the server (CAP-27), with a CSV of the filter. `?entity=` |
| `/intel/campaigns`, `/intel/campaigns/{Id}` | `CampaignsPage`, `CampaignPage` | ViewCases | Intel › Campaigns: list and rollup (`/campaigns/{id}/rollup.json` is the export) |
| `/intel/attack` | `AttackCoveragePage` | ViewCases | Intel › ATT&CK coverage heatmap. Every Intel page carries `Shared/IntelNav` |
| `/program/improvement-actions` | `ImprovementActionsPage` | ViewCases | Program › Improvement actions |
| `/integrity` | `Integrity` | ViewCases | Verify chain, seals, the audit trail (filtered and paged, with `/export/audit.csv`), compliance bundle. `?case=`, `?action=`, `?entity=`, `?key=` (a setting's history), `?from=`, `?to=` (yyyy-MM-dd, UTC) seed the filter; `#audit-trail` is the trail |
| `/access-log` | `AccessLogPage` | Administer | Read and download log |
| `/exports` | `Exports` | ViewCases | Download CSVs and bundles |
| `/program/report` | `ProgramReportPage` | ViewCases | Program › Program report: quarterly program metrics |
| `/account/access`, `/account/api-tokens`, `/account/notifications`, `/account/keyboard` | `Account*` | signed in | My access; personal tokens; notification preferences; keyboard shortcuts (RD-24) |
| `/admin` | `AdminOverview` | Administer | What needs attention (`AttentionSummary`, from `AdminHealth`), getting started, search (`AdminSearchBox`) |
| `/admin/settings/{Section?}` | `Admin` | Administer | Settings and System sections (below) |
| `/admin/templates`, `/admin/gates`, `/admin/data-elements`, `/admin/outcomes`, `/admin/teams`, `/admin/roles`, `/admin/api-tokens`, `/admin/email-templates`, `/admin/config-bundle`, `/admin/users/{UserRef:guid}`, `/admin/style` | `Admin*`, `StyleGuide` | Administer | Case templates, stage gates, data elements, case outcomes, teams (CAP-36, `AdminTeams`, with a webhook card per team), roles and AD mappings (with the access review, CAP-15), system tokens, email wording, configuration bundle, offboarding one person (CAP-30, `AdminOffboarding`; `UserRef` is the `AppUser` row's id, an opaque reference, never a name or account), live style guide |
| `/access-denied`, `/not-found` | `NoAccess`, `NotFoundPage` | signed in | Friendly 403 and 404 |
| `/Error`, `/session-expired` | `Error`, `SessionExpired` | anonymous (blank layout) | Error with a reference id; idle lock landing |

**Admin sections.** `AdminLayout` holds the page's h1 (Administration) with its filter (`AdminSearchBox`), the groups as
page tabs (`AdminLayout.AllGroups`: Overview, Organization, Cases & workflow, Notifications, Integrations, Reports,
Records & evidence, People & access, System; `TabBar` at the Page level, a tab current for any page of its group) and a
group's pages as Sub tabs (UX-60). It cascades `PageHeaderSection`, so each admin page's `PageHeader` renders an h2.
`/admin/settings/{section}` maps to groups in `SettingsCatalog` (`Admin.NamedSettingsSections`, each with a one-line
subtitle): `identity`, `notifications` (Email delivery, Email notifications, Team chat), `integrations`, `sla`,
`taxonomy` (the taxonomy editor, `TaxonomyEditor`, above the severity labels), `regulatory-deadlines`, `reporting`,
`evidence`, `retention` (with the review, `RetentionReviewPanel`), `integrity`, `security`, `search`, `updates`, plus the
system views `server`, `source` and `diagnostics`. `/admin/settings/governance` lands on `evidence`, and `/admin/retention`
and `/admin/taxonomy` send old links to their sections. A catalog group not claimed by a section appears under
`/admin/settings/other` (a test keeps it empty). Each section has one Save bar, held while any changed value breaks its
rules; leaving with unsaved changes prompts. A link ending `#<setting key>` (search, Diagnostics' fixes, an error's
"Change the limit") scrolls to the setting and highlights it (`admin.js`, `imAdmin.reveal`). `AdminSearchIndex` indexes
the settings, pages and server-only settings for the search box and the command palette.

## Layout and navigation

- **`Layout/MainLayout.razor`**: skip link, sidebar, top bar (command-palette button, activity bell, account
  menu), integrity and evidence-drift banners for administrators, an `ErrorBoundary` around the page (reset on
  navigation), and the singletons rendered once per circuit: `ToastHost`, `CommandPalette`, `IdleGuard`.
- **`Layout/NavMenu.razor`**: groups and items as in [the screen tour](../product/screens.md#navigation-shell),
  each gated with `AuthorizeView`. Below 768 px `Shared/PhoneNav.razor` adds Desk, Cases and Find along the bottom (a
  case has its own bottom tabs from `CaseWorkspace`, which watches `(max-width: 767.98px)` through `imMedia` and shows
  `CaseNowNext` with `Show="now"` or `"next"`). Collapses to icons on desktop (state saved per user); below 641 px it becomes
  a top bar with a CSS-only menu toggle.
- **Open-case tabs** (`Shared/CaseTabStrip.razor`, `Services/CaseTabsState`): the user's open cases from
  `CaseTabsService` (stored per user), each tab holding only header state and the URL last used in the case.
  **Open beside** (`Shared/CaseBeside.razor`, hosted by `MainLayout`) shows another case's `CaseBriefing` read only
  beside the page; `.page.has-beside` docks it at 1400 px and up.
- **Command palette** (`Shared/CommandPalette.razor`): `Ctrl+K`, `⌘K` or `/`. Shows pinned and recent cases,
  navigation, the open case's actions (published by the workspace through `Services/CaseCommandRegistry`), "go
  to tab" for the open case, and Find's typed results as you type (`FindService`, a few of each kind, then *See all
  in Find*).
- **Activity bell** (`Shared/NotificationBell.razor`): recent changes by others on cases you can see, updated
  live; unread state per browser.
- **Account menu** (`Shared/ProfileMenu.razor`): identity and roles, links to account pages, *Lock now*, and
  segmented controls for theme, density, UTC or local time (local unless UTC is stored, `wwwroot/js/time.js`), and
  24- or 12-hour clock. Its tour (`Welcome`, set by `MainLayout` when the account has no saved display preferences,
  i.e. its first visit) is a callout under the avatar and then beside the open menu; *Show me around* replays it.

## The case workspace

`Pages/CaseWorkspace.razor` is the shell: it loads the case, routes between views, holds the drafts that must
outlive a tab switch, and composes the regions. Its code is split by concern into partial files beside it
(`CaseWorkspace.Live.cs` live updates, `.Dialogs.cs` opening dialogs and the close-out, `.Panels.cs` the Now/Next pane,
phone layout and panels, `.Acts.cs` one-click acts and palette actions, `.Keyboard.cs` shortcuts). Its regions are in
`Pages/Workspace/`: `CaseHeader` (with `CaseStateLine` and `CasePrimaryAct`), `CaseAccessNotice`, `CaseNotices`,
`CaseViewBar`, `CaseParts`, `CasePhoneTabs`, `CaseActionForm`, `CaseCloseOut` and `WorkspaceDialogs`. Each takes the
case, a `CaseAccess` permissions record and callbacks; draft state that has to survive a tab switch is in plain
classes the shell owns (`CaseActionDraft`, `CloseOutDraft`, each with a `TransitionDraft` for the gate and "when it
happened"). Each part of a view is a component in `Pages/CaseTabs/`.

| Concern | How it works |
|---|---|
| Loading | `CaseService.GetDetailAsync(id)` loads the whole case with its children. Each load records a case open in the access log. A missing or hidden case shows "Case not found". |
| Views | `Workspace/CaseViews`: Record (`Timeline`), Things (`Entities`, `Evidence`, `Attack`, `Connections`, `Impact`), Tasks, Briefing, Paper (`Report`, `Review`, `Audit`). The part keys are the routing keys (`?tab=`, counts, flashes); a view's name in `?tab=` opens its last-used part; `?tab=Notes` opens the Record's Working notes lens. `?tab=` selects one; switching uses `history.replaceState`, so the case isn't reloaded. The address (and the case tab strip's return, RD-21) is rebuilt from the open part and evidence panel, so a closed panel and a followed `?entity=`, `?entry=` or `?note=` link don't come back on a refresh (BUG-489). Each tab is wrapped in its own `ErrorBoundary`. |
| Dialogs | All case dialogs (reclassify, phase, severity, handoff, assign, restrict, legal, materiality, supersede, archive, reopen, legal-hold release) live in the shell, so they work from any view. The transitions (promote or reclassify, severity, phase) open as a **sheet** under the header instead (`CaseActionDraft.IsSheet`, the same `CaseActionForm`): not modal, focus moves into it (`imModal.focusIn`), Esc or Cancel closes it. Choosing Closed opens the close-out view. One generic confirm dialog is offered to tabs through a `RequestConfirm` callback. Shared components: `GateSection` (the gate checklist with override justification), `WhenItHappened` (with nudges), `RationaleHint` and `TransitionWarnings` (open-task and notification warnings). Apply buttons are disabled exactly when the server would reject the input. |
| Live updates | The shell subscribes to `ICaseChangeNotifier`. When someone else saves, it re-reads only the changed parts of the case when the change is to the record, notes, tasks, things, evidence, the brief or the paperwork (anything touching the case itself reloads it whole), flashes the new items in that person's color, puts a dot on other tabs, shows a toast, and shows a "N new entries" pill on the timeline. Your own changes don't flash. Presence avatars (`Shared/CasePresence.razor`) show who else is viewing. All of this is in-process (one server only). |
| Unsaved text | Composer drafts survive tab switches (kept in server memory). Anything else typed and not saved (plain fields, an edit in place, an open action dialog, a side panel's form) is registered with `UnsavedEdits`; a tab switch, the Now/Next pane stepping aside, a panel moving on, leaving the case or a time-display change that would lose it asks Stay / Discard first. Edit on a second row while one is open is refused (`EditSlot`). |
| Permissions | Checked when the case loads and again when they change mid-session; editing controls are hidden for view-only users, with a "View only" note. |
| Keyboard | `1`–`5` switch views; `l` opens the composer, `n` in Working note mode, `t` the task form; `Ctrl+Enter` submits the active composer, or inside an action dialog or sheet applies it (not an archive); in a confirm, a side panel or another dialog it does nothing, even with a sheet open (BUG-328, BUG-370). A form with its own submit keeps it to itself (`.im-own-keys`, with its own Ctrl/Cmd handler that ignores a held key and a save in flight), and the tab's composer gets it only when it's pressed outside such forms (BUG-425): the brief editor saves the brief; a task's edit row, Done form, comment box and the playbook card save, complete, comment and apply; the inline "+ Task" adds that task; "Add to timeline" promotes; the Briefing's notice and reported rows record them; the Impact editor and the related-case link form save; the Entities relationship forms, paste box and suggestions save, parse/add and link; the Review's action composer and action edit row save those (the tab's Ctrl+Enter saves only the review). The command palette, the ATT&CK pickers, the Now/Next pane, the header's renumber field, the timeline filters and the cite picker ignore it. Under the phone's Now/Next view or a tab's error fallback it does nothing. Before any of that, keymap.js makes the focused text field commit what was typed (a "change" event, once), so a save never reads a plain `@bind` field's old value; text fields a keyboard save reads still bind `@bind:event="oninput"` as well (BUG-449). |
| Now/Next pane | `CaseNowNext.razor`: the brief (`CaseBriefCard` with `Pane`), obligations, open tasks with their why (`WhyChip`), next-gate readiness, team, key entities. Shown beside every tab when the viewport is at least 1200 px wide, which `js/media.js` (`imMedia.watch`) reports to the workspace (`OnMediaChanged`). Hidden on the Briefing, which has its own. Narrower, the brief opens from the Briefing. |
| Briefing | `CaseBriefing.razor` (inside `CaseOverviewTab`'s Briefing section): five questions assembled from the case, obligations, governance, team; *Open the brief* shows `CaseBriefCard`; *Copy briefing as text* (`navigator.clipboard`). Read only. |
| Entity panel | `EntityPanel.razor`: a side panel opened from any entity chip, tag or `?entity=`; the verdict picker with its reason, where the case refers to it, tasks, relationships, Seen before and Possibly related (CAP-28). |
| Evidence panel | `EvidencePanel.razor`: opened from an evidence row, a cited-file chip or `?evidence=`; preview on request (`EvidenceService.PreviewTextAsync` for text), integrity, custody, cited by, transfer. |
| State marks | `Shared/SeverityMark`, `RungMark`, `VerdictMark`, `ClockMark`, `PhaseSteps`, `WhyChip`: a word plus a form that isn't colour. Shown on the style guide. |
| Brief | `CaseBriefCard.razor`: the versioned "Where it stands". |

| Tab | Component | Main actions |
|---|---|---|
| Briefing; Things › Impact, ATT&CK, Connections | `CaseOverviewTab` (its `Section` picks the part) | Briefing: brief on narrow screens, recent timeline, notification deadlines and *Mark reported*, next-gate readiness, case details, restriction. Impact: scope and impact. ATT&CK: techniques. Connections: related cases, and the outside parties (`CasePartiesSection`, CAP-34) |
| Timeline | `CaseTimelineTab` | Lenses (including Working notes, which hosts `CaseNotesTab`), filters, the five-mode composer with follow-ups, edit, versions, cite evidence, raise task, correct time, screenshot paste |
| IOCs & entities | `CaseEntitiesTab` | Add, paste, edit, remove; relationships; graph; also-in; related-case suggestions; defang view; STIX |
| Evidence | `CaseEvidenceTab` | Upload, paste, drag and drop; custody; transfer; preview; raise task |
| Tasks | `CaseTasksTab` | Add, apply playbook, complete with result, comments, bulk select, "about" chips |
| Lessons learned | `CaseReviewTab` | Review, improvement actions, lessons-learned report |
| Report | `CaseReportTab` | Profile, TLP, preview, generate, approve |
| Audit | `CaseAuditTab` | Filtered audit trail, CSV export, "Viewed by" |

## Shared components

Use these rather than writing new ones. All are in `Components/Shared/`.

| Component | Use it for |
|---|---|
| `PageHeader` | The single `<h1>` of every page, a factual subtitle, and an actions slot |
| `StatTile` | Summary number tiles (optionally a link) |
| `LoadingBlock`, `SkeletonTable` | Anything that loads after the page connects. Never a bare "Loading…" |
| `ErrorFallback` | Content for an `ErrorBoundary` (page or section scope) |
| `ConfirmDialog` | "Are you sure?" for destructive actions, with the verb on the button |
| `Breadcrumbs` | Trail on deep routes |
| `CasePeek` | Read-only case preview beside a list or in a drawer (counts as a case open) |
| `OwnerSelect` | Pick a directory user, Unassigned, or type an external name |
| `QuickTask` | Raise a task about an entity, evidence file or timeline entry |
| `PromoteToTimeline` | Put a note or task comment on the timeline |
| `GateChecklist` | Stage-gate readiness |
| `TimeNudges` | "Now / −1 h / −15 min / +15 min" buttons beside a time input |
| `DateTimeInput`, `DateInput`, `TimeInput` | Every date, time and date-time field. `DateTimeInput` binds a `DateTime` or `DateTime?` to the minute; `DateInput` a `DateTime` or `DateOnly` (or a nullable one); `TimeInput` a `TimeOnly` or `TimeOnly?` to the minute. All use `@bind-Value` (with `:after`) and pass id, min, max and other attributes through. Don't `@bind` a `date`, `time` or `datetime-local` input directly: Blazor's write-back resets the segment being typed (BUG-408, BUG-426). Dates run from 1970: set `Past="true"` on a field for when something happened (or a filter over past records) to stop at today; otherwise it reaches 20 years ahead (due dates, targets, expiries). A min or max the page sets wins (BUG-606) |
| `TagBoxSource` | Feeds the case's entities to `[[` autocomplete in plain boxes; mark a box with `data-tag-box` (and `data-list-box` for Markdown lists); a box that reopens saved links also gets `data-tag-refs` (`TagText.RefLabels` of its refs), so a pick with one of those names goes in as its link (BUG-450) |
| `ComposerHint`, `WhyThisMatters` | One-line purpose hint under a composer; collapsed explainer on compliance screens |
| `AttackMatrixPicker`, `AttackStepPicker` | MITRE ATT&CK selection. While filtering, the matrix shows only the tactics with a match, under a counts line; the columns are worked out once per filter change (`Application/Mitre/AttackMatrixView`), after a 200 ms typing pause (`TypingPause`), and a keystroke alone doesn't re-render the matrix |
| `ReportPreview`, `RichBlocksView`, `StoredReportTable`, `ReportTemplateLibrary`, `ReportProfilesEditor` | Report preview, stored reports, admin report setup |
| `RegulatoryDeadlineRules`, `TeamWorkloadPanel` | Admin deadline rules; workload panel |
| `AccessDenied`, `AccessSummary` | 403 content; "what my roles allow" |
| `IdleGuard`, `IntegrityAlertBanner`, `EvidenceIntegrityBanner`, `ToastHost` | Hosted once by the layout |
| `Ui.cs` | Badge classes and labels for every enum (`Ui.ClassificationBadge`, `Ui.Label(...)`, SLA wording, tactic colors, glyphs). **Always show enum values through `Ui.Label`**: it applies the administrator's taxonomy labels. |
| `AuditLabels.cs` | Readable names for audit actions |

## State

| State | Where it lives |
|---|---|
| Case data | Fetched from services on load and after each change; no client cache |
| Per-circuit UI state | Scoped services in `Web/Services`: `ToastService`, `TimeDisplay` (UTC or local, 24- or 12-hour), `CommandPaletteController`, `CaseCommandRegistry`, `CaseListMemory` (the case list's last filters, for the breadcrumb) |
| Display preferences | `UserDisplayPreferences` table, rendered into `<html>` on load; mirrored to `localStorage` for the pre-paint script. A first visit with nothing saved follows the OS dark/light setting |
| Activity "last seen" | `localStorage` per browser |
| Filters and sort | The URL query string |
| Drafts | Server memory for the life of the circuit |

## Errors, loading and empty states

- A component that throws shows `ErrorFallback` in place; navigating away resets it. A circuit-fatal error
  shows the framework's "Something went wrong. Reload" bar.
- Service exceptions are turned into messages by `Services/UserFacingError.Describe`: validation, permission,
  stale-edit, gate and argument errors are shown as written; anything else is logged and replaced with a
  generic message. Shown as toasts or inline in dialogs.
- Empty states say what would be there and the next step ("No tasks yet. Add the first one above.").
- When the connection drops, the reconnect dialog in `App.razor` appears; after reconnect failure the page
  offers a reload.

## Forms and validation

Most forms are plain inputs bound to component fields, with the Apply button disabled until the input is valid.
`CreateCase.razor` uses `EditForm`; its request is validated on the server by FluentValidation
(`CreateCaseValidator`). **Client-side checks are for convenience only**: domain methods and services
re-validate everything, and their messages are written to be shown as-is.

## Lists, filters and URL state

- `/cases` keeps every filter in the URL: `classification`, `phase`, `sev` (minimum), `origin`, `q`, `closed`,
  `exercises`, `overdue`, `sla`, `notify`, `referred`, `hold`, `opened`, `scope`, `assignee`, `page`, `sort`,
  `dir`, `size`. Dashboard tiles link to pre-filtered lists. Saved views store the query string.
- List tables use the `im-list` pattern from the style guide: one-line rows, sticky header, sortable headers as
  buttons, severity edge on High and Critical rows.
- Paging is server-side on the case list; other lists load in full (sized for a single team's volume).
- Indicator values never go in URLs; link by entity id instead.

## JavaScript

Scripts are plain files in `wwwroot/js` (the content-security policy forbids inline script), loaded from
`App.razor` and called through `IJSRuntime`.

| File | Does | Used by |
|---|---|---|
| `theme-init.js` | Applies theme, sidebar and density before first paint | `App.razor` `<head>` |
| `theme.js` | Theme, density and sidebar toggles; reports changes to the server | Account menu, nav |
| `time.js` | Display time zone and clock preference | `TimeDisplay`, account menu |
| `markdown-editor.js` | Wraps EasyMDE: value sync, `@` mentions, `[[` entity tags, indent/outdent buttons, dirty tracking | Notes, timeline, review, overview editors |
| `date-field.js` | Date, time and date-time inputs that keep what's being typed: reports changes, and writes a value only when the field doesn't already show it (BUG-408, BUG-426); a value outside the field's min/max isn't sent and is undone on leaving the field (BUG-606) | `DateTimeInput`, `DateInput`, `TimeInput` (every date, time and date-time field) |
| `text-box.js` | Plain text boxes: `[[` entity autocomplete on `data-tag-box`, and list editing (Enter continues, Tab/Shift+Tab nest) on `data-list-box` | `TagBoxSource` (case workspace); timeline, brief, tasks, close-out boxes |
| `entity-graph.js` | vis-network relationship graph; reports dragged positions | Entities tab |
| `keymap.js` | The one keyboard dispatcher (RD-24): the user's keymap from `Application/Preferences/Keymap.cs` (`imKeymap.configure`), global commands to `CommandPalette`, case commands to `CaseWorkspace` (`registerCase`). Single keys never fire while typing and can all be switched off; `Ctrl+K`, `Esc` and `Ctrl+Enter` are fixed | `CommandPalette`, `CaseWorkspace` |
| `modal-a11y.js` | Focus trap and focus return for dialogs; `toStart` scrolls the ATT&CK matrix back to its left edge when its columns change | Workspace and admin dialogs, ATT&CK matrix picker |
| `popout.js` | BUG-726: closes an open popout on Escape anywhere (that Escape is the popout's alone, and focus goes back to its button), a press outside it, or Tab out of it (`Popout` in .NET) | Account menu, Recent activity, the Record's View menu, a case's More on a phone |
| `paste-drop.js` | Paste a screenshot, drag and drop files | Evidence and timeline tabs |
| `idle-timeout.js` | Inactivity detection for the idle lock | `IdleGuard` |
| `motion.js` | Smooth scroll, sticky header, reveal the active tab | Workspace |
| `guide.js` | CAP-44: places a "Show me around" step's card beside its control and rings it, following the control as the page scrolls, resizes or redraws; Escape closes the guide from anywhere and focus goes back to its button. The guides are data in `Components/Shared/PageGuides.cs`, and `PageGuideMarkupTests` checks every step's target is in its page's markup | `ShowMeAround` (`PageHeader`'s `Guide`, the case header) |
| `activity.js` | Per-browser "last seen" for the bell | `NotificationBell` |
| `docx-view.js` | Renders a filled Word template in the browser (docx-preview) | Report preview |
| `brand.js` | Applies a brand-color change live | Admin branding |

A component that calls script from `DisposeAsync` does it through `JS.StopAsync` (`Components/Shared/JsTeardown.cs`): a disposal that throws ends the whole circuit, so a call that can't happen (the tab gone, the call cancelled, a prerender, the script's element already gone) is skipped. `JsTeardownTests` checks every disposal.

Vendored libraries are in `wwwroot/lib` (EasyMDE, vis-network, docx-preview with JSZip, Bootstrap Icons) and
`wwwroot/bootstrap`.

## Theme and design tokens

- Light and dark themes switch on `data-bs-theme` on `<html>`. The choice is saved per user; with nothing saved
  yet, the first visit follows the OS setting.
- Colors, spacing, radius, elevation and type sizes are CSS custom properties (`--im-*`) in `wwwroot/app.css`.
  Every color token is defined for both themes. An administrator can override the accent and ink colors
  (`Branding:*`), injected as a `<style id="im-brand">` block.
- Density: comfortable (40 px rows) or compact (34 px), via `data-density`.
- Breakpoints: 641 px (sidebar becomes the top bar), 720 px (tile grid), 980 px (wide splits stack), 1200 px
  (the Now/Next pane beside the tabs).

## Accessibility

Skip link; one `<h1>` per page with focus moved to it on navigation; dialogs trap focus and return it;
segmented controls use `aria-pressed` (through `Ui.Aria`) or radio semantics; icons are `aria-hidden` with text
labels; loading states announce to screen readers; keyboard shortcuts don't fire inside inputs or editors;
severity and status are never conveyed by color alone (badges carry text).
