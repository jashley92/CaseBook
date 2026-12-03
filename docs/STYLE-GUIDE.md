# CaseBook Design System Style Guide

Developer-facing conventions for the CaseBook UI (a .NET 10 Blazor Server SOC
incident/breach case-management app). This is the single source of truth for how
pages, badges, colors and copy should look. Every new or changed page must conform.

---

## 1. Purpose & scope

CaseBook has one design system: brand tokens, a shared page skeleton, and a small
family of badge/tile helpers. This guide documents what already exists so screens
stay visually consistent without re-inventing styles per page. If you are adding a
page, a panel, a table or a status chip, use the primitives below rather than
hand-rolling markup or reaching for raw Bootstrap utilities.

This guide covers styling and copy. For how the UI is built (routing, layouts, state, the
shared component catalog, JavaScript modules), see
[architecture/frontend.md](architecture/frontend.md).

Where to look in the code:

- Tokens and component CSS: `src/IncidentManager.Web/wwwroot/app.css`
- Presentation helpers: `src/IncidentManager.Web/Components/Shared/Ui.cs`
- Shared components: `PageHeader.razor`, `StatTile.razor` (same folder)
- Canonical pages: `Components/Pages/Home.razor`, `Components/Pages/Cases.razor`

---

## 2. Theming

CaseBook themes switch on the `data-bs-theme` attribute (Bootstrap's mechanism):
`light` or `dark`. The theme is the user's choice, saved to their account and written
onto `<html>` by the server, so it applies before first paint (`js/theme-init.js`).
Only a first visit with nothing saved falls back to the OS `prefers-color-scheme`.
Never gate colors on the OS media query in CSS: style through the tokens, which switch
on `data-bs-theme`.

Rules:

- All colors come from `--im-*` custom properties. Never hardcode a hex value in a
  component (saturated hex belongs only in graph/bar fills; see section 4).
- Never use Bootstrap semantic colors (`bg-primary`, `text-danger`, `bg-info-subtle`)
  for domain UI. They do not follow the brand tokens and drift between themes.
- Every token you rely on must be defined for both themes. Light values live on
  `:root`; dark overrides live under `[data-bs-theme="dark"]`. If you add a token,
  add it in both blocks.

```css
:root            { --im-surface: #ffffff; --im-text: #1f2733; }
[data-bs-theme="dark"] { --im-surface: #1a212a; --im-text: #e6edf5; }
```

The brand is charcoal + gold: gold (`--im-gold`) is the single accent (links,
focus, active state); charcoal ink (`--im-ink`) carries structure and the primary
button. A Bootstrap bridge in `:root` retints `--bs-primary`, `--bs-link-color` and
`--bs-border-radius` so global components inherit the brand without per-element work.

---

## 3. Color tokens

The main `--im-*` roles. Semantic severity/phase/classification tints are
`[bg / fg / border]` triples; the guide lists the family, not every member.

| Token | Role |
|-------|------|
| `--im-gold`, `--im-gold-strong` | Brand accent fill; deeper gold for hover on dark |
| `--im-ink`, `--im-ink-hover` | Charcoal structure color and primary button |
| `--im-bg` | Page background |
| `--im-surface`, `--im-surface-2` | Card / raised surface, and a subtler second surface |
| `--im-border`, `--im-border-strong` | Default and heavier hairline borders |
| `--im-text`, `--im-text-muted` | Body text and secondary/muted text |
| `--im-accent`, `--im-accent-strong` | Brand fill / active indicator; deeper accent for data-ink |
| `--im-accent-text` | AA-legible gold for links and emphasis |
| `--im-accent-bg`, `--im-focus` | Soft accent wash; focus ring |
| `--im-danger` / `--im-danger-bg` | Problem foreground / soft background |
| `--im-warn` / `--im-warn-bg` | Attention foreground / soft background |
| `--im-ok` / `--im-ok-bg` | Healthy foreground / soft background |
| `--im-neutral` / `--im-neutral-bg` | Neutral state foreground / soft background |
| `--im-sev-{info,low,med,high,crit}-{bg,fg,bd}` | Severity tint triples |
| `--im-phase-{open,active,closed}-{bg,fg,bd}` | Case-phase tint triples |
| `--im-scrim` | Scrim behind blocking modals (see §3a) |

---

## 3a. Scale tokens (spacing / radius / elevation / type)

Color is not the only scale. Spacing, radius, elevation and type sizes come from
tokens too (UX-03). Values equal the literals already in use, so adopting a token
never shifts the pixels. **Reach for these in new work instead of ad-hoc `px`/`rem`**
so density and elevation stay consistent; see them live at `/style`.

| Token | Value | Use |
|-------|-------|-----|
| `--im-space-1…6` | 4 / 8 / 12 / 16 / 24 / 32 px | Gaps, padding, block margins (4px grid) |
| `--im-radius` | 0.5rem | Controls, badges, chips (`--im-radius-sm` is an alias) |
| `--im-radius-lg` | 0.75rem | Cards, stat tiles, panels, modals (`--im-radius-xl` is an alias) |
| `--im-radius-pill` | 999px | Pills |
| `--im-shadow-sm` | — | Toasts |
| `--im-shadow` | — | Dropdowns / floating panels |
| `--im-shadow-lg` | — | Modals |
| `--im-text-xs` / `-sm` / `-table` / `-base` / `-lg` / `-xl` | 0.75 / 0.85 / 0.875 / 1 / 1.15 / 1.6 rem | The six steps (UX-51): `xs` labels and badges, `sm` secondary text, `table` table cells, `base` body, `lg` section and card titles, `xl` page titles (`-md` is an alias of `base`) |
| `--im-text-display` | 2.2rem | Stat values only |
| `--im-label-size` / `-weight` / `-tracking` | xs / 600 / .06em | The one small-capitals label (`.im-cap`): every uppercase heading |

**Guarded.** `DesignTokenGuardTests` counts the raw font sizes, colours and radii in `app.css`, the scoped
`*.razor.css` and `style=` attributes, and fails if a count rises (use a token) or falls below its baseline (lower the
baseline, so the gain is kept). Bootstrap's h2–h6 are mapped onto the scale (`lg`, h6 `base`).

Adoption is incremental: the shared shell (`.im-card`, `.im-tiles`, `.im-stat`,
`.im-badge`, `.im-table`), the exact-match shadows, and the Bootstrap radius bridge
use the tokens today. A few off-grid legacy values (e.g. 14px block margins, 11px
icon-chip radius) remain literal and are normalized as files are touched.

**Breakpoints** cannot be `var()`-driven inside `@media`, so they live as a documented
convention rather than tokens. The canonical set:

| Width | Meaning |
|-------|---------|
| `641px` | Sidebar collapses to the mobile top bar (the load-bearing one — keep it) |
| `720px` | Stat-tile grid drops from 4 to 2 columns |
| `980px` | Wide two-column splits stack |
| `1400px` | The case workspace's context rail moves beside the tabs |

Prefer these when adding a media query; avoid inventing new near-neighbors
(the old 520/640/820 spread is what this convention replaces).

---

## 3b. The shared pieces and their rules (UX-51 to UX-63)

| Piece | Use | Rule |
|-------|-----|------|
| `TabBar` (`TabLevel.Page`, `TabLevel.Sub`) | A page's views (underlined), the parts inside one view (segmented) | Two levels, nothing else. Links (`Href`) or buttons (`Key` + `OnSelect`); a link stands for a group of pages with `Key` and `Active`. |
| `Card` (`Title`, `Icon`, `Info`, `Actions`, `Compact`, `Flush`) | A titled section | `Compact` is a side rail's card (the title as a label). Bootstrap `.card` and `.im-card` are drawn to match. |
| `DataTable<TItem>` | Any list of rows | Sticky header, 50 rows a page with its pager (or the caller's pages: `TotalCount`, `Page`, `OnPage`), the row opens on click (`OnRowClick`), other actions in `RowActions` show on hover and focus. On a phone it scrolls inside itself. A plain table's row action uses `.im-row-act`. |
| `StatusText` (`Plain`, `Muted`, `Ok`, `Warn`, `Danger`) | A state in words | Colour and an icon only for attention. |
| `PageHeader` | The page's h1 | Inside Administration (`PageHeaderSection`) it is the section's h2. |

- **A case in a list** leads with its title; the number sits small and quiet under it (`.im-casenum`), never in
  `<code>` (guarded).
- **Colour is for attention**: a breached or at-risk clock, overdue work, malicious, a Critical or High severity.
  Classification and severity are `RungMark` and `SeverityMark`, the phase a word (the `Ui.*Badge` helpers for them
  are guarded out of components; the style guide page keeps them as reference). Links in lists and tabs are in the
  text colour; gold is for actions.
- **Dates** go through `TimeDisplay`: `Short`/`Long` ("20 Oct 2026, 21:04 UTC-04:00"), `Stamp` under a header or
  heading that names the zone once, `Brief` where recency matters, and `TimeDisplay.Utc`/`UtcLabelled`/`UtcDay` on the
  audit and system pages (UTC, 24-hour, to the second). Times in tables use `.im-time`. An attack step's stated time
  keeps `StepTime`'s wording. `ToString("u")` or a date-and-time pattern in a component fails a guard.
- **Search** is the palette (Ctrl K); Enter on words opens the results on Find. A box on a page filters that page and
  says so (*Filter …*, a funnel).
- **Exports** live on Exports; a page offers *Export these* (or *Export this view*) for what its filters hold.
- **Inputs** are one size (the small size) across the app.

---

## 4. Badges

The key rule: never use a raw Bootstrap badge (`badge bg-*`, `bg-info-subtle
text-info-emphasis`, etc.). Every chip in CaseBook is an `.im-badge` (soft tint,
AA-legible same-hue text, theme-aware border) plus one modifier class.

Two ways to get one:

1. Domain concepts go through the `Ui.*Badge(...)` helpers in `Ui.cs` (classification, severity and phase are
   marks in components now, see 3b; the SLA, link and disposition helpers stay). They return
   a full `im-badge ...` class string, so you spread the result onto a `<span>` and
   pair it with the matching `Ui.Label(...)`/`Ui.SlaLabel(...)` text.

   | Helper | Returns (example) | For |
   |--------|-------------------|-----|
   | `Ui.ClassificationBadge(c)` | `im-badge im-cls-breach` | Adverse / Incident / Breach / intake |
   | `Ui.SeverityBadge(s)` | `im-badge im-sev-high` | Informational → Critical |
   | `Ui.PhaseBadge(p)` | `im-badge im-phase-open` | Case lifecycle phase |
   | `Ui.SlaBadge(s)` (+ `Ui.SlaLabel(s)`) | `im-badge im-sla-atrisk` | Response-SLA state |
   | `Ui.CaseLinkBadge(t)` | `im-badge im-b-info` | Case-to-case link type |
   | `Ui.DispositionBadge(d)` | `im-badge im-b-danger` | Entity disposition |

   ```razor
   <span class="@Ui.ClassificationBadge(c.Classification)">@Ui.Label(c.Classification)</span>
   <span class="@Ui.SeverityBadge(c.Severity)">@SevLabels.For(c.Severity)</span>
   <span class="@Ui.SlaBadge(sla.State)">
       <span class="bi @Ui.SlaGlyph(sla.State)" aria-hidden="true"></span> @Ui.SlaLabel(sla.State)
   </span>
   ```

2. Generic state/status/count chips (no dedicated helper) use `im-badge` plus one of
   the five tone modifiers directly in markup:

   | Tone class | Meaning |
   |------------|---------|
   | `im-b-neutral` | State / label / count (default, no signal) |
   | `im-b-info` | Informational (blue) |
   | `im-b-ok` | Healthy / complete (green) |
   | `im-b-warn` | Needs attention (amber) |
   | `im-b-danger` | Problem (red) |

Do / don't:

```razor
@* Don't: raw Bootstrap badge (off-brand, drifts between themes) *@
<span class="badge bg-info-subtle text-info-emphasis">Opened today</span>

@* Do: token-driven im-badge tone *@
<span class="im-badge im-b-info">Opened today</span>
```

Note on saturated hex: `Ui.SeverityColor(...)` and `Ui.DispositionColor(...)` return
solid hex (e.g. `#dc3545`). These are ONLY for graph node and bar/chart fills where a
strong opaque color is needed. They are not for badges or text; use the tint tokens
and badge helpers for anything chip-shaped.

---

## 5. Page structure

Every top-level page follows the same skeleton.

1. Open with `<PageHeader>`. It renders the page's single `<h1>` plus an optional
   subtitle and an optional right-aligned actions slot.

   ```razor
   <PageHeader Title="Cases" Subtitle="@_asOf">
       <Actions>
           <a class="btn btn-sm btn-outline-secondary" href="export/metrics.csv" download>
               <span class="bi bi-download" aria-hidden="true"></span> Export this view
           </a>
       </Actions>
   </PageHeader>
   ```

   `PageHeader` parameters:

   | Parameter | Type | Notes |
   |-----------|------|-------|
   | `Title` | `string` | Required. Becomes the page `<h1>`. |
   | `Subtitle` | `string?` | Optional. Rendered only when non-blank. |
   | `Actions` | `RenderFragment?` | Optional right-side slot for buttons/labels. |
   | `Crumbs` | `IReadOnlyList<Crumb>?` | Optional breadcrumb trail above the title. |
   | `Guide` | `string?` | Optional key of the page's guide in `PageGuides` (CAP-44): the header offers "Show me around". |

2. Summary rows use an `im-tiles` grid of `<StatTile>` (4 across, 2 across on narrow).

   ```razor
   <div class="im-tiles">
       <StatTile Icon="bi-folder2-open" Value="d.OpenCount" Label="Open cases" Tone="accent" Href="cases" />
       <StatTile Icon="bi-shield-exclamation" Value="d.Breaches" Label="Open breaches"
                 Tone="@(d.Breaches > 0 ? "danger" : "accent")" Href="cases?classification=Breach" />
   </div>
   ```

   `StatTile` parameters:

   | Parameter | Type | Notes |
   |-----------|------|-------|
   | `Icon` | `string` | Required. Bootstrap-icon class, e.g. `bi-folder2-open`. |
   | `Value` | `object?` | Required. The number/text shown large. |
   | `Label` | `string` | Required. Caption under the value. |
   | `Tone` | `string` | `accent` (default), `danger`, `warn`, `ok`, `neutral` (maps to `im-tone-*`). |
   | `Href` | `string?` | Optional. Renders the tile as a drill-in link. |
   | `TitleText` | `string?` | Optional. Hover title; defaults to `View {Label}`. |

3. Content sits in `Card`s (see 3b); a list is a `DataTable`. Older pages still use `im-card` panels headed by an
   `im-section-head`, drawn to match; move them to `Card` as they're touched.

   ```razor
   <div class="im-card">
       <div class="im-section-head">
           <span><span class="bi bi-folder2-open" aria-hidden="true"></span> Case list</span>
           <span class="im-section-note">@_page.Total cases</span>
       </div>
       <table class="table table-hover align-middle im-table">
           <thead><tr><th>Case #</th><th>Classification</th><th>Severity</th></tr></thead>
           ...
       </table>
   </div>
   ```

---

## 6. Microcopy voice

CaseBook reads like a modern security tool: terse, functional, informative. Write
for an analyst mid-investigation, not a marketing page.

- No narrative or marketing subtitles. A subtitle states a fact ("As of 14:30 UTC",
  a filter summary), never mood copy like "Your day at a glance".
- No em-dashes in prose or guiding text. They read as an AI tell. Rewrite the
  sentence rather than swapping the dash: a period, comma, colon or parentheses,
  whichever reads naturally. Go easy on semicolons too; two sentences are usually
  clearer. (This applies to labels, help text, tooltips and titles.)
- Functional separators are exempt: a bare empty-value cell placeholder, the
  `CASE-NUMBER — Title` identity separator, and a middot count caption
  (`3 open breaches`).
- Helper text answers the question the user has at that point, in one short
  sentence. If the label already says it, leave the helper out. No "Please",
  "Note that", ticket IDs (F-19, PROD-47) or feature explanations that belong in
  the docs.
- Errors say what happened and what to do: "Couldn't add the task. Reload and try
  again." Never a bare "An error occurred" or a raw exception type.
- Empty states say what would be here and the next step when there is one:
  "No tasks yet. Add the first one above."
- Confirm buttons use the verb ("Remove", "Reject import", "Release hold"), never
  "OK" or "Yes". If copy tells people to click a button, the bold text matches
  the button's real label.
- US spelling (organization, color, canceled). Vocabulary: **case** (not matter),
  **task** (not action item or follow-up item), **improvement action** for
  lessons-learned actions, **Settings** (not preferences). **Delete** destroys,
  **Remove** detaches, **Archive** hides reversibly.
- Sentence case for page titles, section heads and buttons ("Open cases", "Export
  metrics", not "Open Cases" / "EXPORT METRICS"). Proper nouns and enum labels keep
  their own casing.

```razor
@* Avoid: marketing subtitle (and note the em-dash, both banned) *@
<PageHeader Title="Dashboard" Subtitle="Your incidents at a glance, updated live" />

@* Prefer: factual, no em-dash *@
<PageHeader Title="Program" Subtitle="@(_asOf is null ? null : $"As of {_asOf}")" />
```

### Buttons and toggles

- **Primary** (`btn-primary`): the one main action in a view. Charcoal in light, gold in dark.
- **Accent** (`btn-outline-primary`): a secondary action worth drawing the eye to. Gold outline in both themes.
- **Neutral** (`btn-outline-secondary`): everything else. Uses the text and border tokens so it never reads as disabled.
- **Pick-one toggles** (a scope, lens or mode) use the segmented control, never a pair of primary/outline buttons:

```razor
<div class="im-seg" role="group" aria-label="Case scope">
    <button type="button" class="btn @(mine ? "active" : "")" aria-pressed="@mine" @onclick="...">Mine</button>
    <button type="button" class="btn @(!mine ? "active" : "")" aria-pressed="@(!mine)" @onclick="...">All</button>
</div>
```

- Clickable list rows stretch their title link over the row (see `.im-case-list`) instead of adding an "Open" button per row.

4. **Lists of records** (cases, tasks, indicators, people) use the list-table spec: add `im-list` to the
   `im-table`. Rows are one line at the viewer's density (`--im-row-h`: 40px comfortable, 34px compact,
   set from the profile menu), the header sticks under the top bar, and High/Critical rows get a severity
   mark on their edge via `im-edge-high` / `im-edge-critical` on the `<tr>`.

   - The column that should absorb spare width takes `im-cell-fill`, with its text in `im-ellipsis`
     (full text in `title`). A cell that must wrap (a long URL or hash) takes `im-wrap`.
   - Sortable columns render their header as a `<button class="im-sort">` inside a `<th aria-sort>`,
     with the sort kept in the URL alongside the filters. Each column sorts first in its natural
     direction: worst or newest at the top.
   - Don't put an `im-list` inside `.table-responsive`; the header can't stick inside a scroll box
     (a guard leaves it static there).
   - Don't wrap a page's main list in a titled `im-card`; it sits on the page. Cards are for panels.

5. **Technical values** (case numbers, IOCs, hashes, hostnames, timestamps) use the data face:
   `<code>` does already, and a timestamp-only cell takes `im-data`. Every table uses tabular figures.
   UI text is `--im-font-ui` (Segoe UI Variable on Windows 11); data is `--im-font-data` (Cascadia Mono).
   Lists format times with `TimeDisplay.Short` (`2026-09-22 21:01 UTC`).

6. **Loading**: anything that loads after the page connects shows `<LoadingBlock />` (a screen-reader
   status plus placeholder rows). Never a bare "Loading…".

7. **Status wording**: an SLA or deadline clock that is late or nearly late says by how much
   (`Ui.SlaTiming`: "2d 4h over", "6h left"), not just "Overdue". "Unassigned" is muted, not a warning.

8. **ARIA states** bound to a bool go through `Ui.Aria(flag)`. Blazor renders `aria-pressed="@flag"` as an
   empty attribute when true and drops it when false.

9. **Color roles**: primary buttons are neutral ink (`--im-action-*`: charcoal on light, light ink on dark).
   Gold marks where you are: the active nav item and tab, a selected or previewed row, focus, a checked box.
   Amber and red are for status only.

10. **Case preview**: to let someone check a case from a list without leaving it, use `<CasePeek>`, beside the
    list where there's room or with `Drawer="true"` elsewhere. It is read-only, and opening it is logged as a
    case open. Anything that changes the case stays in the workspace.

11. **Settings pages save per section**: one Save bar appears at the bottom while anything on the section is
    unsaved, with Discard beside it. Individual cards mark "Unsaved changes" but don't carry their own Save.
    Anything that reloads settings keeps unsaved edits it didn't touch.

12. **Indicator values stay out of URLs.** Link to the Indicators pivot by entity id (`indicators?entity=…`),
    or expand in place.

---

## 7. Conformance checklist

Run this against any new or changed page before review:

- [ ] Page opens with `<PageHeader Title="...">` (single `<h1>`); subtitle is factual, not marketing.
- [ ] No raw Bootstrap badges (`badge bg-*`, `bg-*-subtle text-*-emphasis`). Domain chips use `Ui.*Badge(...)`; generic chips use `im-badge im-b-{neutral|info|ok|warn|danger}`.
- [ ] All colors come from `--im-*` tokens; no hardcoded hex (saturated hex only in graph/bar fills via `Ui.SeverityColor`/`DispositionColor`); no Bootstrap semantic colors.
- [ ] Spacing / radius / elevation / type use the scale tokens (`--im-space-*`, `--im-radius-*`, `--im-shadow-*`, `--im-text-*`), not ad-hoc px/rem; new media queries use the 641 / 720 / 980 breakpoints.
- [ ] No em-dashes in prose, labels, tooltips or titles.
- [ ] Content uses `im-card` + `im-section-head`; summary rows use `im-tiles` + `<StatTile>`; tables carry `im-table`.
- [ ] Record lists carry `im-list` (one-line rows, sticky header, severity edge); technical values use the data face; loading uses `<LoadingBlock />`; bool ARIA states use `Ui.Aria`.
- [ ] Verified in both light and dark (`data-bs-theme` toggle), no drift or unreadable contrast.
- [ ] Changed `app.css` or a script? Its `?v=` in `Components/App.razor` is bumped in the same commit.
- [ ] Enum values are shown through `Ui.Label(...)` (it applies the admin's taxonomy labels), never `.ToString()`.
