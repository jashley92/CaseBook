# Accessibility scan and layout guard

`scan.mjs` opens every page of the seeded demo in Chromium (Playwright) and checks:

- **WCAG 2.0, 2.1 and 2.2, levels A and AA**, with [axe-core](https://github.com/dequelabs/axe-core): each page in the
  light theme at 1440px and on a phone (390px), and its colour-contrast rule again in the dark theme. A rule broken on an
  element that `axe-baseline.json` doesn't allow **fails the run**. Best-practice rules (landmarks, heading order) are
  reported in the summary, never failing.
- **No class without a style**: every class an element on the page carries is named by a rule in a stylesheet the page
  loads. A class that's a hook for a script or a test, not a look, goes in `unstyled-classes.json` with why. Otherwise
  style it or drop it: a class with no rule is usually a rule that a stylesheet change took away.
- **No page scrolls sideways** at 1440, 1024, 700 (between the sidebar's 641px and 768px) and 390px. The message names
  the outermost elements past the window's edge. It checks with the text in Verdana (DejaVu Sans on Linux), spaced out
  a little: about a quarter wider than the app's own face. The CI runner's Linux fonts set text wider than Windows or
  macOS ones, so a page that only just fits locally overran there.
- **Focus goes back** to the button that opened the palette, the profile menu, the activity panel and the hand-off dialog
  when each is closed with Escape.
- A page that fails to render (its error fallback shows) or throws a script error fails too.

CI runs it in the `a11y-layout` job (`.github/workflows/ci.yml`), whose summary lists what axe found; the full report
(`.report/a11y.json`, every element's selector and why it failed) is the run's `a11y-report` artifact.

## Run it locally

1. Start the app in Development on a throwaway database (dev sign-in gives every role; a new database seeds the demo):

   ```bash
   ConnectionStrings__Default="Data Source=/tmp/casebook-a11y.db" EvidenceStore__RootPath=/tmp/casebook-a11y-evidence \
     dotnet run --project src/IncidentManager.Web --launch-profile http
   ```

2. From `tools/a11y`:

   ```bash
   npm ci --ignore-scripts
   CHROME="C:/Program Files/Google/Chrome/Application/chrome.exe" node scan.mjs   # or: npx playwright install chromium
   ```

| Var        | Default                 | Purpose |
|------------|-------------------------|---------|
| `BASE_URL` | `http://localhost:5103` | Where the app is running |
| `CHROME`   | Playwright's Chromium   | An installed Chrome or Edge, so nothing is downloaded |
| `ONLY`     | *(all)*                 | Comma-separated page names (`ONLY=desk,case-timeline`) |
| `AXE=0`    | on                      | The layout guard only |

## The baseline

`axe-baseline.json` is a list of `{ "rule", "page", "target"?, "reason" }`: a rule allowed to stay broken on one page
(`"*"` for every page), on elements whose selector contains `target`. It is empty, and the aim is to keep it so: fix the
finding rather than add it. `tools/ci/check-axe-baseline.sh` fails CI when an entry is added without a `reason`; a fixed
entry's removal needs none, and the scan prints a notice for an entry that no longer occurs.

## Adding a page

Add it to `PAGES` in `scan.mjs`. A path may hold `{caseId}`, `{vendorCaseId}`, `{campaignId}` or `{userId}`, read from
the demo at the start. `before` is a script run in the page once it's ready, to open the state that's scanned (a menu, a
dialog); it returns whether it found what it clicked.
