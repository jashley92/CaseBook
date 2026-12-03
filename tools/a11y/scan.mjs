// The accessibility scan and layout guard: every page of the seeded demo, in Chromium (README.md in this folder).
//
//   1. axe-core, WCAG 2.0 / 2.1 / 2.2 at levels A and AA, on every page in the light theme at 1440px and on a phone
//      (390px), and its colour-contrast rule again in the dark theme. A rule broken on an element that axe-baseline.json
//      doesn't allow fails the run. Best-practice rules are reported, never failing.
//   2. The layout guard, on the same pages:
//        - no class in the page's markup is missing its style: every class an element carries is named by a rule in a
//          stylesheet the page loads, unless unstyled-classes.json lists it as a hook (a name scripts or tests find);
//        - no page scrolls sideways at the main breakpoints (1440, 1024, 700 and 390px).
//
// It drives the app; it doesn't host it. Start the app in Development (dev auth signs you in with every role, and a new
// database seeds the demo cases), then:
//
//   cd tools/a11y && npm ci --ignore-scripts && node scan.mjs
//
// Options (env vars):
//   BASE_URL   default http://localhost:5103
//   CHROME     a Chrome or Edge to use instead of Playwright's Chromium (no browser download locally)
//   ONLY       comma-separated page names, to scan just those
//   AXE=0      the layout guard only

import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const BASE_URL = (process.env.BASE_URL || 'http://localhost:5103').replace(/\/$/, '');
const ONLY = process.env.ONLY ? new Set(process.env.ONLY.split(',').map(s => s.trim())) : null;
const AXE_ON = !/^(0|false|no)$/i.test(process.env.AXE ?? '');
const REPORT_DIR = path.join(here, '.report');

// The locked axe-core's own build, run in the page through Playwright (the debugging protocol) rather than added as a
// script tag, which the app's Content-Security-Policy refuses.
const AXE_SOURCE = readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
const AXE_VERSION = JSON.parse(readFileSync(require.resolve('axe-core/package.json'), 'utf8')).version;

/** WCAG 2.0, 2.1 and 2.2, levels A and AA: a rule with one of these tags that a page breaks fails the run. */
const GATE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const REPORT_TAGS = ['best-practice'];

/** What's known to break and allowed to, each with why: { rule, page, target?, reason }. page may be "*" (the shell, on
 *  every page); target, when given, is part of the element's selector. Empty is the aim: fix rather than add. */
const BASELINE = JSON.parse(readFileSync(path.join(here, 'axe-baseline.json'), 'utf8'));
/** Classes that are hooks, not looks: { class, reason }. A class here may carry no style. */
const HOOKS = new Map(JSON.parse(readFileSync(path.join(here, 'unstyled-classes.json'), 'utf8')).map(h => [h.class, h.reason]));

/** The widths a page must not scroll sideways at: the wide desktop, a laptop (under the 1100/1200/1400 grids), between
 *  the sidebar's 641px and Bootstrap's 768px, and a phone. */
const WIDTHS = [1440, 1024, 700, 390];
const HEIGHT = 900;
const PHONE = 390;

// --- The pages ---------------------------------------------------------------------------------------------------------
// path may hold {caseId}, {vendorCaseId}, {campaignId} or {userId}, read from the demo at the start (seeding assigns new
// GUIDs). before: a script run in the page once it's ready, to open the state that's scanned (a menu, a dialog).
const WORKSPACE_TABS = ['Briefing', 'Impact', 'Attack', 'Connections', 'Timeline', 'Entities', 'Evidence', 'Tasks', 'Review', 'Report', 'Audit'];
const click = (selector, text) => `(async () => {
  const el = [...document.querySelectorAll(${JSON.stringify(selector)})].find(e => ${text ? `e.textContent.trim().startsWith(${JSON.stringify(text)})` : 'true'});
  el?.click();
  await new Promise(r => setTimeout(r, 900));
  return !!el;
})()`;

const PAGES = [
  { name: 'desk', path: '/desk' },
  { name: 'find', path: '/find?q=203.0.113.66' },
  { name: 'cases', path: '/cases' },
  { name: 'cases-mine', path: '/cases/mine' },
  { name: 'cases-filtered', path: '/cases?classification=Breach' },
  { name: 'cases-new', path: '/cases/new' },
  { name: 'cases-import', path: '/cases/import' },
  ...WORKSPACE_TABS.map(tab => ({ name: `case-${tab.toLowerCase()}`, path: `/cases/{caseId}?tab=${tab}` })),
  { name: 'vendor-case-timeline', path: '/cases/{vendorCaseId}?tab=Timeline' },
  { name: 'vendor-case-review', path: '/cases/{vendorCaseId}?tab=Review' },
  { name: 'case-actions-menu', path: '/cases/{caseId}', before: click('#ws-head button', 'Actions') },
  { name: 'case-phase-sheet', path: '/cases/{caseId}', before: click('#ws-head .btn-primary') },
  { name: 'case-handoff-dialog', path: '/cases/{caseId}', before: click('#ws-head button[aria-label="Hand off"]') },
  { name: 'command-palette', path: '/desk', before: click('.palette-trigger') },
  { name: 'notifications', path: '/desk', before: click('.notif-btn') },
  { name: 'profile-menu', path: '/desk', before: click('.profile-btn') },
  { name: 'program', path: '/program' },
  { name: 'program-due', path: '/program/due' },
  { name: 'program-improvement-actions', path: '/program/improvement-actions' },
  { name: 'program-legal', path: '/program/legal' },
  { name: 'program-report', path: '/program/report' },
  { name: 'program-team', path: '/program/team' },
  { name: 'intel-attack', path: '/intel/attack' },
  { name: 'intel-campaigns', path: '/intel/campaigns' },
  { name: 'intel-campaign', path: '/intel/campaigns/{campaignId}' },
  { name: 'intel-indicators', path: '/intel/indicators' },
  { name: 'integrity', path: '/integrity' },
  { name: 'access-log', path: '/access-log' },
  { name: 'exports', path: '/exports' },
  { name: 'account-access', path: '/account/access' },
  { name: 'account-api-tokens', path: '/account/api-tokens' },
  { name: 'account-keyboard', path: '/account/keyboard' },
  { name: 'account-notifications', path: '/account/notifications' },
  { name: 'admin', path: '/admin' },
  { name: 'admin-api-tokens', path: '/admin/api-tokens' },
  { name: 'admin-config-bundle', path: '/admin/config-bundle' },
  { name: 'admin-data-elements', path: '/admin/data-elements' },
  { name: 'admin-email-templates', path: '/admin/email-templates' },
  { name: 'admin-gates', path: '/admin/gates' },
  { name: 'admin-outcomes', path: '/admin/outcomes' },
  { name: 'admin-removed-cases', path: '/admin/removed-cases' },
  { name: 'admin-retention', path: '/admin/retention' },
  { name: 'admin-roles', path: '/admin/roles' },
  { name: 'admin-taxonomy', path: '/admin/taxonomy' },
  { name: 'admin-teams', path: '/admin/teams' },
  { name: 'admin-templates', path: '/admin/templates' },
  { name: 'admin-user', path: '/admin/users/{userId}' },
  ...['identity', 'taxonomy', 'sla', 'regulatory-deadlines', 'notifications', 'integrations', 'reporting', 'evidence',
      'retention', 'integrity', 'security', 'diagnostics', 'server', 'source', 'updates', 'search']
    .map(s => ({ name: `admin-settings-${s}`, path: `/admin/settings/${s}` })),
  { name: 'not-found', path: '/not-found' },
  { name: 'access-denied', path: '/access-denied' },
  { name: 'session-expired', path: '/session-expired' },
];

// Focus goes back where it came from: each opens a dialog or a panel from a button, closes it with Escape, and the
// button must have focus again (it used to fall to the page).
const FOCUS_RETURNS = [
  { name: 'palette', path: '/desk', opener: '.palette-trigger' },
  { name: 'profile menu', path: '/desk', opener: '.profile-btn' },
  { name: 'activity panel', path: '/desk', opener: '.notif-btn' },
  { name: 'hand-off dialog', path: '/cases/{caseId}', opener: '#ws-head button[aria-label="Hand off"]' },
];

const firstCase = `(() => { const a = document.querySelector('table tbody tr a[href^="cases/"]');
  return a ? a.getAttribute('href').split('/')[1].split('?')[0] : null; })()`;
const RESOLVERS = {
  caseId: { url: '/cases?q=Phishing&closed=true', eval: firstCase },
  vendorCaseId: { url: '/cases?q=Claims-processing&closed=true', eval: firstCase },
  campaignId: {
    url: '/intel/campaigns',
    eval: `(() => { const a = document.querySelector('a[href^="intel/campaigns/"]');
      return a ? a.getAttribute('href').split('/')[2].split('?')[0] : null; })()`,
  },
  userId: {
    url: '/admin/roles',
    eval: `(() => { const a = document.querySelector('a[href*="admin/users/"]');
      return a ? a.getAttribute('href').split('admin/users/')[1].split(/[?#/]/)[0] : null; })()`,
  },
};

// --- In the page -------------------------------------------------------------------------------------------------------

/** Waits for the page: the circuit is live (MainLayout shows a placeholder until then) and nothing is still loading. */
async function ready(page, theme = 'light') {
  await page.waitForLoadState('load');
  // The theme asked for, whatever the dev user saved last (a saved preference is rendered onto <html> by the server).
  await page.evaluate(t => document.documentElement.setAttribute('data-bs-theme', t), theme);
  await page.waitForFunction(() => {
    const main = document.querySelector('#main-content');
    if (!main) return true;   // a page without the shell (the error pages)
    return ![...main.querySelectorAll('[role=status]')].some(s => /^Loading/.test(s.textContent.trim()));
  }, null, { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(500);
}

/** Classes on an element that no stylesheet rule names. */
function unstyledInPage() {
  const styled = new Set();
  const walk = rules => {
    for (const r of rules) {
      if (r.selectorText) for (const m of r.selectorText.matchAll(/\.((?:\\.|[\w-])+)/g)) styled.add(m[1].replace(/\\(.)/g, '$1'));
      if (r.cssRules) walk(r.cssRules);
    }
  };
  for (const s of document.styleSheets) { try { walk(s.cssRules); } catch { /* a sheet from another origin */ } }
  const where = el => {
    const parts = [];
    for (let e = el; e && e !== document.body && parts.length < 3; e = e.parentElement)
      parts.unshift(e.id ? `#${e.id}` : e.tagName.toLowerCase() + (e.classList.length ? '.' + [...e.classList].slice(0, 2).join('.') : ''));
    return parts.join(' > ');
  };
  const found = new Map();
  for (const el of document.querySelectorAll('[class]')) {
    // An SVG's classes belong to its drawing (the graph, the charts): their looks are attributes, not CSS.
    if (el instanceof SVGElement) continue;
    for (const c of el.classList) if (!styled.has(c) && !found.has(c)) found.set(c, where(el));
  }
  return [...found].map(([cls, at]) => ({ cls, at }));
}

/** Sets the text in a wide face (Verdana, else DejaVu Sans) and spaces it out, or takes that off. A constructed sheet: the
    CSP blocks a <style> tag. The icon font is left alone. */
function widenLetters(on) {
  if (!on) { document.adoptedStyleSheets = document.adoptedStyleSheets.filter(s => !s.imWide); return; }
  const sheet = new CSSStyleSheet();
  sheet.imWide = true;
  sheet.replaceSync('body *:not(.bi):not([class^="bi-"]) { font-family: Verdana, "DejaVu Sans", sans-serif !important; letter-spacing: 0.05em !important; word-spacing: 0.1em !important; }');
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
}

/** Whether the page is wider than its window, and what sticks out: the outermost elements past the right edge. */
function sidewaysInPage() {
  const root = document.scrollingElement;
  const width = root.clientWidth;
  if (root.scrollWidth <= width + 1) return null;
  const clips = e => { const o = getComputedStyle(e).overflowX; return o === 'hidden' || o === 'auto' || o === 'scroll' || o === 'clip'; };
  const out = [];
  for (const el of document.body.querySelectorAll('*')) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.right <= width + 1) continue;
    // The outermost: its parent fits, and nothing between it and the page clips it.
    const p = el.parentElement;
    if (p && p !== document.body && p.getBoundingClientRect().right > width + 1) continue;
    let clipped = false;
    for (let a = p; a && a !== document.body; a = a.parentElement) if (clips(a)) { clipped = true; break; }
    if (clipped) continue;
    const name = el.id ? `#${el.id}` : el.tagName.toLowerCase() + (el.classList.length ? '.' + [...el.classList].join('.') : '');
    out.push(`${name} (${Math.round(r.right - width)}px past)`);
    if (out.length >= 3) break;
  }
  return { by: root.scrollWidth - width, out };
}

async function axeRun(page, rules) {
  if (!(await page.evaluate(() => !!window.axe))) await page.evaluate(AXE_SOURCE);
  // The page as it settles, not mid-motion: a row still fading in reads as low contrast. Endless loops are left running.
  await page.evaluate(() => Promise.race([
    Promise.all(document.getAnimations().filter(a => a.effect?.getComputedTiming().endTime !== Infinity).map(a => a.finished.catch(() => {}))),
    new Promise(ok => setTimeout(ok, 2000)),
  ]));
  return page.evaluate(async ({ tags, rules }) => {
    const r = await window.axe.run(document, {
      runOnly: rules ? { type: 'rule', values: rules } : { type: 'tag', values: tags },
      resultTypes: ['violations'],
    });
    return r.violations.map(v => ({
      id: v.id, impact: v.impact, help: v.help, helpUrl: v.helpUrl, tags: v.tags,
      nodes: v.nodes.map(n => ({ target: n.target.map(t => Array.isArray(t) ? t.join(' >>> ') : t).join(' '), why: n.failureSummary })),
    }));
  }, { tags: [...GATE_TAGS, ...REPORT_TAGS], rules: rules ?? null });
}

// --- The run -----------------------------------------------------------------------------------------------------------

const allowed = (page, rule, target) =>
  BASELINE.find(b => b.rule === rule && (b.page === page || b.page === '*') && (!b.target || target.includes(b.target)));

async function main() {
  try { const r = await fetch(BASE_URL, { redirect: 'manual' }); if (r.status >= 500) throw new Error(`${r.status}`); }
  catch { console.error(`\n  The app isn't responding at ${BASE_URL}. Start it in Development first (README.md).\n`); process.exit(1); }

  const executablePath = process.env.CHROME && existsSync(process.env.CHROME) ? process.env.CHROME : undefined;
  const browser = await chromium.launch({ executablePath });
  const failures = [];
  const report = { axe: AXE_VERSION, gateTags: GATE_TAGS, pages: [] };
  const usedBaseline = new Set();
  const usedHooks = new Set();
  const started = Date.now();

  const open = async (colorScheme, width = WIDTHS[0]) => {
    const context = await browser.newContext({
      viewport: { width, height: HEIGHT }, colorScheme, reducedMotion: 'reduce', deviceScaleFactor: 1,
      isMobile: width <= PHONE, hasTouch: width <= PHONE,
    });
    return { context, page: await context.newPage() };
  };

  try {
    // The demo's ids.
    const ids = {};
    {
      const { context, page } = await open('light');
      for (const [key, r] of Object.entries(RESOLVERS)) {
        await page.goto(BASE_URL + r.url);
        await ready(page);
        ids[key] = await page.evaluate(r.eval);
        if (!ids[key]) failures.push(`couldn't find {${key}} in the demo data at ${r.url}: the pages that use it weren't scanned`);
      }
      await context.close();
    }

    const light = await open('light');
    const dark = await open('dark');
    const phone = await open('light', PHONE);
    const pageErrors = [];
    for (const s of [light, dark, phone]) s.page.on('pageerror', e => pageErrors.push(e.message));

    for (const entry of PAGES) {
      if (ONLY && !ONLY.has(entry.name)) continue;
      if ([...entry.path.matchAll(/\{(\w+)\}/g)].some(m => !ids[m[1]])) continue;
      const url = BASE_URL + entry.path.replace(/\{(\w+)\}/g, (_, k) => ids[k]);
      const result = { page: entry.name, path: entry.path, violations: [], sideways: [], unstyled: [] };
      report.pages.push(result);
      const fail = msg => { failures.push(`${entry.name}: ${msg}`); };
      pageErrors.length = 0;

      // Light, wide: axe, unstyled classes, then the narrower widths for sideways scrolling.
      const { page } = light;
      await page.setViewportSize({ width: WIDTHS[0], height: HEIGHT });
      await page.goto(url);
      await ready(page);
      if (entry.before && !(await page.evaluate(entry.before))) fail(`its setup found nothing to click`);
      // ErrorFallback's line (REL-01), or Blazor's own "Something went wrong" bar.
      if (await page.evaluate(() => document.querySelector('#main-content')?.textContent.includes('Anything you already saved is safe')
        || (document.getElementById('blazor-error-ui')?.checkVisibility() ?? false)))
        fail('the page failed to render (its error fallback shows)');

      if (AXE_ON) {
        const scans = [['light', page, null]];
        await dark.page.goto(url); await ready(dark.page, 'dark');
        if (entry.before) await dark.page.evaluate(entry.before);
        scans.push(['dark', dark.page, ['color-contrast']]);
        await phone.page.goto(url); await ready(phone.page);
        if (entry.before) await phone.page.evaluate(entry.before);
        scans.push(['phone', phone.page, null]);
        for (const [where, p, rules] of scans) {
          for (const v of await axeRun(p, rules)) {
            const gate = v.tags.some(t => GATE_TAGS.includes(t));
            result.violations.push({ ...v, where, gate });
            for (const n of v.nodes) {
              const entryOk = allowed(entry.name, v.id, n.target);
              if (entryOk) usedBaseline.add(entryOk);
              else if (gate) fail(`axe ${v.id} (${where}, ${v.impact}: ${v.help}) on ${n.target}\n      ${(n.why ?? '').split('\n').join('\n      ')}`);
            }
          }
        }
      }

      for (const u of await page.evaluate(unstyledInPage)) {
        if (HOOKS.has(u.cls)) { usedHooks.add(u.cls); continue; }
        result.unstyled.push(u);
        fail(`class "${u.cls}" has no style (on ${u.at}); style it, drop it, or list it in unstyled-classes.json if it's a hook`);
      }

      // Wider letters for the layout check: the CI runner's Linux fonts set the same words wider than a desktop's
      // (a 6px overrun in CI was clean on Windows), so a page must still fit with every letter spaced out.
      await page.evaluate(widenLetters, true);
      for (const width of WIDTHS) {
        if (width !== WIDTHS[0]) {
          await page.setViewportSize({ width, height: HEIGHT });
          await page.waitForTimeout(350);
        }
        const s = await page.evaluate(sidewaysInPage);
        if (s) {
          result.sideways.push({ width, ...s });
          fail(`scrolls sideways at ${width}px, by ${s.by}px: ${s.out.join(', ') || 'nothing found past the edge'}`);
        }
      }
      await page.evaluate(widenLetters, false);
      if (pageErrors.length) fail(`script error: ${[...new Set(pageErrors)].join('; ')}`);

      const n = result.violations.reduce((k, v) => k + v.nodes.length, 0);
      console.log(`  ${entry.name}: ${AXE_ON ? (n ? `axe ${result.violations.length} rule(s) on ${n} element(s)` : 'axe clean') : 'axe off'}` +
        `${result.unstyled.length ? `, ${result.unstyled.length} unstyled class(es)` : ''}` +
        `${result.sideways.length ? `, sideways at ${result.sideways.map(s => s.width).join('/')}px` : ''}`);
    }

    if (!ONLY) {
      const { page } = light;
      await page.setViewportSize({ width: WIDTHS[0], height: HEIGHT });
      for (const f of FOCUS_RETURNS) {
        if ([...f.path.matchAll(/\{(\w+)\}/g)].some(m => !ids[m[1]])) continue;
        await page.goto(BASE_URL + f.path.replace(/\{(\w+)\}/g, (_, k) => ids[k]));
        await ready(page);
        const opener = page.locator(f.opener).first();
        if (!(await opener.count())) { failures.push(`focus return, ${f.name}: no ${f.opener} on ${f.path}`); continue; }
        await opener.focus();
        await page.keyboard.press('Enter');
        await page.waitForTimeout(900);
        await page.keyboard.press('Escape');
        await page.waitForTimeout(900);
        const back = await page.evaluate(sel => document.activeElement?.matches(sel) ?? false, f.opener);
        const where = await page.evaluate(() => { const a = document.activeElement; return a ? a.tagName.toLowerCase() + (a.id ? '#' + a.id : '') + (a.className ? '.' + String(a.className).split(' ').join('.') : '') : 'nothing'; });
        console.log(`  focus return, ${f.name}: ${back ? 'back on its button' : `lost (on ${where})`}`);
        if (!back) failures.push(`focus return, ${f.name}: closing it with Escape left focus on ${where}, not ${f.opener}`);
      }
    }

    const scanned = new Set(report.pages.map(p => p.page));

    report.unusedBaseline = BASELINE.filter(b => !usedBaseline.has(b) && (b.page === '*' ? !ONLY : scanned.has(b.page)));
    report.unusedHooks = ONLY ? [] : [...HOOKS.keys()].filter(h => !usedHooks.has(h));
    for (const b of report.unusedBaseline) console.log(`::notice::axe-baseline.json: ${b.rule} on ${b.page} no longer occurs; remove the entry`);
    for (const h of report.unusedHooks) console.log(`::notice::unstyled-classes.json: "${h}" wasn't seen unstyled on any page; remove it`);
  } finally {
    await browser.close();
  }

  report.seconds = Math.round((Date.now() - started) / 1000);
  report.failures = failures;
  writeReport(report);
  if (failures.length) {
    console.error(`\n${failures.length} problem(s):`);
    for (const f of failures) console.error(`  - ${f}`);
    process.exit(1);
  }
  console.log(`\nAll ${report.pages.length} pages pass, in ${report.seconds}s.`);
}

function writeReport(report) {
  mkdirSync(REPORT_DIR, { recursive: true });
  writeFileSync(path.join(REPORT_DIR, 'a11y.json'), JSON.stringify(report, null, 2));
  const rules = new Map();
  for (const p of report.pages) for (const v of p.violations) {
    const r = rules.get(v.id) ?? { id: v.id, helpUrl: v.helpUrl, gate: v.gate, impact: v.impact, elements: 0, pages: new Set() };
    r.elements += v.nodes.length; r.pages.add(p.page); rules.set(v.id, r);
  }
  const lines = [
    `### Accessibility scan and layout guard (axe-core ${report.axe})`, '',
    `${report.pages.length} pages, WCAG 2.2 A and AA (fails the run) and best practice (reported), in ${report.seconds}s.`, '',
  ];
  if (rules.size) {
    lines.push('| Rule | Kind | Impact | Elements | Pages |', '| --- | --- | --- | ---: | --- |');
    for (const r of [...rules.values()].sort((a, b) => b.elements - a.elements))
      lines.push(`| [${r.id}](${r.helpUrl}) | ${r.gate ? 'WCAG' : 'best practice'} | ${r.impact ?? ''} | ${r.elements} | ${[...r.pages].slice(0, 4).join(', ')}${r.pages.size > 4 ? ', ...' : ''} |`);
    lines.push('');
  } else lines.push('axe found nothing.', '');
  lines.push(report.failures.length ? `**${report.failures.length} problem(s)**, listed in the step's log.` : 'Nothing fails.', '');
  writeFileSync(path.join(REPORT_DIR, 'summary.md'), lines.join('\n'));
}

main().catch(e => { console.error(e); process.exit(1); });
