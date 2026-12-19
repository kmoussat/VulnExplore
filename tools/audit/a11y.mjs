// axe-core audit (WCAG 2.0 to 2.2 A/AA + best practices) of the production build, light and dark, list (with the column chooser open), trends, detail, not-found, about and my-stack.
import { chromium } from 'playwright-core';
import fs from 'node:fs';
import { sample } from './sample.mjs';
const BASE = process.env.BASE ?? 'http://localhost:4300';
const SAMPLE = await sample(BASE);
const axeSrc = fs.readFileSync(new URL('./node_modules/axe-core/axe.min.js', import.meta.url), 'utf8');
const b = await chromium.launch({ executablePath: process.env.CHROME_PATH ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless: true });
const ctx = await b.newContext({ viewport: { width: 1400, height: 900 }, bypassCSP: true, serviceWorkers: 'block' });
await ctx.addInitScript(() => { if (sessionStorage.getItem('audit-tour') !== '1') localStorage.setItem('ve-tour-v1', 'done'); }); // the first-visit tips are audited on their own
const p = await ctx.newPage();
const results = {};
const mobile = await b.newContext({ viewport: { width: 390, height: 800 }, bypassCSP: true, serviceWorkers: 'block' });
await mobile.addInitScript(() => localStorage.setItem('ve-tour-v1', 'done'));
const mp = await mobile.newPage();
// Clarity's modal template puts one screen-reader-only live node outside any landmark (axe 'region'). It is inside the component and cannot be fixed here; only that node is excluded, only for the modal audits (docs/ACCESSIBILITY.md).
const MODAL_UPSTREAM = ['.modal > .clr-sr-only'];
async function audit(name, exclude = [], page = p) {
  // Let finite animations (page and panel fade-ins) finish: axe would otherwise measure half-transparent text and report false contrast failures. Looping animations (loading skeletons) are left alone.
  await page.evaluate(() => Promise.all(document.getAnimations().filter((a) => a.effect?.getComputedTiming().iterations !== Infinity).map((a) => a.finished.catch(() => undefined))));
  await page.evaluate(axeSrc);
  const r = await page.evaluate(async (exclude) => await window.axe.run(exclude.length ? { exclude: exclude.map((x) => [x]) } : document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } }), exclude);
  results[name] = r.violations.map(v => ({ id: v.id, impact: v.impact, n: v.nodes.length, help: v.help, sample: v.nodes[0].html.slice(0, 160), target: v.nodes[0].target.join(' ') }));
}
const PALETTE = process.env.PALETTE ?? 'warm';
async function theme(mode) { await p.evaluate(([m, pal]) => { if (pal !== 'warm') document.body.setAttribute('data-ve-palette', pal); else document.body.removeAttribute('data-ve-palette'); if (m === 'dark') document.body.setAttribute('cds-theme', 'dark'); else document.body.removeAttribute('cds-theme'); }, [mode, PALETTE]); await p.waitForTimeout(300); }
await mp.goto(BASE + '/exploited'); await mp.waitForSelector('.ve-cards');
await audit('exploited-cards-mobile', [], mp);
await mp.goto(BASE + '/recent'); await mp.waitForSelector('.ve-cards');
await audit('recent-cards-mobile', [], mp);
for (const mode of ['light', 'dark']) {
  await p.goto(BASE + '/'); await p.waitForSelector('.ve-hero'); await p.waitForSelector('.ve-digest'); await theme(mode);
  await audit(`home-${mode}`);
  await p.goto(BASE + '/definitely-not-a-page'); await p.waitForSelector('#ve-nf-q'); await theme(mode);
  await audit(`not-found-page-${mode}`);
  await p.goto(BASE + '/exploited'); await p.waitForSelector('clr-dg-row'); await theme(mode);
  await audit(`list-${mode}`);
  await p.getByRole('button', { name: /show columns|column/i }).first().click().catch(() => {}); await p.waitForTimeout(300);
  await audit(`list-column-chooser-${mode}`);
  await p.keyboard.press('Escape');
  await p.goto(BASE + '/cve/' + SAMPLE.cve); await p.waitForSelector('.ve-signals'); await theme(mode);
  await audit(`detail-${mode}`);
  await p.goto(BASE + '/cve/CVE-2024-3094'); await p.waitForSelector('h1'); await theme(mode);
  await audit(`notfound-${mode}`);
  await p.goto(BASE + '/trends'); await p.waitForSelector('.ve-col'); await theme(mode);
  await audit(`trends-${mode}`);
  await p.goto(BASE + '/about'); await p.waitForSelector('#sources'); await theme(mode);
  await audit(`about-${mode}`);
  if (SAMPLE.fresh) {
    await p.goto(BASE + '/recent'); await p.waitForSelector('clr-dg-row'); await theme(mode);
    await audit(`recent-${mode}`);
    await p.goto(BASE + '/recent/' + SAMPLE.fresh); await p.waitForSelector('.ve-kv'); await theme(mode);
    await audit(`recent-detail-${mode}`);
  }
  if (SAMPLE.estimated) {
    await p.goto(BASE + '/recent/' + SAMPLE.estimated); await p.waitForSelector('.ve-estimate'); await theme(mode);
    await audit(`recent-estimate-${mode}`);
  }
  if (SAMPLE.inferred) {
    await p.goto(BASE + '/recent/' + SAMPLE.inferred); await p.waitForSelector('.ve-inferred'); await theme(mode);
    await audit(`recent-inferred-${mode}`);
  }
  await p.goto(BASE + '/about'); await p.waitForSelector('#sources'); await theme(mode);
  await p.getByRole('button', { name: 'CVSS calculator' }).first().click(); await p.waitForSelector('#ve-calc-vector'); await p.waitForTimeout(1000); // let the modal's fade-in finish: axe would otherwise measure a half-transparent dialog
  await audit(`calculator-v4-${mode}`, MODAL_UPSTREAM);
  await p.getByLabel('CVSS 3.1 / 3.0').check(); await p.waitForTimeout(200);
  await audit(`calculator-v3-${mode}`, MODAL_UPSTREAM);
  await p.keyboard.press('Escape'); await p.waitForTimeout(300);
  for (const [name, url, wait] of [['vendor', '/vendor/' + SAMPLE.vendorSlug, '.ve-stat'], ['cwe', '/cwe/' + SAMPLE.cweId, '.ve-stat'], ['compare', `/compare?a=${SAMPLE.cve}&b=${SAMPLE.second}`, 'table.ve-cmp'], ['status', '/status', 'table'], ['scoreboard', '/scoreboard', 'h2'], ['settings', '/settings', '#ve-locale'], ['vendors', '/vendors', 'clr-dg-row'], ['digest', '/digest', 'h2'], ['check', '/check', 'h1'], ['changelog', '/changelog', 'h1'], ['accessibility', '/accessibility', 'h1'], ['product', '/product/' + SAMPLE.vendorSlug + '/' + SAMPLE.productSlug, 'h1'], ['watchlist-empty', '/watchlist', 'h1']]) {
    await p.goto(BASE + url); await p.waitForSelector(wait); await theme(mode);
    await audit(`${name}-${mode}`);
  }
  await p.goto(BASE + '/watchlist'); await p.evaluate((id) => localStorage.setItem('ve-watch-v1', JSON.stringify([{ id, since: '2020-01-01', state: { kev: false, score: 'none', exploit: false, cwe: false } }])), SAMPLE.cve); await p.goto(BASE + '/watchlist'); await p.waitForSelector('table, .ve-wl'); await theme(mode);
  await audit(`watchlist-items-${mode}`);
  await p.evaluate(() => localStorage.removeItem('ve-watch-v1'));
  await p.goto(BASE + `/check?product=${encodeURIComponent(SAMPLE.product)}&version=1.0`); await p.waitForSelector('h1'); await theme(mode); await p.waitForTimeout(500);
  await audit(`check-result-${mode}`);
  await p.goto(BASE + '/about'); await p.waitForSelector('#sources'); await theme(mode);
  await p.keyboard.press('Control+k'); await p.waitForSelector('#ve-pal-q'); await p.fill('#ve-pal-q', 'forti'); await p.waitForTimeout(300);
  await audit(`palette-${mode}`);
  await p.keyboard.press('Escape'); await p.waitForTimeout(200);
  await p.goto(BASE + '/exploited'); await p.waitForSelector('clr-dg-row'); await theme(mode);
  await p.locator('.ve-prev').first().click(); await p.waitForSelector('app-drawer .ve-dr'); await p.waitForTimeout(300);
  await audit(`drawer-${mode}`);
  await p.keyboard.press('Escape'); await p.waitForTimeout(200);
  await p.evaluate(() => { sessionStorage.setItem('audit-tour', '1'); localStorage.removeItem('ve-tour-v1'); });
  await p.goto(BASE + '/'); await p.waitForSelector('.ve-tour', { timeout: 8000 }); await theme(mode);
  await audit(`tour-${mode}`);
  await p.evaluate(() => { sessionStorage.removeItem('audit-tour'); localStorage.setItem('ve-tour-v1', 'done'); });
  await p.goto(BASE + '/my-stack'); await p.waitForSelector('#ve-product'); await theme(mode);
  await audit(`my-stack-empty-${mode}`);
  await p.fill('#ve-vendor', SAMPLE.vendor); await p.fill('#ve-product', SAMPLE.product);
  await p.click('button[type=submit]'); await p.waitForSelector('tbody tr'); await theme(mode);
  await audit(`my-stack-results-${mode}`);
  await p.click('button[type=submit]'); await p.waitForSelector('#ve-form-error');
  await audit(`my-stack-error-${mode}`);
  await p.evaluate(() => localStorage.clear());
}
await b.close();
let failures = 0;
for (const [name, v] of Object.entries(results)) {
  console.log(`${name}: ${v.length} violation(s)`);
  for (const x of v) { console.log(`  ${x.impact} ${x.id} x${x.n} ${x.target.slice(0, 70)}`); failures++; }
}
if (failures) { console.error(`${failures} unexpected violation(s)`); process.exit(1); }
