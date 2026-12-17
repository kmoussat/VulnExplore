// axe-core audit (WCAG 2.0 to 2.2 A/AA + best practices) of the production build, light and dark, list/expanded row/detail/not-found.
import { chromium } from 'playwright-core';
import fs from 'node:fs';
const BASE = process.env.BASE ?? 'http://localhost:4300';
const axeSrc = fs.readFileSync(new URL('./node_modules/axe-core/axe.min.js', import.meta.url), 'utf8');
const b = await chromium.launch({ executablePath: process.env.CHROME_PATH ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless: true });
const ctx = await b.newContext({ viewport: { width: 1400, height: 900 }, bypassCSP: true, serviceWorkers: 'block' });
const p = await ctx.newPage();
// Known upstream issue: Clarity's expandable datagrid row (role=row containing plain divs). See docs/ACCESSIBILITY.md.
const KNOWN = new Set(['aria-required-children']);
const results = {};
async function audit(name) {
  await p.evaluate(axeSrc);
  const r = await p.evaluate(async () => await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } }));
  results[name] = r.violations.map(v => ({ id: v.id, impact: v.impact, n: v.nodes.length, help: v.help, sample: v.nodes[0].html.slice(0, 160), target: v.nodes[0].target.join(' ') }));
}
async function theme(mode) { await p.evaluate((m) => { if (m === 'dark') document.body.setAttribute('cds-theme', 'dark'); else document.body.removeAttribute('cds-theme'); }, mode); await p.waitForTimeout(300); }
for (const mode of ['light', 'dark']) {
  await p.goto(BASE + '/'); await p.waitForSelector('clr-dg-row'); await theme(mode);
  await audit(`list-${mode}`);
  await p.locator('.datagrid-expandable-caret-button').first().click(); await p.waitForTimeout(400);
  await audit(`list-expanded-${mode}`);
  await p.goto(BASE + '/cve/CVE-2018-13379'); await p.waitForSelector('.ve-signals'); await theme(mode);
  await audit(`detail-${mode}`);
  await p.goto(BASE + '/cve/CVE-2024-3094'); await p.waitForSelector('h1'); await theme(mode);
  await audit(`notfound-${mode}`);
}
await b.close();
let failures = 0;
for (const [name, v] of Object.entries(results)) {
  console.log(`${name}: ${v.length} violation(s)`);
  for (const x of v) { console.log(`  ${x.impact} ${x.id} x${x.n} ${x.target.slice(0, 70)}`); if (!(KNOWN.has(x.id) && name.includes('expanded'))) failures++; }
}
if (failures) { console.error(`${failures} unexpected violation(s)`); process.exit(1); }
