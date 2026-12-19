// Fails if any rendered colour (text, background, border, outline) is blue-ish (hue 165-285, saturation > 8%) on the list, detail and my-stack pages, in both themes.
import { chromium } from 'playwright-core';
import { sample } from './sample.mjs';
const BASE = process.env.BASE ?? 'http://localhost:4300';
const SAMPLE = await sample(BASE);
const b = await chromium.launch({ executablePath: process.env.CHROME_PATH ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless: true });
const ctx = await b.newContext({ viewport: { width: 1400, height: 1000 }, serviceWorkers: 'block' });
await ctx.addInitScript(() => { if (sessionStorage.getItem('audit-tour') !== '1') localStorage.setItem('ve-tour-v1', 'done'); }); // the first-visit tips are audited on their own
const p = await ctx.newPage();
function scan() {
  const toHsl = (css) => {
    const m = css.match(/rgba?\(([\d.]+)[, ]+([\d.]+)[, ]+([\d.]+)(?:[,/ ]+([\d.]+))?\)/); if (!m) return null;
    const [r, g, bl] = [m[1], m[2], m[3]].map(Number).map(v => v / 255); const a = m[4] === undefined ? 1 : Number(m[4]); if (a < 0.05) return null;
    const mx = Math.max(r, g, bl), mn = Math.min(r, g, bl), d = mx - mn, l = (mx + mn) / 2;
    const s = d === 0 ? 0 : d / (1 - Math.abs(2 * l - 1));
    let h = 0; if (d) { if (mx === r) h = ((g - bl) / d) % 6; else if (mx === g) h = (bl - r) / d + 2; else h = (r - g) / d + 4; h *= 60; if (h < 0) h += 360; }
    return { h, s, l };
  };
  const bad = new Map();
  for (const el of document.querySelectorAll('body *')) {
    const cs = getComputedStyle(el); if (cs.display === 'none' || cs.visibility === 'hidden') continue;
    const r = el.getBoundingClientRect(); if (r.width === 0 || r.height === 0) continue;
    for (const prop of ['color', 'backgroundColor', 'borderTopColor', 'borderBottomColor', 'borderLeftColor', 'outlineColor']) {
      if (prop.startsWith('border') && parseFloat(cs[prop.replace('Color', 'Width')]) === 0) continue;
      if (prop === 'outlineColor' && cs.outlineStyle === 'none') continue;
      const v = cs[prop]; const c = toHsl(v); if (!c) continue;
      if (c.s > 0.08 && c.h >= 165 && c.h <= 285) {
        const key = prop + ' ' + v; const sel = el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.') : '');
        const e = bad.get(key) ?? { n: 0, sel }; e.n++; bad.set(key, e);
      }
    }
  }
  return [...bad.entries()].map(([k, v]) => `${v.n}x ${k}  e.g. ${v.sel}`);
}
const report = {};
async function run(name, mode) {
  const PALETTE = process.env.PALETTE ?? 'warm';
  await p.evaluate(([m, pal]) => { if (pal !== 'warm') document.body.setAttribute('data-ve-palette', pal); else document.body.removeAttribute('data-ve-palette'); if (m === 'dark') document.body.setAttribute('cds-theme', 'dark'); else document.body.removeAttribute('cds-theme'); }, [mode, PALETTE]);
  await p.waitForTimeout(300); report[`${name}-${mode}`] = await p.evaluate(scan);
}
for (const mode of ['light', 'dark']) {
  await p.goto(BASE + '/'); await p.waitForSelector('.ve-digest'); await run('home', mode);
  await p.goto(BASE + '/exploited'); await p.waitForSelector('clr-dg-row'); await p.hover('clr-dg-row >> nth=2'); await run('list', mode);
  await p.goto(BASE + '/trends'); await p.waitForSelector('.ve-col'); await run('trends', mode);
  await p.goto(BASE + '/cve/' + SAMPLE.cve); await p.waitForSelector('.ve-signals'); await run('detail', mode);
  await p.goto(BASE + '/about'); await p.waitForSelector('#sources'); await run('about', mode);
  await p.getByRole('button', { name: 'CVSS calculator' }).first().click(); await p.waitForSelector('#ve-calc-vector'); await p.waitForTimeout(1000); await run('calculator', mode);
  await p.keyboard.press('Escape'); await p.waitForTimeout(300);
  for (const [name, url, wait] of [['vendor', '/vendor/' + SAMPLE.vendorSlug, '.ve-stat'], ['cwe', '/cwe/' + SAMPLE.cweId, '.ve-stat'], ['compare', `/compare?a=${SAMPLE.cve}&b=${SAMPLE.second}`, 'table.ve-cmp'], ['status', '/status', 'table'], ['scoreboard', '/scoreboard', 'h2'], ['settings', '/settings', '#ve-locale'], ['check', '/check', 'h1'], ['changelog', '/changelog', 'h1'], ['accessibility', '/accessibility', 'h1'], ['product', '/product/' + SAMPLE.vendorSlug + '/' + SAMPLE.productSlug, 'h1'], ['watchlist-empty', '/watchlist', 'h1']]) {
    await p.goto(BASE + url); await p.waitForSelector(wait); await run(name, mode);
  }
  if (SAMPLE.fresh) {
    await p.goto(BASE + '/recent'); await p.waitForSelector('clr-dg-row'); await p.hover('clr-dg-row >> nth=1'); await run('recent', mode);
    await p.goto(BASE + '/recent/' + SAMPLE.fresh); await p.waitForSelector('.ve-kv'); await run('recent-detail', mode);
  }
  if (SAMPLE.estimated) {
    await p.goto(BASE + '/recent/' + SAMPLE.estimated); await p.waitForSelector('.ve-estimate'); await run('recent-estimate', mode);
  }
  if (SAMPLE.inferred) {
    await p.goto(BASE + '/recent/' + SAMPLE.inferred); await p.waitForSelector('.ve-inferred'); await run('recent-inferred', mode);
  }
  await p.goto(BASE + '/my-stack'); await p.waitForSelector('#ve-product'); await p.fill('#ve-product', SAMPLE.product); await p.click('button[type=submit]'); await p.waitForSelector('tbody tr'); await run('mystack', mode);
  await p.evaluate(() => localStorage.clear());
}
const total = Object.values(report).reduce((n, v) => n + v.length, 0);
for (const [k, v] of Object.entries(report)) { console.log('##', k, v.length); v.slice(0, 14).forEach(x => console.log('  ', x)); }
console.log('TOTAL distinct blue-ish uses:', total);
await b.close();
if (total > 0) { console.error('Blue-ish colours found: the product palette is warm (brown/orange/yellow). See web/src/theme.scss.'); process.exit(1); }
