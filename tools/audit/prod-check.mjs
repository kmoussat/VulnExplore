// Smoke test of the PRODUCTION build served with Firebase-like headers: CSP violations, console errors, service worker, offline list + detail.
// Run `npm run serve` (after `cd ../../web && npm run build`) in another terminal first.
import { chromium } from 'playwright-core';
import { sample } from './sample.mjs';
const BASE = process.env.BASE ?? 'http://localhost:4300';
const SAMPLE = await sample(BASE);
const b = await chromium.launch({ executablePath: process.env.CHROME_PATH ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless: true });
const ctx = await b.newContext({ viewport: { width: 1400, height: 900 } });
await ctx.addInitScript(() => { if (sessionStorage.getItem('audit-tour') !== '1') localStorage.setItem('ve-tour-v1', 'done'); }); // the first-visit tips are audited on their own
const p = await ctx.newPage();
const errs = []; p.on('console', m => { if (['error', 'warning'].includes(m.type())) errs.push(m.type() + ': ' + m.text().slice(0, 200)); }); p.on('pageerror', e => errs.push('pageerror: ' + String(e).slice(0, 200)));
p.on('response', (r) => { if (r.status() >= 500) errs.push(`http ${r.status()} ${r.url().slice(0, 120)}`); });
const out = {};
await p.goto(BASE + '/exploited'); await p.waitForSelector('clr-dg-row'); out.rowsOnline = await p.locator('clr-dg-row').count();
out.cspErrors = errs.filter(e => /Content Security Policy|Refused/i.test(e));
// service worker: wait until it controls the page
await p.waitForFunction(() => navigator.serviceWorker && navigator.serviceWorker.ready.then(() => true), null, { timeout: 60000 });
await p.reload(); await p.waitForSelector('clr-dg-row');
out.swControls = await p.evaluate(() => !!navigator.serviceWorker.controller);
// visit a detail page online so its (lazy) chunk and data get cached
await p.goto(BASE + '/cve/' + SAMPLE.cve); await p.waitForSelector('.ve-signals');
await p.goto(BASE + '/exploited'); await p.waitForSelector('clr-dg-row'); await p.waitForTimeout(1500);
// keyboard and EPSS-history checks run in a second browser context without a service worker, so that Playwright's request interception
// (needed to stub FIRST's API) cannot interfere with the service worker used for the offline check below
{
  const ctx2 = await b.newContext({ viewport: { width: 1400, height: 900 }, serviceWorkers: 'block' });
  await ctx2.addInitScript(() => localStorage.setItem('ve-tour-v1', 'done'));
  const q = await ctx2.newPage();
  const errs2 = []; q.on('console', (m) => { if (m.type() === 'error') errs2.push(m.text().slice(0, 200)); });
  await q.goto(BASE + '/about'); await q.waitForSelector('#sources');
  await q.keyboard.press('Tab'); await q.waitForTimeout(300); // the link slides in over 0.1 s
  out.skipLinkVisible = await q.evaluate(() => { const a = document.activeElement; return !!a && a.classList.contains('ve-skip') && a.getBoundingClientRect().top >= 0; });
  await q.keyboard.press('Enter');
  out.skipLinkFocusesMain = await q.evaluate(() => document.activeElement?.id === 'main');
  // EPSS history: allowed by the CSP (connect-src), answered here by a stub so the check needs no network
  await q.route('https://api.first.org/**', (r) => r.fulfill({ status: 200, contentType: 'application/json', headers: { 'access-control-allow-origin': '*' }, body: JSON.stringify({ data: [{ cve: SAMPLE.cve, epss: '0.5', date: '2026-12-17', 'time-series': [{ epss: '0.4', date: '2026-12-16' }, { epss: '0.3', date: '2026-12-15' }] }] }) }));
  await q.goto(BASE + '/cve/' + SAMPLE.cve); await q.waitForSelector('.ve-signals');
  await q.getByRole('button', { name: /EPSS history/i }).click();
  try { await q.waitForSelector('svg.ve-eh-chart', { timeout: 8000 }); out.epssHistory = 'chart drawn'; } catch { out.epssHistory = 'FAILED'; }
  if (errs2.some((e) => /Content Security Policy|Refused/i.test(e))) out.epssHistory = 'CSP violation';
  await ctx2.close();
}
// wait until the service worker is active and controls this page, and has had time to store what the page just loaded (slow CI machines need longer than a fixed pause)
out.swStateBefore = await p.evaluate(async () => (await (await fetch('/ngsw/state')).text()).split('\n').slice(0, 14).join(' | ')).catch((e) => String(e).slice(0, 80));
out.swControlsBeforeOffline = await p.evaluate(async () => { await navigator.serviceWorker.ready; for (let i = 0; i < 40 && !navigator.serviceWorker.controller; i++) await new Promise((r) => setTimeout(r, 250)); await new Promise((r) => setTimeout(r, 2500)); return !!navigator.serviceWorker.controller; });
await ctx.setOffline(true);
try { await p.reload({ waitUntil: 'load' }); } catch (e) {
  // say what the service worker holds, so a failure on a slow or different machine can be understood from the log
  await ctx.setOffline(false);
  out.reloadFailed = String(e).slice(0, 120);
  const q2 = await ctx.newPage(); await q2.goto(BASE + '/about');
  out.swCaches = await q2.evaluate(async () => { const names = await caches.keys(); const info = {}; for (const n of names) { const c = await caches.open(n); const keys = await c.keys(); info[n.slice(-34)] = keys.length + ' entries; index.html: ' + keys.some((k) => /\/index\.html$/.test(k.url)) + '; exploited route: ' + keys.some((k) => /\/exploited$/.test(k.url)); } return info; }).catch((x) => String(x).slice(0, 100));
  out.swStateAfter = await q2.evaluate(async () => (await (await fetch('/ngsw/state')).text()).split('\n').slice(0, 14).join(' | ')).catch((e) => String(e).slice(0, 80));
  console.log(JSON.stringify(out, null, 1));
  process.exit(1);
}

try { await p.waitForSelector('clr-dg-row', { timeout: 15000 }); out.rowsOffline = await p.locator('clr-dg-row').count(); } catch (e) { out.rowsOffline = 'FAILED: ' + String(e).slice(0, 80); }
try { await p.goto(BASE + '/cve/' + SAMPLE.cve); await p.waitForSelector('.ve-signals', { timeout: 15000 }); out.detailOffline = await p.locator('h1').innerText(); } catch (e) { out.detailOffline = 'FAILED: ' + String(e).slice(0, 80); }
await ctx.setOffline(false);
out.otherErrors = errs.filter(e => !/Content Security Policy|Refused/i.test(e)).slice(0, 5);
console.log(JSON.stringify(out, null, 1));
await b.close();

if (!out.skipLinkVisible || !out.skipLinkFocusesMain || out.epssHistory !== 'chart drawn' || out.cspErrors.length || out.otherErrors.length || out.rowsOffline !== out.rowsOnline || out.detailOffline !== SAMPLE.cve) { console.error('FAILED'); process.exit(1); }
