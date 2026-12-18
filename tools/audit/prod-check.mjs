// Smoke test of the PRODUCTION build served with Firebase-like headers: CSP violations, console errors, service worker, offline list + detail.
// Run `npm run serve` (after `cd ../../web && npm run build`) in another terminal first.
import { chromium } from 'playwright-core';
import { sample } from './sample.mjs';
const BASE = process.env.BASE ?? 'http://localhost:4300';
const SAMPLE = await sample(BASE);
const b = await chromium.launch({ executablePath: process.env.CHROME_PATH ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless: true });
const ctx = await b.newContext({ viewport: { width: 1400, height: 900 } });
const p = await ctx.newPage();
const errs = []; p.on('console', m => { if (['error', 'warning'].includes(m.type())) errs.push(m.type() + ': ' + m.text().slice(0, 200)); }); p.on('pageerror', e => errs.push('pageerror: ' + String(e).slice(0, 200)));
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
await ctx.setOffline(true);
await p.reload({ waitUntil: 'load' }); 
try { await p.waitForSelector('clr-dg-row', { timeout: 15000 }); out.rowsOffline = await p.locator('clr-dg-row').count(); } catch (e) { out.rowsOffline = 'FAILED: ' + String(e).slice(0, 80); }
try { await p.goto(BASE + '/cve/' + SAMPLE.cve); await p.waitForSelector('.ve-signals', { timeout: 15000 }); out.detailOffline = await p.locator('h1').innerText(); } catch (e) { out.detailOffline = 'FAILED: ' + String(e).slice(0, 80); }
await ctx.setOffline(false);
out.otherErrors = errs.filter(e => !/Content Security Policy|Refused/i.test(e)).slice(0, 5);
console.log(JSON.stringify(out, null, 1));
await b.close();

if (out.cspErrors.length || out.otherErrors.length || out.rowsOffline !== out.rowsOnline || out.detailOffline !== SAMPLE.cve) { console.error('FAILED'); process.exit(1); }
