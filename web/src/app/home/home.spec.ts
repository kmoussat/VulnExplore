import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { Home } from './home';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { KevRow } from '../data/models';
import { SeenService } from '../shared/seen.service';
import { destination } from '../search/search.service';

const day = (n: number) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
const row = (cve: string, added: string, due: string | null, ransom = false): KevRow => ({
  cve, vendor: 'Acme', product: 'Widget', name: 'Widget flaw', desc: 'd', added, due, ransomware: ransom ? 'known' : 'unknown', forensic_triage: null, cwes: [], refs: [],
  nvd: null, cvssBest: null, cvssSort: -1, allCwes: [], allRefs: [], epss: null, percentile: null, epssSort: -1, ransomwareKnown: ransom,
});

function setup(rows: KevRow[], baseline: string | null, fetchRoutes: Record<string, unknown> = {}, url = '/') {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const u = String(input);
    const k = Object.keys(fetchRoutes).find((x) => u.endsWith(x));
    return k ? new Response(JSON.stringify(fetchRoutes[k]), { status: 200 }) : new Response('no', { status: 404 });
  }) as typeof fetch;
  TestBed.configureTestingModule({ providers: [provideRouter([{ path: '**', component: Home }])] });
  const data = TestBed.inject(DataService);
  data.rows.set(rows);
  data.state.set({ status: 'ready' });
  TestBed.inject(SeenService).baseline.set(baseline);
  const f = TestBed.createComponent(Home);
  f.detectChanges();
  return { f, el: f.nativeElement as HTMLElement };
}

describe('Home', () => {
  afterEach(() => TestBed.resetTestingModule());

  it('explains the product and links to the three entry points', () => {
    const { el } = setup([row('CVE-2026-0001', day(-3), null)], null);
    expect(el.querySelector('h1')?.textContent).toContain('Which known exploited vulnerabilities matter to you?');
    for (const href of ['/exploited', '/recent', '/my-stack']) expect(el.querySelector(`a.btn[href="${href}"]`), href).toBeTruthy();
    expect(el.textContent).toContain('It is not a scanner');
    expect(el.textContent).toContain('nothing is uploaded');
  });

  it('shows live numbers from the data', async () => {
    const { f, el } = setup([row('CVE-2026-0001', day(-3), null, true), row('CVE-2026-0002', day(-4), null)], null, {
      'fresh/index.json': { days: [{ date: day(-1), count: 100, unscored: 7, bytes: 1 }, { date: day(-2), count: 50, unscored: 3, bytes: 1 }] },
    });
    await TestBed.inject(FreshService).loadIndex();
    f.detectChanges();
    const nums = Array.from(el.querySelectorAll('.ve-stat-n')).map((e) => e.textContent?.trim());
    expect(nums).toEqual(['2', '1', '150', '10']);
  });

  it('first visit: lists the latest additions and says what will happen next time', () => {
    const { el } = setup([row('CVE-2026-0001', day(-3), null), row('CVE-2026-0002', day(-1), null)], null);
    const text = el.textContent ?? '';
    expect(text).toContain('Latest additions to the catalog');
    expect(text.indexOf('CVE-2026-0002')).toBeLessThan(text.indexOf('CVE-2026-0001'));
    expect(text).toContain('From your next visit');
  });

  it('returning visit: lists only what was added since, with a link to the filtered table', () => {
    const rows = [row('CVE-2026-0001', day(-30), null), ...Array.from({ length: 7 }, (_, i) => row(`CVE-2026-01${i}0`, day(-2), null))];
    const { el } = setup(rows, day(-10));
    const text = el.textContent ?? '';
    expect(text).toContain('Added since your last visit');
    expect(text).not.toContain('CVE-2026-0001');
    expect(el.querySelectorAll('.ve-card')[0].querySelectorAll('li').length).toBe(5);
    expect(text).toContain('All 7 new entries');
  });

  it('shows deadlines in the next week and ignores later and past ones', () => {
    const { el } = setup([row('CVE-2026-0001', day(-30), day(3)), row('CVE-2026-0002', day(-30), day(20)), row('CVE-2026-0003', day(-30), day(-5))], day(-1));
    const card = Array.from(el.querySelectorAll('.ve-card')).find((c) => c.textContent?.includes('Federal deadlines'))!;
    expect(card.textContent).toContain('CVE-2026-0001');
    expect(card.textContent).not.toContain('CVE-2026-0002');
    expect(card.textContent).not.toContain('CVE-2026-0003');
  });

  it('an old link with table filters still lands on the table', async () => {
    TestBed.configureTestingModule({ providers: [provideRouter([{ path: '', component: Home }, { path: 'exploited', component: Home }])] });
    const router = TestBed.inject(Router);
    await router.navigateByUrl('/?q=fortinet&ransom=1&evil=x');
    const f = TestBed.createComponent(Home);
    f.detectChanges();
    await f.whenStable();
    expect(router.url.startsWith('/exploited')).toBe(true);
    expect(router.url).toContain('q=fortinet');
    expect(router.url).toContain('ransom=1');
    expect(router.url).not.toContain('evil');
  });
});

describe('search destination', () => {
  const kev = (id: string) => id === 'CVE-2024-3094';
  it('sends CVE ids to the right page, whatever the spelling', () => {
    expect(destination('cve-2024-3094', kev)).toEqual({ path: ['/cve', 'CVE-2024-3094'] });
    expect(destination('  CVE-2026-1234 ', kev)).toEqual({ path: ['/recent', 'CVE-2026-1234'] });
    expect(destination('CVE 2026 1234', kev)).toEqual({ path: ['/exploited'], queryParams: { q: 'CVE 2026 1234' } });
  });
  it('sends CWE ids to the weakness page and other text to the table search', () => {
    expect(destination('cwe-79', kev)).toEqual({ path: ['/cwe', 'CWE-79'] });
    expect(destination('CWE79', kev)).toEqual({ path: ['/cwe', 'CWE-79'] });
    expect(destination('fortinet', kev)).toEqual({ path: ['/exploited'], queryParams: { q: 'fortinet' } });
  });
  it('ignores empty input and clips very long input', () => {
    expect(destination('   ', kev)).toBeNull();
    expect(destination('x'.repeat(500), kev)?.queryParams?.['q'].length).toBe(200);
  });
});
