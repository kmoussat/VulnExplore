import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Recent } from './recent';
import { RecentDetail } from './recent-detail';
import { FreshService } from '../data/fresh.service';
import { DataService } from '../data/data.service';
import { Cvss, FreshRecord } from '../data/models';
import { countStates, filterRecent, pickScore, toRecentRow } from './recent-model';

// jsdom has no ResizeObserver/IntersectionObserver, which the Clarity datagrid constructs.
globalThis.IntersectionObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
  takeRecords() { return []; }
} as unknown as typeof IntersectionObserver;
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const c = (v: string, type: string, score: number, sev: string): Cvss => ({ v, src: type === 'Primary' ? 'nvd@nist.gov' : 'cna@x', type, score, sev, vec: `CVSS:${v}/AV:N` });
const rec = (over: Partial<FreshRecord> = {}): FreshRecord => ({
  published: '2026-12-16T10:00:00.000', modified: '2026-12-16T12:00:00.000', status: 'Received', desc: 'A flaw in the widget parser', cvss: [], best: null,
  state: 'none', cwes: [], products: [], refs: [], refs_total: 0, ...over,
});

const day16 = {
  'CVE-2026-0001': rec({ cvss: [c('3.1', 'Primary', 9.8, 'critical')], best: 0, state: 'nvd', cwes: ['CWE-79'], products: ['acme:widget'], refs: ['https://example.com/a', 'javascript:alert(1)'], refs_total: 3 }),
  'CVE-2026-0002': rec({ cvss: [c('4.0', 'Secondary', 7.2, 'high'), c('3.1', 'Secondary', 6.5, 'medium')], best: 0, state: 'cna' }),
  'CVE-2026-0003': rec({ desc: '<img src=x onerror=alert(1)> unscored' }),
};
const day15 = { 'CVE-2026-0004': rec({ published: '2026-12-15T09:00:00.000', desc: 'older one' }) };
const index = { days: [{ date: '2026-12-16', count: 3, unscored: 1, bytes: 1 }, { date: '2026-12-15', count: 1, unscored: 1, bytes: 1 }] };

function mockFetch(routes: Record<string, unknown>, calls: string[] = []) {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    const key = Object.keys(routes).find((k) => url.endsWith(k));
    return key ? new Response(JSON.stringify(routes[key]), { status: 200 }) : new Response('nope', { status: 404 });
  }) as typeof fetch;
  return calls;
}

describe('recent-model', () => {
  it('prefers NVD (Primary) scores and keeps v3 and v4 apart', () => {
    const r = toRecentRow('CVE-2026-0002', day16['CVE-2026-0002']);
    expect(r.v4?.score).toBe(7.2);
    expect(r.v3?.score).toBe(6.5);
    const both = pickScore([c('3.1', 'Secondary', 5, 'medium'), c('3.1', 'Primary', 9, 'critical')], ['3.1', '3.0']);
    expect(both?.score).toBe(9);
    expect(pickScore([c('2.0', 'Primary', 5, 'medium')], ['3.1', '3.0'])).toBeNull();
    expect(toRecentRow('CVE-2026-0003', day16['CVE-2026-0003']).v3Sort).toBe(-1);
  });

  it('filters by state and by text in the id, description, CWE and product', () => {
    const rows = Object.entries(day16).map(([k, v]) => toRecentRow(k, v));
    expect(countStates(rows)).toEqual({ nvd: 1, cna: 1, none: 1 });
    expect(filterRecent(rows, '', 'none').map((r) => r.cve)).toEqual(['CVE-2026-0003']);
    expect(filterRecent(rows, 'cwe-79', 'all').length).toBe(1);
    expect(filterRecent(rows, 'ACME', 'all').length).toBe(1);
    expect(filterRecent(rows, 'widget parser', 'cna').length).toBe(1);
    expect(filterRecent(rows, 'nothing like this', 'all').length).toBe(0);
  });
});

describe('FreshService', () => {
  afterEach(() => TestBed.resetTestingModule());

  it('loads the newest days first and the rest on request', async () => {
    const calls = mockFetch({ 'fresh/index.json': { days: [{ date: '2026-12-16', count: 3, unscored: 1, bytes: 1 }, { date: '2026-12-15', count: 1, unscored: 1, bytes: 1 }, { date: '2026-12-14', count: 0, unscored: 0, bytes: 1 }, { date: '2026-12-13', count: 0, unscored: 0, bytes: 1 }] }, 'fresh/2026-12-16.json': day16, 'fresh/2026-12-15.json': day15, 'fresh/2026-12-14.json': {}, 'fresh/2026-12-13.json': {} });
    const svc = TestBed.inject(FreshService);
    await svc.load();
    expect(svc.state().status).toBe('ready');
    expect(calls.filter((u) => /fresh\/2026/.test(u)).length).toBe(3);
    expect(svc.moreDays()).toBe(1);
    await svc.loadAll();
    expect(svc.moreDays()).toBe(0);
    expect(svc.rows().length).toBe(4);
  });

  it('treats a data set without fresh files as unavailable, not as an error', async () => {
    mockFetch({});
    const svc = TestBed.inject(FreshService);
    await svc.load();
    expect(svc.state().status).toBe('unavailable');
  });

  it('refuses day names that are not dates', async () => {
    const calls = mockFetch({ 'fresh/index.json': { days: [{ date: '../../secret', count: 1, unscored: 0, bytes: 1 }] } });
    const svc = TestBed.inject(FreshService);
    await svc.load();
    expect(calls.some((u) => u.includes('secret'))).toBe(false);
    expect(svc.rows().length).toBe(0);
  });

  it('reports an HTTP failure as an error', async () => {
    globalThis.fetch = (async () => new Response('x', { status: 500 })) as typeof fetch;
    const svc = TestBed.inject(FreshService);
    await svc.load();
    expect(svc.state().status).toBe('error');
  });
});

async function setup(component: typeof Recent | typeof RecentDetail, id?: string) {
  mockFetch({ 'fresh/index.json': index, 'fresh/2026-12-16.json': day16, 'fresh/2026-12-15.json': day15, 'manifest.json': { schema: 1 } });
  TestBed.configureTestingModule({ providers: [provideRouter([])] });
  const data = TestBed.inject(DataService);
  data.rows.set([]);
  data.state.set({ status: 'ready' });
  await TestBed.inject(FreshService).load();
  const f = TestBed.createComponent(component as typeof Recent);
  if (id) f.componentRef.setInput('id', id);
  f.detectChanges();
  await f.whenStable();
  f.detectChanges();
  await f.whenStable();
  f.detectChanges();
  return { f, el: f.nativeElement as HTMLElement };
}

describe('Recent page', () => {
  afterEach(() => TestBed.resetTestingModule());

  it('shows each CVE with its scoring status, v3 and v4 columns', async () => {
    const { el } = await setup(Recent);
    const text = el.textContent ?? '';
    expect(text).toContain('CVE-2026-0001');
    expect(text).toContain('Not scored yet');
    expect(text).toContain('Scored by the CNA only');
    expect(text).toContain('Scored by NVD');
    expect(text).toContain('9.8');
    expect(text).toContain('7.2');
    expect(text).toContain('MITRE');
    expect(text).toContain('not endorsed or certified by');
  });

  it('renders hostile description text as plain text', async () => {
    const { el } = await setup(Recent);
    expect(el.querySelector('img')).toBeNull();
    expect(el.textContent).toContain('<img src=x onerror=alert(1)>');
  });
});

describe('RecentDetail page', () => {
  afterEach(() => TestBed.resetTestingModule());

  it('shows the record, CWE link, products and only safe reference links', async () => {
    const { el } = await setup(RecentDetail, 'CVE-2026-0001');
    const text = el.textContent ?? '';
    expect(el.querySelector('h1')?.textContent).toBe('CVE-2026-0001');
    expect(text).toContain('Scored by NVD');
    expect(text).toContain('acme:widget');
    expect(el.querySelector('a[href="https://cwe.mitre.org/data/definitions/79.html"]')).toBeTruthy();
    expect(el.querySelector('a[href="https://example.com/a"]')).toBeTruthy();
    expect(el.querySelector('a[href^="javascript:"]')).toBeNull();
    expect(text).toContain('Showing 1 of 3 references');
    for (const a of Array.from(el.querySelectorAll('a[target="_blank"]'))) expect(a.getAttribute('rel')).toContain('noopener');
  });

  it('says so when a CVE has no score yet', async () => {
    const { el } = await setup(RecentDetail, 'CVE-2026-0003');
    expect(el.textContent).toContain('No CVSS score has been published');
    expect(el.querySelector('img')).toBeNull();
  });

  it('finds a CVE on an older day by loading it', async () => {
    const { el } = await setup(RecentDetail, 'CVE-2026-0004');
    expect(el.textContent).toContain('older one');
  });

  it('rejects junk ids without any lookup', async () => {
    const { el } = await setup(RecentDetail, '<script>');
    expect(el.textContent).toContain('is not a CVE identifier');
    expect(el.querySelector('script')).toBeNull();
  });
});
