import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Recent } from './recent';
import { RecentDetail } from './recent-detail';
import { FreshService } from '../data/fresh.service';
import { DataService } from '../data/data.service';
import { Cvss, FreshRecord } from '../data/models';
import { countStates, filterRecent, groupAffected, pickScore, toRecentRow, versionPhrase } from './recent-model';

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
const estimate = (band: string) => ({
  band, conf: 0.77, expected: 7.4, bands: { high: 0.77, critical: 0.15, medium: 0.08 }, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', score: 8.8,
  metrics: Object.fromEntries(['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'].map((k) => [k, { v: k === 'AV' ? 'N' : k === 'AC' ? 'L' : k === 'PR' ? 'L' : k === 'UI' ? 'N' : k === 'S' ? 'U' : 'H', p: 0.9, why: k === 'AV' ? ['remote', 'network'] : [] }])),
});
const estIndex = { model: { version: 'est-test', min_conf: 0.6, evaluation: { coverage: 0.56, band_accuracy: 0.73, within_one_band: 0.97 } }, notice: 'Estimated severity: produced by a statistical model, not by NVD.', generated_at: 'x', days: [{ date: '2026-12-16', count: 1, bytes: 1 }] };
const index = { days: [{ date: '2026-12-16', count: 3, unscored: 1, bytes: 1 }, { date: '2026-12-15', count: 1, unscored: 1, bytes: 1 }] };

function mockEstimates() {
  return { 'estimates/index.json': estIndex, 'estimates/2026-12-16.json': { 'CVE-2026-0003': estimate('high') } };
}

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

async function setup(component: typeof Recent | typeof RecentDetail, id?: string, withEstimates = false) {
  mockFetch({ ...(withEstimates ? mockEstimates() : {}), 'fresh/index.json': index, 'fresh/2026-12-16.json': day16, 'fresh/2026-12-15.json': day15, 'manifest.json': { schema: 1 } });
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

describe('Estimates', () => {
  afterEach(() => TestBed.resetTestingModule());

  it('the list labels an estimate as one and only for the unscored CVE', async () => {
    const { el } = await setup(Recent, undefined, true);
    const text = el.textContent ?? '';
    expect(text).toContain('Estimate (model, not official)');
    expect(text).toContain('Estimated High, 77% sure');
    expect(el.querySelectorAll('a.ve-est').length).toBe(1);
    expect(text).toContain('statistical model');
    expect(text).toContain('73%');
    // official columns are untouched: the unscored CVE still shows no CVSS 3 or 4 score
    const row = Array.from(el.querySelectorAll('clr-dg-row')).find((r) => r.textContent?.includes('CVE-2026-0003'))!;
    const cells = Array.from(row.querySelectorAll('clr-dg-cell')).map((c) => c.textContent?.trim());
    expect(cells[3]).toBe('None');
    expect(cells[4]).toBe('None');
  });

  it('an estimate is never attached to a CVE that has an official score', async () => {
    mockFetch({ ...mockEstimates(), 'estimates/2026-12-16.json': { 'CVE-2026-0001': estimate('low'), 'CVE-2026-0003': estimate('high') }, 'fresh/index.json': index, 'fresh/2026-12-16.json': day16, 'fresh/2026-12-15.json': day15 });
    const svc = TestBed.inject(FreshService);
    await svc.load();
    expect(svc.find('CVE-2026-0001')?.est).toBeNull();
    expect(svc.find('CVE-2026-0003')?.est?.band).toBe('high');
  });

  it('shows the track record once earlier estimates have been graded', async () => {
    mockFetch({ ...mockEstimates(), 'estimates/index.json': { ...estIndex, track_record: { graded: 120, band_correct: 0.66, within_one: 0.96 } }, 'fresh/index.json': index, 'fresh/2026-12-16.json': day16, 'fresh/2026-12-15.json': day15 });
    const svc = TestBed.inject(FreshService);
    await svc.load();
    expect(svc.estimateInfo()?.track_record?.graded).toBe(120);
  });

  it('works without any estimate files', async () => {
    const { el } = await setup(Recent);
    expect(el.textContent).not.toContain('Estimate (model');
    expect(el.querySelector('a.ve-est')).toBeNull();
  });

  it('the detail page explains the estimate, with reasons and the calculator link', async () => {
    const { el } = await setup(RecentDetail, 'CVE-2026-0003', true);
    const text = el.textContent ?? '';
    expect(text).toContain('Estimated severity (model, not an official score)');
    expect(text).toContain('chance this band is right: 77%');
    expect(text).toContain('Network');
    expect(text).toContain('remote, network');
    expect(text).toContain('cues the model learned');
    expect(text).toContain('replaces this estimate');
    const btn = Array.from(el.querySelectorAll('button')).find((b) => b.textContent?.includes('Open in calculator'));
    expect(btn).toBeTruthy();
    expect(el.querySelector('img')).toBeNull();
  });

  it('a failed estimate download does not break the list', async () => {
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('estimates/2026-12-16.json')) return new Response('x', { status: 500 });
      const routes: Record<string, unknown> = { 'estimates/index.json': estIndex, 'fresh/index.json': index, 'fresh/2026-12-16.json': day16, 'fresh/2026-12-15.json': day15 };
      const key = Object.keys(routes).find((k) => url.endsWith(k));
      return key ? new Response(JSON.stringify(routes[key]), { status: 200 }) : new Response('nope', { status: 404 });
    }) as typeof fetch;
    const svc = TestBed.inject(FreshService);
    await svc.load();
    expect(svc.state().status).toBe('ready');
    expect(svc.rows().length).toBe(4);
    expect(svc.rows().every((r) => r.est === null)).toBe(true);
  });
});

const infIndex = { models: { cwe: { version: 'cwe-test', min_conf: 0.6 } }, notice: 'Inferred, not official: test notice.', generated_at: 'x', days: [{ date: '2026-12-16', count: 1, bytes: 1 }] };
const inferred = { 'CVE-2026-0003': { cwe: { conf: 0.88, top: [{ id: 'CWE-79', p: 0.9 }, { id: 'CWE-352', p: 0.05 }], why: ['script'] }, affected: [{ vendor: 'google', product: 'chrome', op: 'lt', version: '157.0.1' }, { vendor: 'google', product: 'chrome', op: 'ge', version: '150.0' }] } };

describe('Inferred data', () => {
  afterEach(() => TestBed.resetTestingModule());

  it('formats version bounds and groups them by product', () => {
    expect(versionPhrase({ vendor: 'a', product: 'b', op: 'lt', version: '3.8.0' })).toBe('before 3.8.0');
    expect(versionPhrase({ vendor: 'a', product: 'b', op: 'le', version: '2' })).toBe('up to and including 2');
    const g = groupAffected(inferred['CVE-2026-0003'].affected as never);
    expect(g.length).toBe(1);
    expect(g[0].versions).toEqual(['before 157.0.1', 'from 150.0']);
  });

  it('the detail page shows an estimated CWE and extracted products, each labelled', async () => {
    mockFetch({ 'inferred/index.json': infIndex, 'inferred/2026-12-16.json': inferred, 'fresh/index.json': index, 'fresh/2026-12-16.json': day16, 'fresh/2026-12-15.json': day15 });
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const data = TestBed.inject(DataService);
    data.rows.set([]);
    data.state.set({ status: 'ready' });
    await TestBed.inject(FreshService).load();
    const f = TestBed.createComponent(RecentDetail);
    f.componentRef.setInput('id', 'CVE-2026-0003');
    f.detectChanges();
    await f.whenStable();
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    const text = el.textContent ?? '';
    expect(text).toContain('Estimated weakness type (model, not official)');
    expect(text).toContain('CWE-79 Cross-site Scripting');
    expect(text).toContain('88%');
    expect(text).toContain('Read from the description (extracted, unverified)');
    expect(text).toContain('before 157.0.1; from 150.0');
    expect(text).toContain('test notice');
    expect(el.querySelector('a[href="https://cwe.mitre.org/data/definitions/79.html"]')).toBeTruthy();
  });

  it('never overrides a CWE or products that NVD already lists', async () => {
    const withOfficial = { ...day16, 'CVE-2026-0003': { ...day16['CVE-2026-0003'], cwes: ['CWE-20'], products: ['acme:widget'] } };
    mockFetch({ 'inferred/index.json': infIndex, 'inferred/2026-12-16.json': inferred, 'fresh/index.json': index, 'fresh/2026-12-16.json': withOfficial, 'fresh/2026-12-15.json': day15 });
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const data = TestBed.inject(DataService);
    data.rows.set([]);
    data.state.set({ status: 'ready' });
    await TestBed.inject(FreshService).load();
    const f = TestBed.createComponent(RecentDetail);
    f.componentRef.setInput('id', 'CVE-2026-0003');
    f.detectChanges();
    await f.whenStable();
    f.detectChanges();
    const text = (f.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('acme:widget');
    expect(text).not.toContain('Estimated weakness type');
    expect(text).not.toContain('extracted, unverified');
  });

  it('works without inferred files', async () => {
    mockFetch({ 'fresh/index.json': index, 'fresh/2026-12-16.json': day16, 'fresh/2026-12-15.json': day15 });
    const svc = TestBed.inject(FreshService);
    await svc.load();
    expect(svc.inferredInfo()).toBeNull();
    expect(svc.rows().every((r) => r.inf === null)).toBe(true);
  });
});
