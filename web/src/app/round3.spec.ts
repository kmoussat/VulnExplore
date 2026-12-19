import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ICON_PATHS, Icon } from './icons/icon';
import { LEVEL_FROM, levelOf, riskOf } from './risk/risk';
import { RiskMeter } from './risk/risk-meter';
import { SourceNote } from './source-note/source-note';
import { currentState, changesBetween, WatchService, MAX_WATCHED } from './watch/watch.service';
import { WatchButton } from './watch/watch-button';
import { Watchlist } from './watchlist/watchlist';
import { Sparkline, sparkPoints } from './sparkline/sparkline';
import { overview } from './inventory/overview';
import { StackOverview } from './stack-overview/stack-overview';
import { Check } from './check/check';
import { Product, versionRanges } from './product/product';
import { treemap } from './charts/treemap';
import { AreaChart, Treemap } from './charts/charts';
import { Trends } from './trends/trends';
import { joinRows } from './data/join';
import { Changelog, cleanChangelog } from './changelog/changelog';
import { Accessibility } from './accessibility/accessibility';
import { CveDetail } from './cve-detail/cve-detail';
import { DataService } from './data/data.service';
import { FreshService } from './data/fresh.service';
import { KevRow } from './data/models';
import { ResultRow } from './inventory/results';

globalThis.IntersectionObserver ??= class { observe() {} unobserve() {} disconnect() {} takeRecords() { return []; } } as unknown as typeof IntersectionObserver;
globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} };

const day = (n: number) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
const row = (cve: string, over: Partial<KevRow> = {}): KevRow => ({
  cve, vendor: 'Acme', product: 'Widget', name: `Flaw ${cve}`, desc: 'd', added: '2020-01-10', due: null, ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [], nvd: null,
  cvssBest: null, cvssSort: -1, allCwes: [], allRefs: [], epss: 0.05, percentile: 0.5, epssSort: 0.05, ransomwareKnown: false, ...over,
});
const result = (r: KevRow, status: 'affected' | 'possible' = 'affected', items = ['Acme Widget 1.0']): ResultRow => ({ match: { row: r, item: { id: '1', vendor: '', product: '', version: '' }, status, evidence: { c: '' }, nameOnly: false, via: 'exact' }, items, status, nameOnly: false, similar: false });

describe('urgency', () => {
  it('starts at 40 for any catalog entry and adds fixed points per reason', () => {
    expect(riskOf(row('CVE-1'), '2026-12-19').points).toBe(40);
    const all = riskOf(row('CVE-2', { ransomwareKnown: true, exploitCode: true, epss: 0.95, cvssBest: { v: '3.1', src: 'n', type: 'Primary', score: 9.8, sev: 'critical', vec: null }, due: '2026-12-25', added: '2026-12-10' }), '2026-12-19');
    expect(all.points).toBe(100);
    expect(all.reasons.map((r) => r.key)).toEqual(['kev', 'ransomware', 'exploit', 'epss', 'cvss', 'deadline', 'recent']);
    expect(all.level).toBe('act-now');
  });
  it('EPSS tiers, the deadline window and recency follow their thresholds', () => {
    const pts = (over: Partial<KevRow>) => riskOf(row('CVE-3', over), '2026-12-19').points;
    expect([pts({ epss: 0.09 }), pts({ epss: 0.1 }), pts({ epss: 0.5 }), pts({ epss: 0.9 })]).toEqual([40, 45, 50, 55]);
    expect([pts({ due: '2026-12-31' }), pts({ due: '2027-01-03' }), pts({ due: '2026-12-01' })]).toEqual([45, 40, 40]);
    expect([pts({ added: '2026-11-19' }), pts({ added: '2026-11-18' })]).toEqual([45, 40]);
  });
  it('levels follow the published cut-offs', () => {
    expect([39, 49, 50, 64, 65, 79, 80, 100].map(levelOf)).toEqual(['standard', 'standard', 'elevated', 'elevated', 'high', 'high', 'act-now', 'act-now']);
    expect(LEVEL_FROM['act-now']).toBe(80);
  });
  it('the meter shows the level, the points and every reason, with a role and label for screen readers', () => {
    TestBed.configureTestingModule({});
    const f = TestBed.createComponent(RiskMeter);
    f.componentRef.setInput('risk', riskOf(row('CVE-4', { ransomwareKnown: true }), '2026-12-19'));
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.textContent).toContain('60 of 100');
    expect(el.textContent).toContain('Elevated');
    expect(el.querySelectorAll('.ve-rm-reasons li').length).toBe(2);
    expect(el.querySelector('[role=img]')?.getAttribute('aria-label')).toBe('Urgency 60 of 100: Elevated');
    expect(el.textContent).toContain('not a CVSS score');
  });
});

describe('icons and source notes', () => {
  it('every icon has a path and renders hidden from screen readers', () => {
    for (const [k, d] of Object.entries(ICON_PATHS)) expect(d.length, k).toBeGreaterThan(8);
    TestBed.configureTestingModule({});
    const f = TestBed.createComponent(Icon);
    f.componentRef.setInput('name', 'ransomware');
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
  });
  it('a source note says where the number comes from and what it cannot tell you', () => {
    TestBed.configureTestingModule({});
    TestBed.inject(DataService).manifest.set({ sources: { kev: { catalog_version: '2026.12.18' }, epss: { model_version: 'v2026.06.15', score_date: '2026-12-18T12:00:00Z' } } } as never);
    const f = TestBed.createComponent(SourceNote);
    f.componentRef.setInput('kind', 'epss');
    f.detectChanges();
    const t = (f.nativeElement as HTMLElement).textContent ?? '';
    expect(t).toContain('v2026.06.15');
    expect(t).toContain('2026-12-18');
    expect(t).toContain('not a statement about yours');
  });
});

describe('watchlist', () => {
  afterEach(() => { localStorage.clear(); TestBed.resetTestingModule(); });
  it('reads the current state of a CVE from the loaded data', () => {
    const k = row('CVE-1', { cvssBest: { v: '3.1', src: 'n', type: 'Primary', score: 7, sev: 'high', vec: null }, exploitCode: true, allCwes: ['CWE-79'] });
    expect(currentState(k, undefined)).toEqual({ kev: true, score: 'nvd', exploit: true, cwe: true });
    expect(currentState(undefined, undefined)).toEqual({ kev: false, score: 'unknown', exploit: false, cwe: false });
  });
  it('words the changes and never treats missing data as a change', () => {
    const none = { kev: false, score: 'none' as const, exploit: false, cwe: false };
    expect(changesBetween(none, { kev: true, score: 'nvd', exploit: true, cwe: true })).toEqual(['Added to the CISA known exploited catalog', 'Now scored by NVD', 'Public exploit code appeared', 'A weakness type (CWE) was listed']);
    expect(changesBetween(none, { kev: false, score: 'cna', exploit: false, cwe: false })).toEqual(['Now scored by its CNA']);
    expect(changesBetween(none, { kev: false, score: 'unknown', exploit: false, cwe: false })).toEqual([]);
    expect(changesBetween({ kev: true, score: 'nvd', exploit: true, cwe: true }, { kev: true, score: 'nvd', exploit: true, cwe: true })).toEqual([]);
  });
  it('stores valid ids only, limits the list, and survives damaged storage', () => {
    const w = TestBed.inject(WatchService);
    const st = { kev: false, score: 'none' as const, exploit: false, cwe: false };
    expect(w.add('not-a-cve', st, '2026-12-19')).toBe(false);
    expect(w.add('CVE-2026-0001', st, '2026-12-19')).toBe(true);
    expect(w.add('CVE-2026-0001', st, '2026-12-19')).toBe(false);
    for (let i = 2; i < MAX_WATCHED + 20; i++) w.add(`CVE-2026-${String(i).padStart(4, '0')}`, st, '2026-12-19');
    expect(w.items().length).toBe(MAX_WATCHED);
    TestBed.resetTestingModule();
    localStorage.setItem('ve-watch-v1', JSON.stringify([{ id: 'CVE-2026-0001', since: '2026-12-19', state: { kev: true, score: 'weird' } }, { id: '<script>', since: 'x', state: {} }, null]));
    const again = TestBed.inject(WatchService);
    expect(again.items()).toEqual([{ id: 'CVE-2026-0001', since: '2026-12-19', state: { kev: true, score: 'unknown', exploit: false, cwe: false } }]);
    localStorage.setItem('ve-watch-v1', '{broken');
    TestBed.resetTestingModule();
    expect(TestBed.inject(WatchService).items()).toEqual([]);
  });
  it('the star toggles, and the page shows what changed and lets you mark it seen', async () => {
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const data = TestBed.inject(DataService);
    data.rows.set([row('CVE-2026-0001', { cvssBest: { v: '3.1', src: 'n', type: 'Primary', score: 7, sev: 'high', vec: null } })]);
    data.state.set({ status: 'ready' });
    const w = TestBed.inject(WatchService);
    w.add('CVE-2026-0001', { kev: true, score: 'none', exploit: false, cwe: false }, '2026-12-01');
    const f = TestBed.createComponent(Watchlist);
    f.detectChanges();
    await f.whenStable();
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Now scored by NVD');
    expect(el.textContent).toContain('1 watched, 1 with changes');
    (Array.from(el.querySelectorAll('button')).find((b) => b.textContent?.includes('Mark as seen')) as HTMLButtonElement).click();
    f.detectChanges();
    expect(el.textContent).toContain('No change');
    const b = TestBed.createComponent(WatchButton);
    b.componentRef.setInput('cve', 'CVE-2026-0002');
    b.detectChanges();
    const btn = (b.nativeElement as HTMLElement).querySelector('button')!;
    expect(btn.getAttribute('aria-pressed')).toBe('false');
    btn.click();
    b.detectChanges();
    expect(btn.getAttribute('aria-pressed')).toBe('true');
    expect(w.has('CVE-2026-0002')).toBe(true);
  });
  it('an empty watchlist explains what to do', () => {
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const f = TestBed.createComponent(Watchlist);
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).textContent).toContain('You are not watching any CVE yet');
  });
});

describe('sparkline and EPSS trend', () => {
  it('scales a series into points and skips gaps; fewer than two values draws nothing', () => {
    const p = sparkPoints([0.1, null, 0.5, 1], 64, 20);
    expect(p.length).toBe(3);
    expect(p[2].split(',')[1]).toBe('2.0'); // the maximum sits at the top padding
    expect(sparkPoints([0.5], 64, 20)).toEqual([]);
    expect(sparkPoints([null, null, 0.3], 64, 20)).toEqual([]);
  });
  it('is described for screen readers by its first and last value', () => {
    TestBed.configureTestingModule({});
    const f = TestBed.createComponent(Sparkline);
    f.componentRef.setInput('values', [0.1, 0.4, 0.9]);
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).querySelector('svg')?.getAttribute('aria-label')).toBe('10.0% 30 days ago, 90.0% now');
  });
  it('the joined rows carry the trend plus today\'s value, only when both exist', () => {
    const item = { vendor: 'V', product: 'P', name: 'n', desc: 'd', added: '2024-01-01', due: null, ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [] };
    const rows = joinRows({ 'CVE-2024-0001': item, 'CVE-2024-0002': item }, { 'CVE-2024-0001': [0.9, 0.99], 'CVE-2024-0002': [0.1, 0.2] }, {}, {}, { dates: ['a', 'b', 'c'], items: { 'CVE-2024-0001': [0.5, null, 0.8] } });
    expect(rows[0].trend).toEqual([0.5, null, 0.8, 0.9]);
    expect(rows[1].trend).toBeNull();
  });
});

describe('stack overview', () => {
  it('counts, orders what to look at first, and compares with the catalog', () => {
    const a = row('CVE-A', { added: '2020-01-01', ransomwareKnown: true });
    const b = row('CVE-B', { added: '2022-06-01', exploitCode: true, epss: 0.95 });
    const c = row('CVE-C', { added: '2022-07-01', ransomwareKnown: true, epss: 0.95, exploitCode: true });
    const o = overview([result(a, 'possible'), result(b), result(c, 'possible', ['Other 2'])], [a, b, c, row('CVE-D'), row('CVE-E')], '2026-12-19');
    expect(o).toMatchObject({ total: 3, affected: 1, possible: 2, ransomware: 2, exploit: 2 });
    expect(o.patchFirst.map((p) => p.row.cve)).toEqual(['CVE-B', 'CVE-C', 'CVE-A']); // an exact version match first, then urgency
    expect(o.years).toEqual([{ year: 2020, count: 1 }, { year: 2021, count: 0 }, { year: 2022, count: 2 }]);
    expect(o.share.mine).toBeCloseTo(2 / 3);
    expect(o.share.catalog).toBeCloseTo(2 / 5);
    expect(o.exposure[0].count).toBe(2);
  });
  it('the dashboard renders the numbers, the chart and the ordered table', () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    TestBed.inject(DataService).rows.set([row('CVE-A')]);
    const f = TestBed.createComponent(StackOverview);
    f.componentRef.setInput('results', [result(row('CVE-A', { ransomwareKnown: true }))]);
    f.detectChanges();
    const t = (f.nativeElement as HTMLElement).textContent ?? '';
    expect(t).toContain('affect the version you listed');
    expect(t).toContain('What to look at first');
    expect(t).toContain('CVE-A');
    expect(t).toContain('Urgency is a reading aid');
  });
});

describe('quick check and product pages', () => {
  afterEach(() => TestBed.resetTestingModule());
  const nvd = (cpes: unknown[]) => ({ published: '2020-01-01', modified: '2020-01-01', status: 'Analyzed', desc: 'd', cvss: [], best: null, cwes: [], ssvc: null, cpes, cpes_total: cpes.length, refs: [] }) as never;
  const rows = [
    row('CVE-1', { vendor: 'Fortinet', product: 'FortiOS', nvd: nvd([{ c: 'cpe:2.3:a:fortinet:fortios:*:*:*:*:*:*:*:*', ee: '6.0.5' }, { c: 'cpe:2.3:a:fortinet:fortios:*:*:*:*:*:*:*:*', si: '7.0.0', ee: '7.0.2' }]) }),
    row('CVE-2', { vendor: 'Fortinet', product: 'FortiOS', nvd: nvd([{ c: 'cpe:2.3:a:fortinet:fortios:*:*:*:*:*:*:*:*', ee: '6.0.5' }]) }),
  ];
  it('lists the version ranges NVD gives, most common first, counting each CVE once', () => {
    const v = versionRanges(rows);
    expect(v[0]).toEqual({ vendor: 'fortinet', product: 'fortios', versions: 'before 6.0.5', cves: 2 });
    expect(v[1].versions).toBe('from 7.0.0 before 7.0.2');
  });
  it('the product page shows the CVEs and ranges; an unknown product says so', () => {
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const d = TestBed.inject(DataService);
    d.rows.set(rows);
    d.state.set({ status: 'ready' });
    const f = TestBed.createComponent(Product);
    f.componentRef.setInput('vendor', 'fortinet');
    f.componentRef.setInput('product', 'fortios');
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.querySelector('h1')?.textContent).toBe('Fortinet FortiOS');
    expect(el.textContent).toContain('before 6.0.5');
    f.componentRef.setInput('product', 'nothing');
    f.detectChanges();
    expect(el.textContent).toContain('Product not found');
  });
  it('the quick check answers for one product and version, and says what no match means', () => {
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const d = TestBed.inject(DataService);
    d.rows.set(rows);
    d.state.set({ status: 'ready' });
    const f = TestBed.createComponent(Check);
    const cmp = f.componentInstance as unknown as { submit(v: string, p: string, ver: string): void };
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).textContent).toContain('Enter a product name to start');
    cmp.submit('', 'fortios', '6.0.3');
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).textContent).toContain('2 found');
    cmp.submit('', 'nothingsuch', '');
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).textContent).toContain('No known exploited vulnerability matches');
  });
});

describe('charts', () => {
  it('a treemap tiles the box exactly, with areas in proportion to the values', () => {
    const items = [{ id: 'a', label: 'a', value: 50 }, { id: 'b', label: 'b', value: 30 }, { id: 'c', label: 'c', value: 15 }, { id: 'd', label: 'd', value: 5 }, { id: 'z', label: 'z', value: 0 }];
    const r = treemap(items, 600, 260);
    expect(r.map((x) => x.id)).toEqual(['a', 'b', 'c', 'd']);
    const total = r.reduce((n, x) => n + x.w * x.h, 0);
    expect(total).toBeCloseTo(600 * 260, 4);
    for (const x of r) {
      expect((x.w * x.h) / (600 * 260)).toBeCloseTo(x.value / 100, 6);
      expect(x.x).toBeGreaterThanOrEqual(-1e-9);
      expect(x.y).toBeGreaterThanOrEqual(-1e-9);
      expect(x.x + x.w).toBeLessThanOrEqual(600 + 1e-6);
      expect(x.y + x.h).toBeLessThanOrEqual(260 + 1e-6);
    }
    for (let i = 0; i < r.length; i++) for (let j = i + 1; j < r.length; j++) {
      const a = r[i], b = r[j];
      const overlap = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x) > 1e-6 && Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y) > 1e-6;
      expect(overlap).toBe(false);
    }
    expect(treemap([], 10, 10)).toEqual([]);
    expect(treemap([{ id: 'a', label: 'a', value: 1 }], 0, 10)).toEqual([]);
  });
  it('the area chart draws both series and a table of values', () => {
    TestBed.configureTestingModule({});
    const f = TestBed.createComponent(AreaChart);
    f.componentRef.setInput('labels', ['2026-10', '2026-11', '2026-12']);
    f.componentRef.setInput('series', [{ name: 'All', values: [1, 5, 3] }, { name: 'Ransomware', values: [0, 2, 1] }]);
    f.componentRef.setInput('label', 'chart');
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.querySelector('.ve-ac-area')?.getAttribute('d')).toMatch(/^M40\.0,/);
    expect(el.querySelector('.ve-ac-line2')).toBeTruthy();
    expect(el.querySelectorAll('tbody tr').length).toBe(3);
    expect(el.querySelector('svg')?.getAttribute('aria-label')).toBe('chart');
  });
  it('the treemap tiles link to their pages', () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const f = TestBed.createComponent(Treemap);
    f.componentRef.setInput('items', [{ id: 'acme', label: 'Acme', value: 10 }, { id: 'other', label: 'Other', value: 5 }]);
    f.componentRef.setInput('link', (id: string) => ['/vendor', id]);
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).querySelector('a[href="/vendor/acme"]')).toBeTruthy();
  });
  it('Trends shows the new charts', () => {
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const d = TestBed.inject(DataService);
    d.rows.set([row('CVE-1', { added: '2026-11-10', allCwes: ['CWE-79'] }), row('CVE-2', { added: '2026-12-01', ransomwareKnown: true, vendor: 'Other', allCwes: ['CWE-79', 'CWE-89'] })]);
    d.state.set({ status: 'ready' });
    const f = TestBed.createComponent(Trends);
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Additions and ransomware over time');
    expect(el.textContent).toContain('Biggest vendors');
    expect(el.textContent).toContain('CWE-79 Cross-site Scripting');
    expect(el.querySelectorAll('app-treemap svg a').length).toBe(2);
  });
});

describe('changelog and accessibility pages', () => {
  afterEach(() => TestBed.resetTestingModule());
  it('cleans an odd changelog file instead of trusting it', () => {
    expect(cleanChangelog({ days: [{ date: '2026-12-19', items: ['a', 5, '<b>x</b>'] }, { date: 'bad', items: [] }, null, { date: '2026-12-18' }] })).toEqual([{ date: '2026-12-19', items: ['a', '<b>x</b>'] }]);
    expect(cleanChangelog(null)).toEqual([]);
    expect(cleanChangelog({ days: 'x' })).toEqual([]);
  });
  it('the page lists days and shows markup as text; a missing file gives a notice', async () => {
    globalThis.fetch = (async () => new Response(JSON.stringify({ days: [{ date: '2026-12-19', items: ['Added <i>things</i>'] }] }), { status: 200 })) as typeof fetch;
    TestBed.configureTestingModule({});
    const f = TestBed.createComponent(Changelog);
    f.detectChanges();
    await new Promise((r) => setTimeout(r, 10));
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.textContent).toContain('2026-12-19');
    expect(el.textContent).toContain('Added <i>things</i>');
    expect(el.querySelector('i')).toBeNull();
    TestBed.resetTestingModule();
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({});
    const g = TestBed.createComponent(Changelog);
    g.detectChanges();
    await new Promise((r) => setTimeout(r, 10));
    g.detectChanges();
    expect((g.nativeElement as HTMLElement).textContent).toContain('not available in this build');
  });
  it('the accessibility statement names the checks and the limits', () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const f = TestBed.createComponent(Accessibility);
    f.detectChanges();
    const t = (f.nativeElement as HTMLElement).textContent ?? '';
    expect(t).toContain('WCAG 2.2');
    expect(t).toContain('Known limits');
    expect(t).toContain('screen reader');
    expect((f.nativeElement as HTMLElement).querySelector('a[href="https://github.com/kmoussat/VulnExplore/issues"]')).toBeTruthy();
  });
});

describe('the CVE page after the redesign', () => {
  afterEach(() => { localStorage.clear(); TestBed.resetTestingModule(); });
  it('shows the urgency meter, a summary, section links, notes on sources and a watch button', () => {
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const d = TestBed.inject(DataService);
    d.rows.set([row('CVE-2021-44228', { ransomwareKnown: true, epss: 0.97, action: 'Apply updates per vendor instructions.', trend: [0.5, 0.7, 0.9, 0.97], added: day(-3) } as Partial<KevRow>)]);
    d.state.set({ status: 'ready' });
    const f = TestBed.createComponent(CveDetail);
    f.componentRef.setInput('id', 'CVE-2021-44228');
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.querySelector('app-risk-meter')).toBeTruthy();
    expect(el.textContent).toContain('In short');
    expect(el.textContent).toContain('Apply updates per vendor instructions.');
    expect(el.querySelectorAll('nav.ve-secnav a').length).toBe(7);
    expect(el.querySelectorAll('app-source-note').length).toBeGreaterThanOrEqual(4);
    expect(el.querySelector('app-watch-button button')).toBeTruthy();
    expect(el.querySelector('app-sparkline svg')).toBeTruthy();
    expect(el.textContent).toContain('Trend over the last 30 days');
  });
});
