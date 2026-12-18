import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { Component } from '@angular/core';
import { Palette, rank, score } from './palette/palette';
import { buildTimeline } from './timeline/timeline';
import { EpssHistory, parseEpssSeries } from './epss/epss-history';
import { SavedViewsService, clean } from './saved-views/saved-views';
import { TOUR_STEPS, TourService } from './tour/tour';
import { alertText, newMatches, AlertService } from './alerts/alert.service';
import { diffSnapshot } from './inventory/history';
import { perYear, topCwes, vendorTable } from './shared/stats';
import { buildDigest, digestMarkdown } from './digest/digest';
import { CWE_NAMES } from './shared/cwe-names';
import { CWE_EXPLAIN_IDS, cweExplain } from './shared/cwe-explain';
import { joinRows } from './data/join';
import { Digest } from './digest/digest';
import { Vendors } from './vendors/vendors';
import { CardList } from './cards/card-list';
import { Drawer } from './drawer/drawer';
import { ColumnToggle } from './columns/column-toggle';
import { DataService } from './data/data.service';
import { KevRow } from './data/models';
import { slug } from './shared/slug';

// jsdom has no ResizeObserver/IntersectionObserver, which the Clarity datagrid constructs.
globalThis.IntersectionObserver ??= class { observe() {} unobserve() {} disconnect() {} takeRecords() { return []; } } as unknown as typeof IntersectionObserver;
globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} };

const day = (n: number) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
const row = (cve: string, vendor: string, added: string, over: Partial<KevRow> = {}): KevRow => ({
  cve, vendor, product: 'Widget', name: `Flaw ${cve}`, desc: 'd', added, due: null, ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [], nvd: null, cvssBest: null, cvssSort: -1,
  allCwes: ['CWE-79'], allRefs: [], epss: 0.5, percentile: 0.9, epssSort: 0.5, ransomwareKnown: false, ...over,
});

describe('command palette ranking', () => {
  const items = [{ label: 'Known exploited vulnerabilities', keywords: 'kev' }, { label: 'My stack', keywords: 'inventory sbom' }, { label: 'Settings' }, { label: 'Weekly digest' }];
  it('scores exact, prefix, word-prefix, substring, multi-word and scattered matches in that order', () => {
    expect(score('settings', items[2])).toBe(100);
    expect(score('set', items[2])).toBe(80);
    expect(score('stack', items[1])).toBe(60);
    expect(score('sbom', items[1])).toBe(40);
    expect(score('known vulnerabilities', items[0])).toBe(30);
    expect(score('kev', items[0])).toBe(40);
    expect(score('xyz', items[0])).toBe(0);
    expect(score('', items[0])).toBe(1);
  });
  it('ranks and limits', () => {
    expect(rank(items, 'dig').map((i) => i.label)).toEqual(['Weekly digest']);
    expect(rank(items, '', 2).length).toBe(2);
    expect(rank(items, 'zzz')).toEqual([]);
  });
});

@Component({ template: '' })
class Blank {}

describe('Palette component', () => {
  afterEach(() => TestBed.resetTestingModule());
  it('opens on Ctrl+K, finds a CVE id and navigates when Enter is pressed', async () => {
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([{ path: '**', component: Blank }])] });
    const data = TestBed.inject(DataService);
    data.rows.set([row('CVE-2018-13379', 'Fortinet', '2021-11-03')]);
    data.state.set({ status: 'ready' });
    const f = TestBed.createComponent(Palette);
    f.detectChanges();
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true }));
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.querySelector('[role=dialog]')).toBeTruthy();
    const input = el.querySelector('input') as HTMLInputElement;
    input.value = 'cve-2018-13379';
    input.dispatchEvent(new Event('input'));
    f.detectChanges();
    expect(el.querySelector('[role=option]')?.textContent).toContain('CVE-2018-13379');
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    await f.whenStable();
    expect(TestBed.inject(Router).url).toBe('/cve/CVE-2018-13379');
    f.detectChanges();
    expect(el.querySelector('[role=dialog]')).toBeNull();
  });
  it('offers vendors and a table search for plain text, and Escape closes it', () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const data = TestBed.inject(DataService);
    data.rows.set([row('CVE-2018-13379', 'Fortinet', '2021-11-03')]);
    const f = TestBed.createComponent(Palette);
    f.detectChanges();
    (f.componentInstance as unknown as { toggle(): void }).toggle();
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    const input = el.querySelector('input') as HTMLInputElement;
    input.value = 'forti';
    input.dispatchEvent(new Event('input'));
    f.detectChanges();
    const labels = Array.from(el.querySelectorAll('[role=option]')).map((o) => o.textContent);
    expect(labels.some((l) => l?.includes('Fortinet'))).toBe(true);
    expect(labels.some((l) => l?.includes('Search the exploited table for "forti"'))).toBe(true);
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    f.detectChanges();
    expect(el.querySelector('[role=dialog]')).toBeNull();
  });
});

describe('timeline', () => {
  it('orders events, drops bad dates and measures days from the first event', () => {
    const t = buildTimeline([{ date: '2021-11-03', label: 'b' }, { date: '2021-10-01', label: 'a' }, { date: '', label: 'x' }, { date: 'not a date', label: 'y' }, null, undefined, { date: '2021-10-15T10:00:00', label: 'c' }]);
    expect(t.map((e) => e.label)).toEqual(['a', 'c', 'b']);
    expect(t.map((e) => e.offset)).toEqual([0, 14, 33]);
    expect(buildTimeline([])).toEqual([]);
  });
});

describe('EPSS history', () => {
  afterEach(() => TestBed.resetTestingModule());
  const doc = { data: [{ cve: 'CVE-2021-44228', epss: '0.9', date: '2026-12-17', 'time-series': [{ epss: '0.5', date: '2026-12-15' }, { epss: '0.7', date: '2026-12-16' }, { epss: 'bad', date: '2026-12-14' }, { epss: '0.2', date: '12/13' }] }] };
  it('reads the series defensively, oldest first', () => {
    expect(parseEpssSeries(doc, 'CVE-2021-44228').map((p) => p.date)).toEqual(['2026-12-15', '2026-12-16', '2026-12-17']);
    expect(parseEpssSeries(doc, 'CVE-2020-0001')).toEqual([]);
    for (const bad of [null, 5, 'x', {}, { data: 'x' }, { data: [null] }]) expect(parseEpssSeries(bad, 'CVE-2021-44228')).toEqual([]);
  });
  it('asks the API only when the button is pressed, and draws a chart with a text table', async () => {
    const calls: string[] = [];
    globalThis.fetch = (async (u: RequestInfo | URL) => { calls.push(String(u)); return new Response(JSON.stringify(doc), { status: 200 }); }) as typeof fetch;
    TestBed.configureTestingModule({});
    const f = TestBed.createComponent(EpssHistory);
    f.componentRef.setInput('cve', 'CVE-2021-44228');
    f.detectChanges();
    expect(calls).toEqual([]);
    ((f.nativeElement as HTMLElement).querySelector('button') as HTMLButtonElement).click();
    for (let i = 0; i < 12; i++) { await new Promise((r) => setTimeout(r, 5)); await f.whenStable(); f.detectChanges(); }
    expect(calls[0]).toBe('https://api.first.org/data/v1/epss?cve=CVE-2021-44228&scope=time-series');
    const el = f.nativeElement as HTMLElement;
    expect(el.querySelector('svg path')?.getAttribute('d')).toMatch(/^M0/);
    expect(el.querySelectorAll('tbody tr').length).toBe(3);
  });
  it('a failed request shows an error and a retry', async () => {
    globalThis.fetch = (async () => new Response('x', { status: 500 })) as typeof fetch;
    TestBed.configureTestingModule({});
    const f = TestBed.createComponent(EpssHistory);
    f.componentRef.setInput('cve', 'CVE-2021-44228');
    f.detectChanges();
    ((f.nativeElement as HTMLElement).querySelector('button') as HTMLButtonElement).click();
    for (let i = 0; i < 12; i++) { await new Promise((r) => setTimeout(r, 5)); await f.whenStable(); f.detectChanges(); }
    expect((f.nativeElement as HTMLElement).querySelector('[role=alert]')).toBeTruthy();
  });
});

describe('saved views', () => {
  afterEach(() => { localStorage.clear(); TestBed.resetTestingModule(); });
  it('saves, replaces by name, limits and removes', () => {
    const s = TestBed.inject(SavedViewsService);
    expect(s.save('Fortinet', 'exploited', { vendor: 'Fortinet', ransom: '1' })).toBe(true);
    expect(s.save('fortinet', 'exploited', { vendor: 'Fortinet' })).toBe(true);
    expect(s.views().length).toBe(1);
    expect(s.views()[0].query).toEqual({ vendor: 'Fortinet' });
    expect(s.save('   ', 'exploited', {})).toBe(false);
    for (let i = 0; i < 25; i++) s.save('v' + i, 'recent', { q: 'x' });
    expect(s.views().length).toBeLessThanOrEqual(20);
    s.remove(s.views()[0]);
    expect(JSON.parse(localStorage.getItem('ve-views-v1')!).length).toBe(s.views().length);
  });
  it('drops unknown parameters and anything malformed when reading', () => {
    expect(clean({ name: 'x', page: 'exploited', query: { q: 'a', evil: '<script>', vendor: 5 } })).toEqual({ name: 'x', page: 'exploited', query: { q: 'a' } });
    for (const bad of [null, 'x', { name: '', page: 'exploited', query: {} }, { name: 'x', page: 'other', query: {} }, { name: 'x', page: 'recent' }]) expect(clean(bad)).toBeNull();
    localStorage.setItem('ve-views-v1', '{not json');
    expect(TestBed.inject(SavedViewsService).views()).toEqual([]);
  });
});

describe('tour', () => {
  afterEach(() => { localStorage.clear(); TestBed.resetTestingModule(); });
  it('runs through its steps once and remembers that it is done', () => {
    const t = TestBed.inject(TourService);
    t.maybeStart();
    expect(t.step()).toBe(0);
    for (let i = 1; i < TOUR_STEPS.length; i++) { t.next(); expect(t.step()).toBe(i); }
    t.next();
    expect(t.step()).toBeNull();
    t.maybeStart();
    expect(t.step()).toBeNull();
    t.restart();
    expect(t.step()).toBe(0);
  });
  it('skipping also remembers', () => {
    const t = TestBed.inject(TourService);
    t.maybeStart();
    t.finish();
    TestBed.resetTestingModule();
    const again = TestBed.inject(TourService);
    again.maybeStart();
    expect(again.step()).toBeNull();
  });
});

describe('alerts and stack history', () => {
  afterEach(() => { localStorage.clear(); TestBed.resetTestingModule(); delete (globalThis as { Notification?: unknown }).Notification; });
  const res = (r: KevRow) => ({ match: { row: r } }) as never;
  it('lists matches added after the baseline, newest first, and nothing on a first run', () => {
    const rows = [row('CVE-1', 'A', '2026-12-01'), row('CVE-2', 'A', '2026-12-10'), row('CVE-3', 'A', '2026-12-05')];
    expect(newMatches(rows.map(res), '2026-12-02').map((r) => r.cve)).toEqual(['CVE-2', 'CVE-3']);
    expect(newMatches(rows.map(res), null)).toEqual([]);
    expect(newMatches(rows.map(res), '2026-12-10')).toEqual([]);
  });
  it('words the notification with a count and the first three', () => {
    const t = alertText(['a', 'b', 'c', 'd'].map((c, i) => row(`CVE-${i}`, 'V', '2026-12-01', { product: c })));
    expect(t.title).toContain('4 new known exploited');
    expect(t.body).toContain('and 1 more');
  });
  it('only notifies when enabled and permitted, once per new entry', async () => {
    const shown: string[] = [];
    (globalThis as { Notification?: unknown }).Notification = class { static permission = 'granted'; static async requestPermission() { return 'granted'; } constructor(t: string) { shown.push(t); } };
    const a = TestBed.inject(AlertService);
    const rows = [row('CVE-1', 'A', '2026-12-10')];
    expect(a.check(rows.map(res), '2026-12-10')).toEqual([]); // not enabled
    await a.enable();
    expect(a.enabled()).toBe(true);
    expect(a.check(rows.map(res), '2026-12-10')).toEqual([]); // first run: baseline only
    const more = [...rows, row('CVE-9', 'A', '2026-12-12')];
    expect(a.check(more.map(res), '2026-12-12').map((r) => r.cve)).toEqual(['CVE-9']);
    expect(shown.length).toBe(1);
    expect(a.check(more.map(res), '2026-12-12')).toEqual([]); // already told
  });
  it('compares the match list with the one from the last visit', () => {
    expect(diffSnapshot(null, ['a'])).toBeNull();
    expect(diffSnapshot({ at: '2026-12-01', ids: ['b', 'a'] }, ['a', 'c'])).toEqual({ appeared: ['c'], gone: ['b'] });
  });
});

describe('numbers for vendors, weaknesses and the digest', () => {
  const rows = [row('CVE-2018-1', 'Acme & Co', '2018-05-01', { ransomwareKnown: true, exploitCode: true }), row('CVE-2020-1', 'ACME & co.', '2020-02-01'), row('CVE-2020-2', 'Other', '2020-03-01', { allCwes: ['CWE-89', 'NVD-CWE-Other'] })];
  it('counts per year with the empty years filled in', () => {
    expect(perYear(rows)).toEqual([{ year: 2018, count: 1 }, { year: 2019, count: 0 }, { year: 2020, count: 2 }]);
    expect(perYear([])).toEqual([]);
  });
  it('lists the most common real weakness ids only', () => {
    expect(topCwes(rows)).toEqual([{ id: 'CWE-79', count: 2 }, { id: 'CWE-89', count: 1 }]);
  });
  it('merges vendor spellings and counts their flags', () => {
    const v = vendorTable(rows, slug);
    expect(v.length).toBe(2);
    const acme = v.find((x) => x.slug === 'acme-co')!;
    expect(acme).toMatchObject({ count: 2, ransomware: 1, exploit: 1, last: '2020-02-01' });
  });
  it('builds a digest of the last week and a Markdown version that escapes text', () => {
    const rs = [row('CVE-1', 'A', day(-2), { name: 'a | b\n# head', epss: 0.9 }), row('CVE-2', 'A', day(-20)), row('CVE-3', 'A', day(-1), { epss: 0.1, due: day(5), ransomwareKnown: true })];
    const d = buildDigest(rs, [{ date: day(-1), count: 100, unscored: 7 }, { date: day(-30), count: 5, unscored: 5 }]);
    expect(d.added.map((r) => r.cve)).toEqual(['CVE-1', 'CVE-3']);
    expect(d.ransomware).toBe(1);
    expect(d.deadlines.map((x) => x.row.cve)).toEqual(['CVE-3']);
    expect(d.recent).toEqual({ total: 100, unscored: 7 });
    const md = digestMarkdown(d, 'https://s.example');
    expect(md).toContain('a \\| b # head');
    expect(md).not.toMatch(/^# head/m);
    expect(md).toContain('[CVE-1](https://s.example/cve/CVE-1)');
  });
});

describe('weakness explanations', () => {
  it('every explanation belongs to a named weakness, and nearly every named weakness has one', () => {
    for (const id of CWE_EXPLAIN_IDS) expect(CWE_NAMES[id], id).toBeTruthy();
    const missing = Object.keys(CWE_NAMES).filter((id) => !cweExplain(id));
    expect(missing).toEqual([]);
    expect(cweExplain('CWE-79')?.what.length).toBeGreaterThan(30);
    expect(cweExplain('CWE-99999')).toBeNull();
  });
});

describe('exploit signals in the joined rows', () => {
  it('attach to the CVE and set the flag only when there are entries', () => {
    const item = { vendor: 'V', product: 'P', name: 'n', desc: 'd', added: '2024-01-01', due: null, ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [] };
    const rows = joinRows({ 'CVE-2024-0001': item, 'CVE-2024-0002': item, 'CVE-2024-0003': item }, {}, {}, { 'CVE-2024-0001': { edb: [{ id: 1, title: 't', type: 'remote', date: '2024-01-01', verified: true }] }, 'CVE-2024-0003': {} });
    expect(rows.map((r) => r.exploitCode)).toEqual([true, false, false]);
    expect(rows[1].signals).toBeNull();
    expect(joinRows({ 'CVE-2024-0001': item }, {}, {})[0].exploitCode).toBe(false);
  });
});

describe('pages and small components', () => {
  afterEach(() => TestBed.resetTestingModule());
  const setup = <T>(cmp: new () => T, rows: KevRow[]) => {
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const d = TestBed.inject(DataService);
    d.rows.set(rows);
    d.state.set({ status: 'ready' });
    const f = TestBed.createComponent(cmp as never);
    f.detectChanges();
    return { f, el: f.nativeElement as HTMLElement };
  };
  it('the vendors page lists each vendor once with its counts', () => {
    const { el } = setup(Vendors, [row('CVE-1', 'Acme', '2024-01-01', { ransomwareKnown: true }), row('CVE-2', 'Acme', '2024-02-01'), row('CVE-3', 'Other', '2024-03-01')]);
    const names = Array.from(el.querySelectorAll('clr-dg-row a')).map((a) => a.textContent?.trim());
    expect(names.sort()).toEqual(['Acme', 'Other']);
    expect(el.querySelector('a[href="/vendor/acme"]')).toBeTruthy();
  });
  it('the digest page shows the week and offers print and download', () => {
    const { el } = setup(Digest, [row('CVE-1', 'Acme', day(-1), { epss: 0.9 })]);
    expect(el.textContent).toContain('Weekly digest');
    expect(el.textContent).toContain('CVE-1');
    expect(Array.from(el.querySelectorAll('button')).map((b) => b.textContent?.trim())).toEqual(['Print or save as PDF', 'Download as Markdown']);
  });
  it('the card list shows a page of cards and loads more', () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const f = TestBed.createComponent(CardList);
    f.componentRef.setInput('items', Array.from({ length: 30 }, (_, i) => ({ id: 'CVE-' + i, link: ['/cve', 'CVE-' + i], subtitle: 's', title: 'x <b>y</b>', facts: [['A', 'b']], badges: [{ text: 'T', kind: 'danger' }] })));
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.querySelectorAll('li.ve-card-item').length).toBe(25);
    expect(el.querySelector('b')).toBeNull();
    (el.querySelector('button') as HTMLButtonElement).click();
    f.detectChanges();
    expect(el.querySelectorAll('li.ve-card-item').length).toBe(30);
  });
  it('the drawer opens as a dialog, focuses itself and closes on Escape', async () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const f = TestBed.createComponent(Drawer);
    f.componentRef.setInput('data', { id: 'CVE-1', title: 't', subtitle: 's', facts: [['EPSS', '50%']], description: 'desc', link: ['/cve', 'CVE-1'], badges: [] });
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.querySelector('[role=dialog]')?.getAttribute('aria-modal')).toBe('true');
    let closed = 0;
    f.componentInstance.closed.subscribe(() => closed++);
    el.querySelector('.ve-dr')!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(closed).toBe(1);
    f.componentRef.setInput('data', null);
    f.detectChanges();
    expect(el.querySelector('.ve-dr')).toBeNull();
  });
  it('the column toggle hides and shows column ids', () => {
    TestBed.configureTestingModule({});
    const f = TestBed.createComponent(ColumnToggle);
    f.componentRef.setInput('columns', [{ id: 'a', label: 'A' }, { id: 'b', label: 'B' }]);
    f.componentRef.setInput('hidden', new Set<string>());
    f.detectChanges();
    const boxes = (f.nativeElement as HTMLElement).querySelectorAll('input[type=checkbox]');
    (boxes[1] as HTMLInputElement).click();
    expect([...f.componentInstance.hidden()]).toEqual(['b']);
    (boxes[1] as HTMLInputElement).click();
    expect(f.componentInstance.hidden().size).toBe(0);
  });
});

import { KevTable } from './kev-table/kev-table';
import { CveDetail } from './cve-detail/cve-detail';

describe('saved views and the exploit signal on the real pages', () => {
  afterEach(() => { localStorage.clear(); TestBed.resetTestingModule(); });
  const kev = (r: KevRow[]) => {
    globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const d = TestBed.inject(DataService);
    d.rows.set(r);
    d.state.set({ status: 'ready' });
  };
  it('applying a saved view sets the table filters, and clears the ones it does not mention', async () => {
    kev([row('CVE-1', 'Fortinet', '2024-01-01', { ransomwareKnown: true }), row('CVE-2', 'Other', '2024-01-02')]);
    const f = TestBed.createComponent(KevTable);
    f.detectChanges();
    const cmp = f.componentInstance as unknown as { query: { (): string }; onlyRansomware: { (): boolean }; vendor: { (): string }; onlyLikely: { set(v: boolean): void; (): boolean } };
    cmp.onlyLikely.set(true);
    TestBed.inject(SavedViewsService).apply({ name: 'x', page: 'exploited', query: { vendor: 'Fortinet', ransom: '1' } });
    f.detectChanges();
    await f.whenStable();
    expect(cmp.vendor()).toBe('Fortinet');
    expect(cmp.onlyRansomware()).toBe(true);
    expect(cmp.onlyLikely()).toBe(false);
  });
  it('the exploit filter keeps only CVEs with public exploit code and shows the badge', () => {
    kev([row('CVE-1', 'A', '2024-01-01', { exploitCode: true, signals: { edb: [{ id: 1, title: 't', type: 'remote', date: '2024-01-01', verified: true }] } }), row('CVE-2', 'B', '2024-01-02')]);
    const f = TestBed.createComponent(KevTable);
    f.detectChanges();
    const cmp = f.componentInstance as unknown as { onlyExploit: { set(v: boolean): void }; filtered: { (): KevRow[] } };
    expect(cmp.filtered().length).toBe(2);
    cmp.onlyExploit.set(true);
    expect(cmp.filtered().map((r) => r.cve)).toEqual(['CVE-1']);
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).textContent).toContain('Exploit');
  });
  it('the CVE page lists exploit code as links, with a timeline and a share button', () => {
    const r = row('CVE-2021-44228', 'Apache', '2021-12-10', { due: '2021-12-24', nvd: { published: '2021-12-10T10:15:00', modified: '2026-01-01', status: 'Analyzed', desc: 'Log4j flaw', cvss: [], best: null, cwes: [], ssvc: null, cpes: [], cpes_total: 0, refs: [] } as never, exploitCode: true, signals: { edb: [{ id: 50592, title: 'Log4j RCE', type: 'remote', date: '2021-12-12', verified: true }], msf: [{ path: '/modules/exploits/multi/http/log4shell_header_injection.rb', name: 'Log4Shell', fullname: 'exploit/multi/http/log4shell_header_injection', rank: 600, date: '2021-12-14' }] } });
    kev([r]);
    const f = TestBed.createComponent(CveDetail);
    f.componentRef.setInput('id', 'CVE-2021-44228');
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.querySelector('a[href="https://www.exploit-db.com/exploits/50592"]')).toBeTruthy();
    expect(el.querySelector('a[href="https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/log4shell_header_injection.rb"]')).toBeTruthy();
    expect(el.textContent).toContain('Links only: no exploit code is copied here');
    expect(el.querySelectorAll('ol.ve-tl li').length).toBeGreaterThanOrEqual(4);
    expect(Array.from(el.querySelectorAll('button')).some((b) => b.textContent?.includes('Share this page'))).toBe(true);
    expect(el.querySelector('app-epss-history button')?.textContent).toContain('Show EPSS history');
  });
});
