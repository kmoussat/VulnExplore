import { TestBed } from '@angular/core/testing';
import { KevTable } from './kev-table';
import { DataService } from '../data/data.service';
import { KevRow } from '../data/models';
import { Router, provideRouter } from '@angular/router';
import { today } from '../shared/dates';
import { SeenService } from '../shared/seen.service';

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

const row = (cve: string, over: Partial<KevRow>): KevRow => ({
  cve, vendor: 'Acme', product: 'Widget', name: 'Widget flaw', desc: 'd', added: '2024-01-01', due: null,
  ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [], epss: 0.5, percentile: 0.9, epssSort: 0.5, ransomwareKnown: false,
  nvd: null, cvssBest: null, cvssSort: -1, allCwes: over.cwes ?? [], allRefs: [], ...over,
});

function plusDays(n: number): string {
  const d = new Date();
  d.setDate(d.getDate() + n);
  return d.toLocaleDateString('en-CA');
}

function setup(rows: KevRow[]) {
  localStorage.clear();
  sessionStorage.clear();
  TestBed.configureTestingModule({ providers: [provideRouter([{ path: '**', component: KevTable }])] });
  const svc = TestBed.inject(DataService);
  svc.rows.set(rows);
  svc.state.set({ status: 'ready' });
  const fixture = TestBed.createComponent(KevTable);
  fixture.detectChanges();
  return { fixture, f: fixture, el: fixture.nativeElement as HTMLElement, cmp: fixture.componentInstance as unknown as Record<string, any> };
}

/** Like setup, but finishes navigating to `url` first, as the router does before it creates a routed component. */
async function setupAt(rows: KevRow[], url: string) {
  localStorage.clear();
  sessionStorage.clear();
  TestBed.configureTestingModule({ providers: [provideRouter([{ path: '**', component: KevTable }])] });
  await TestBed.inject(Router).navigateByUrl(url);
  const data = TestBed.inject(DataService);
  data.rows.set(rows);
  data.state.set({ status: 'ready' });
  const fixture = TestBed.createComponent(KevTable);
  fixture.detectChanges();
  return { f: fixture, cmp: fixture.componentInstance as unknown as Record<string, any> };
}

describe('KevTable', () => {
  const rows = [
    row('CVE-2024-0001', { vendor: 'Apache', product: 'Struts', ransomwareKnown: true, epss: 0.95, epssSort: 0.95 }),
    row('CVE-2023-0002', { vendor: 'Cisco', product: 'IOS', epss: 0.02, epssSort: 0.02, cwes: ['CWE-787'] }),
    row('CVE-2022-0003', { vendor: 'Other', epss: null, percentile: null, epssSort: -1 }),
  ];

  it('shows summary counts', () => {
    const { cmp } = setup(rows);
    expect(cmp['stats']()).toEqual({ total: 3, likely: 1, ransomware: 1, newCount: 0, dueSoon: 0, exploit: 0 });
  });

  it('searches across cve, vendor, product, name and cwe', () => {
    const { cmp } = setup(rows);
    cmp['query'].set('struts');
    expect(cmp['filtered']().map((r: KevRow) => r.cve)).toEqual(['CVE-2024-0001']);
    cmp['query'].set('cwe-787');
    expect(cmp['filtered']().map((r: KevRow) => r.cve)).toEqual(['CVE-2023-0002']);
    cmp['query'].set('  CVE-2022  ');
    expect(cmp['filtered']().map((r: KevRow) => r.cve)).toEqual(['CVE-2022-0003']);
  });

  it('combines the ransomware and likely filters', () => {
    const { cmp } = setup(rows);
    cmp['onlyRansomware'].set(true);
    expect(cmp['filtered']().length).toBe(1);
    cmp['onlyLikely'].set(true);
    expect(cmp['filtered']().length).toBe(1);
    cmp['query'].set('cisco');
    expect(cmp['filtered']().length).toBe(0);
  });

  it('treats a missing EPSS score as below the likely threshold', () => {
    const { cmp } = setup(rows);
    cmp['onlyLikely'].set(true);
    expect(cmp['filtered']().some((r: KevRow) => r.epss === null)).toBe(false);
  });

  it('formats scores, keeping extremes distinguishable', () => {
    const { cmp } = setup(rows);
    const f = (v: number | null) => cmp['fmtScore'](v);
    expect(f(null)).toBe('No score');
    expect(f(0.99999)).toBe('>99.9%');
    expect(f(1)).toBe('100.0%');
    expect(f(0.0004)).toBe('<0.1%');
    expect(f(0)).toBe('0.0%');
    expect(f(0.1234)).toBe('12.3%');
  });

  it('searches NVD-provided CWEs too', () => {
    const extra = row('CVE-2020-0009', { allCwes: ['CWE-79'] });
    const { cmp } = setup([...rows, extra]);
    cmp['query'].set('cwe-79');
    expect(cmp['filtered']().map((r: KevRow) => r.cve)).toEqual(['CVE-2020-0009']);
  });

  it('labels severities', () => {
    const { cmp } = setup(rows);
    expect(cmp['sevLabel']('critical')).toBe('Critical');
    expect(cmp['sevLabel'](null)).toBe('Unrated');
  });

  it('renders the table and an error banner when loading fails', () => {
    const { fixture } = setup(rows);
    expect((fixture.nativeElement as HTMLElement).querySelector('clr-datagrid')).toBeTruthy();
    TestBed.inject(DataService).state.set({ status: 'error', message: 'boom' });
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('boom');
  });

  describe('new since last visit, deadlines, URL and export', () => {
    const mk = (cve: string, over: Partial<KevRow>) => row(cve, over);

    it('flags entries added after the previous visit and filters to them', async () => {
      const { f, cmp } = setup([mk('CVE-1', { added: '2024-01-05' }), mk('CVE-2', { added: '2024-01-12' }), mk('CVE-3', { added: '2024-01-20' })]);
      TestBed.inject(SeenService).baseline.set('2024-01-10');
      await f.whenStable();
      expect(cmp['stats']().newCount).toBe(2);
      cmp['onlyNew'].set(true);
      expect(cmp['filtered']().map((r: KevRow) => r.cve)).toEqual(['CVE-2', 'CVE-3']);
      f.detectChanges();
      expect((f.nativeElement as HTMLElement).querySelectorAll('.ve-new').length).toBeGreaterThan(0);
    });

    it('does not offer the new filter on a first visit and remembers the newest date', async () => {
      const { f, el } = setup([mk('CVE-1', { added: '2024-01-05' }), mk('CVE-2', { added: '2024-01-12' })]);
      await f.whenStable();
      f.detectChanges();
      expect(el.querySelector('#ve-new')).toBeNull();
      expect(el.textContent).toContain('First visit');
      expect(localStorage.getItem('ve-seen-v1')).toBe('2024-01-12');
    });

    it('marks all as seen', async () => {
      const { f, cmp } = setup([mk('CVE-2', { added: '2024-01-12' })]);
      TestBed.inject(SeenService).baseline.set('2024-01-01');
      expect(cmp['stats']().newCount).toBe(1);
      cmp['markAllSeen']();
      expect(cmp['stats']().newCount).toBe(0);
      await f.whenStable();
    });

    it('filters to federal deadlines within 30 days and labels only upcoming ones', async () => {
      const { f, cmp } = setup([
        mk('CVE-1', { due: plusDays(5) }), mk('CVE-2', { due: plusDays(45) }), mk('CVE-3', { due: '2022-05-03' }), mk('CVE-4', { due: today() }), mk('CVE-5', { due: null }),
      ]);
      await f.whenStable();
      cmp['onlyDue'].set(true);
      expect(cmp['filtered']().map((r: KevRow) => r.cve)).toEqual(['CVE-1', 'CVE-4']);
      expect(cmp['dueLabel'](mk('x', { due: plusDays(5) }))).toBe('Due in 5 days');
      expect(cmp['dueLabel'](mk('x', { due: '2022-05-03' }))).toBe('');
    });

    it('reads the filters from the URL', async () => {
      const { f, cmp } = await setupAt([mk('CVE-1', { vendor: 'Apache' }), mk('CVE-2', { vendor: 'Cisco', ransomwareKnown: true })], '/?q=cisco&ransom=1&likely=1');
      await f.whenStable();
      expect(cmp['query']()).toBe('cisco');
      expect(cmp['onlyRansomware']()).toBe(true);
      expect(cmp['onlyLikely']()).toBe(true);
      expect(cmp['onlyNew']()).toBe(false);
    });

    it('writes the filters to the URL and leaves defaults out', async () => {
      const { f, cmp } = setup([mk('CVE-1', {})]);
      await f.whenStable();
      const router = TestBed.inject(Router);
      cmp['query'].set('forti net');
      cmp['onlyRansomware'].set(true);
      f.detectChanges();
      await f.whenStable();
      expect(router.url).toContain('q=forti%20net');
      expect(router.url).toContain('ransom=1');
      expect(router.url).not.toContain('likely');
      cmp['query'].set('');
      cmp['onlyRansomware'].set(false);
      f.detectChanges();
      await f.whenStable();
      expect(router.url).toBe('/');
    });

    it('limits an absurdly long q parameter', async () => {
      const { f, cmp } = await setupAt([mk('CVE-1', {})], '/?q=' + 'a'.repeat(5000));
      await f.whenStable();
      expect(cmp['query']().length).toBe(200);
    });

    it('exports the filtered rows as safe CSV', async () => {
      const evil = mk('CVE-2', { vendor: '=cmd|calc', name: 'has, comma "and quotes"' });
      const { f, cmp } = setup([mk('CVE-1', { vendor: 'Apache' }), evil]);
      await f.whenStable();
      let blob: Blob | undefined;
      globalThis.URL.createObjectURL = vi.fn((b: Blob) => ((blob = b), 'blob:x')) as unknown as typeof URL.createObjectURL;
      vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
      cmp['query'].set('cmd');
      cmp['exportCsv']();
      const text = await blob!.text();
      expect(text).toContain("'=cmd|calc");
      expect(text).toContain('"has, comma ""and quotes"""');
      expect(text).not.toContain('Apache'); // only the filtered row is exported
      expect(text.split('\r\n').filter(Boolean).length).toBe(2); // header + one row
    });

    it('filters by exact vendor (case-insensitive) and carries it in the URL', async () => {
      const { f, cmp } = await setupAt([mk('CVE-1', { vendor: 'Apache' }), mk('CVE-2', { vendor: 'Cisco' }), mk('CVE-3', { vendor: 'Apache Foundation' })], '/?vendor=apache');
      await f.whenStable();
      expect(cmp['vendor']()).toBe('apache');
      expect(cmp['filtered']().map((r: KevRow) => r.cve)).toEqual(['CVE-1']);
      expect(cmp['vendors']()).toEqual(['Apache', 'Apache Foundation', 'Cisco']);
      cmp['vendor'].set('cisco');
      f.detectChanges();
      await f.whenStable();
      expect(TestBed.inject(Router).url).toContain('vendor=cisco');
    });

    it('has no inline row expansion (the full CVE page replaces it) and offers a column chooser', async () => {
      const { f, el } = setup([mk('CVE-1', {})]);
      await f.whenStable();
      f.detectChanges();
      expect(el.querySelector('.datagrid-expandable-caret-button')).toBeNull();
      expect(el.querySelector('clr-dg-column-toggle, .column-toggle--button')).toBeTruthy();
      expect(el.querySelector('a.ve-name')?.getAttribute('href')).toBe('/cve/CVE-1');
    });
  });
});
