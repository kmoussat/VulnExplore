import { TestBed } from '@angular/core/testing';
import { KevTable } from './kev-table';
import { DataService } from '../data/data.service';
import { KevRow } from '../data/models';
import { provideRouter } from '@angular/router';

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

function setup(rows: KevRow[]) {
  TestBed.configureTestingModule({ providers: [provideRouter([])] });
  const svc = TestBed.inject(DataService);
  svc.rows.set(rows);
  svc.state.set({ status: 'ready' });
  const fixture = TestBed.createComponent(KevTable);
  fixture.detectChanges();
  return { fixture, cmp: fixture.componentInstance as unknown as Record<string, any> };
}

describe('KevTable', () => {
  const rows = [
    row('CVE-2024-0001', { vendor: 'Apache', product: 'Struts', ransomwareKnown: true, epss: 0.95, epssSort: 0.95 }),
    row('CVE-2023-0002', { vendor: 'Cisco', product: 'IOS', epss: 0.02, epssSort: 0.02, cwes: ['CWE-787'] }),
    row('CVE-2022-0003', { vendor: 'Other', epss: null, percentile: null, epssSort: -1 }),
  ];

  it('shows summary counts', () => {
    const { cmp } = setup(rows);
    expect(cmp['stats']()).toEqual({ total: 3, likely: 1, ransomware: 1 });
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
});
