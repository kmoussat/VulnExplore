import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Trends } from './trends';
import { DataService } from '../data/data.service';
import { KevRow } from '../data/models';

const row = (cve: string, added: string, over: Partial<KevRow> = {}): KevRow => ({
  cve, vendor: 'Acme', product: 'p', name: 'n', desc: '', added, due: null, ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [],
  epss: 0.5, percentile: 0.5, epssSort: 0.5, ransomwareKnown: false, nvd: null, cvssBest: null, cvssSort: -1, allCwes: [], allRefs: [], ...over,
});

describe('Trends page', () => {
  function render(rows: KevRow[]) {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const data = TestBed.inject(DataService);
    data.rows.set(rows);
    data.state.set({ status: 'ready' });
    const f = TestBed.createComponent(Trends);
    f.detectChanges();
    return f.nativeElement as HTMLElement;
  }

  it('shows summary numbers and every chart with a text alternative', () => {
    const el = render([row('a', '2026-12-10', { ransomwareKnown: true }), row('b', '2026-12-01'), row('c', '2026-06-01', { vendor: 'Cisco' })]);
    const t = el.textContent ?? '';
    expect(t).toContain('entries in the catalog');
    expect(t).toContain('up to 2026-12-10');
    expect(t).toContain('Acme');
    expect(t).toContain('Known: 1 (33.3%)');
    const charts = Array.from(el.querySelectorAll('[role="img"]'));
    expect(charts.length).toBe(3);
    for (const c of charts) expect(c.getAttribute('aria-label')?.length).toBeGreaterThan(30);
    expect(el.querySelector('details table')).toBeTruthy(); // the monthly data is also available as a table
  });

  it('decorative bars are hidden from assistive technology and numbers are always printed', () => {
    const el = render([row('a', '2026-12-10')]);
    for (const bar of Array.from(el.querySelectorAll('.ve-hbar'))) expect(bar.getAttribute('aria-hidden')).toBe('true');
    expect(el.querySelector('.ve-bars td:nth-child(2)')?.textContent).toMatch(/^\d+$/);
  });

  it('handles an empty data set without dividing by zero', () => {
    const el = render([]);
    expect(el.textContent).toContain('0%');
    expect(el.textContent).not.toContain('NaN');
  });
});
