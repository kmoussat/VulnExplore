import { KevRow } from '../data/models';
import { computeTrends } from './trends';

const row = (cve: string, added: string, over: Partial<KevRow> = {}): KevRow => ({
  cve, vendor: 'Acme', product: 'p', name: 'n', desc: '', added, due: null, ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [],
  epss: 0.5, percentile: 0.5, epssSort: 0.5, ransomwareKnown: false, nvd: null, cvssBest: null, cvssSort: -1, allCwes: [], allRefs: [], ...over,
});
const sev = (s: string) => ({ v: '3.1', src: 'x', type: 'Primary', score: 5, sev: s, vec: null });

describe('computeTrends', () => {
  it('is empty for no data', () => {
    expect(computeTrends([]).total).toBe(0);
    expect(computeTrends([]).months).toEqual([]);
  });

  it('counts additions per month for a fixed window, including empty months and year boundaries', () => {
    const t = computeTrends([row('a', '2026-12-10'), row('b', '2026-12-01'), row('c', '2026-10-31'), row('d', '2025-01-05')], 14);
    expect(t.asOf).toBe('2026-12-10');
    expect(t.months.length).toBe(14);
    expect(t.months[0].label).toBe('2025-11');
    expect(t.months.at(-1)).toEqual({ label: '2026-12', value: 2 });
    expect(t.months.find((m) => m.label === '2026-11')?.value).toBe(0);
    expect(t.months.find((m) => m.label === '2026-10')?.value).toBe(1);
    expect(t.months.some((m) => m.label === '2025-01')).toBe(false); // older than the window
  });

  it('measures "last N days" up to the newest entry, not the viewer\'s clock', () => {
    const t = computeTrends([row('a', '2026-12-10'), row('b', '2026-11-20'), row('c', '2026-09-20'), row('d', '2025-01-01')]);
    expect(t.last30).toBe(2);
    expect(t.last90).toBe(3);
  });

  it('ranks vendors by count then name and caps the list', () => {
    const rows = [...Array(3).fill(0).map((_, i) => row(`m${i}`, '2026-01-01', { vendor: 'Microsoft' })), row('c', '2026-01-01', { vendor: 'Cisco' }), row('a', '2026-01-01', { vendor: 'Apple' })];
    expect(computeTrends(rows, 24, 2).vendors).toEqual([{ label: 'Microsoft', value: 3 }, { label: 'Apple', value: 1 }]);
  });

  it('splits ransomware use and buckets EPSS and CVSS severity, keeping every row in exactly one bucket', () => {
    const rows = [
      row('a', '2026-01-01', { ransomwareKnown: true, epss: 0.995, cvssBest: sev('critical') }),
      row('b', '2026-01-01', { epss: 0.5, cvssBest: sev('high') }),
      row('c', '2026-01-01', { epss: 0.05, cvssBest: sev('medium') }),
      row('d', '2026-01-01', { epss: 0.005 }),
      row('e', '2026-01-01', { epss: null }),
    ];
    const t = computeTrends(rows);
    expect(t.ransomware).toEqual({ known: 1, unknown: 4 });
    expect(t.epss.reduce((n, b) => n + b.value, 0)).toBe(5);
    expect(t.epss.find((b) => b.label === '90% or more')?.value).toBe(1);
    expect(t.epss.find((b) => b.label === 'No EPSS score')?.value).toBe(1);
    expect(t.severity.reduce((n, b) => n + b.value, 0)).toBe(5);
    expect(t.severity.find((b) => b.label === 'Unrated')?.value).toBe(2);
  });
});
