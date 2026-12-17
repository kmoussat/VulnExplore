import { joinRows, neededYears } from './join';
import { KevItem, Manifest, NvdRecord } from './models';

const item = (over: Partial<KevItem> = {}): KevItem => ({ vendor: 'v', product: 'p', name: 'n', desc: 'd', added: '2024-01-01', due: null, ransomware: 'unknown', forensic_triage: null, cwes: ['CWE-1'], refs: ['https://kev.example/a', 'javascript:alert(1)'], ...over });
const nvd = (over: Partial<NvdRecord> = {}): NvdRecord => ({ published: '', modified: '', status: null, desc: 'nvd', cvss: [{ v: '3.1', src: 's', type: 'Primary', score: 9.8, sev: 'critical', vec: 'x' }], best: 0, cwes: ['CWE-1', 'CWE-2'], ssvc: null, cpes: [], cpes_total: 0, refs: [{ u: 'https://nvd.example/x' }, { u: 'data:text/html,x' }], ...over });

describe('joinRows', () => {
  it('joins the sources, merges CWEs and references, and drops unsafe links', () => {
    const [r] = joinRows({ 'CVE-2024-1': item() }, { 'CVE-2024-1': [0.5, 0.9] }, { 'CVE-2024-1': nvd() });
    expect(r.epss).toBe(0.5);
    expect(r.cvssBest?.score).toBe(9.8);
    expect(r.cvssSort).toBe(9.8);
    expect(r.allCwes).toEqual(['CWE-1', 'CWE-2']);
    expect(r.allRefs.map((x) => x.u)).toEqual(['https://nvd.example/x', 'https://kev.example/a']);
  });

  it('copes with missing EPSS and NVD data', () => {
    const [r] = joinRows({ 'CVE-2024-1': item({ ransomware: 'known' }) }, {}, {});
    expect(r.epss).toBeNull();
    expect(r.epssSort).toBe(-1);
    expect(r.nvd).toBeNull();
    expect(r.cvssSort).toBe(-1);
    expect(r.ransomwareKnown).toBe(true);
    expect(r.allRefs.map((x) => x.u)).toEqual(['https://kev.example/a']);
  });

  it('picks only the years that contain KEV entries and exist in the manifest', () => {
    const m = { epss_years: [2020, 2024], nvd_years: [2024] } as Manifest;
    expect(neededYears(['CVE-2024-1', 'CVE-2024-2', 'CVE-2019-9', 'CVE-2020-5'], m)).toEqual({ epss: [2024, 2020], nvd: [2024] });
    expect(neededYears(['CVE-2024-1'], { epss_years: [2024] } as Manifest).nvd).toEqual([]);
  });
});
