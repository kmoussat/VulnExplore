import { KevRow } from '../data/models';
import { copyText, ticketText } from './ticket';

const row = (over: Partial<KevRow> = {}): KevRow => ({
  cve: 'CVE-2018-13379', vendor: 'Fortinet', product: 'FortiOS', name: 'FortiOS path traversal', desc: 'd', action: 'Apply updates per vendor instructions.', added: '2021-11-03', due: '2022-05-03',
  ransomware: 'known', forensic_triage: null, cwes: ['CWE-22'], refs: [], epss: 0.99999, percentile: 1, epssSort: 0.99999, ransomwareKnown: true,
  nvd: { published: '', modified: '', status: null, desc: '', cvss: [], best: null, cwes: [], ssvc: null, cpes: [{ c: 'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*', si: '6.0.0', ee: '6.0.5' }], cpes_total: 7, refs: [] },
  cvssBest: { v: '3.1', src: 'nvd@nist.gov', type: 'Primary', score: 9.8, sev: 'critical', vec: 'x' }, cvssSort: 9.8, allCwes: ['CWE-22'], allRefs: [], ...over,
});

describe('ticketText', () => {
  it('summarises the vulnerability for pasting into a ticket', () => {
    const t = ticketText(row(), 'https://vulnexplore.example');
    expect(t.split('\n')[0]).toBe('CVE-2018-13379: FortiOS path traversal');
    for (const part of ['Product: Fortinet FortiOS', 'added 2021-11-03', 'ransomware use: known', 'CVSS 9.8 critical (v3.1, NVD)', 'EPSS >99.9%', 'Weakness: CWE-22',
      'Affected (NVD): fortinet fortios from 6.0.0 before 6.0.5; and 6 more', 'CISA required action: Apply updates per vendor instructions.',
      'Details: https://vulnexplore.example/cve/CVE-2018-13379', 'NVD: https://nvd.nist.gov/vuln/detail/CVE-2018-13379']) {
      expect(t).toContain(part);
    }
  });

  it('copes with missing scores, products and action, and flattens hostile whitespace and control characters', () => {
    const t = ticketText(row({ nvd: null, cvssBest: null, epss: null, percentile: null, action: undefined, name: 'a\nb\u0000c\r\nd', allCwes: [] }), 'https://x.example');
    expect(t.split('\n')[0]).toBe('CVE-2018-13379: a bc d'); // newlines become spaces, control characters are dropped
    expect(t).toContain('CVSS: no score published');
    expect(t).toContain('EPSS No score');
    expect(t).not.toContain('Affected');
    expect(t).not.toContain('CISA required action');
    expect(t).not.toContain('Weakness');
    expect(t.split('\n')[0].includes('\u0000')).toBe(false);
    expect(t.split('\n')[0].split('\n').length).toBe(1);
  });
});

describe('copyText', () => {
  it('uses the async clipboard when available', async () => {
    const write = vi.fn(async () => {});
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: write }, configurable: true });
    expect(await copyText('hi')).toBe(true);
    expect(write).toHaveBeenCalledWith('hi');
  });

  it('falls back to execCommand when the clipboard rejects', async () => {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: vi.fn(async () => { throw new Error('denied'); }) }, configurable: true });
    document.execCommand = vi.fn(() => true);
    expect(await copyText('hi')).toBe(true);
    expect(document.execCommand).toHaveBeenCalledWith('copy');
    expect(document.querySelector('textarea')).toBeNull(); // temporary element is removed
  });

  it('reports failure when nothing works', async () => {
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true });
    document.execCommand = vi.fn(() => false);
    expect(await copyText('hi')).toBe(false);
  });
});
