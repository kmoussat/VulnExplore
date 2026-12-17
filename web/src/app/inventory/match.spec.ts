import { KevRow } from '../data/models';
import { InventoryItem, buildIndex, candidateKeys, matchItem, norm, rankMatches } from './match';

const row = (cve: string, cpes: { c: string; si?: string; sx?: string; ei?: string; ee?: string }[], over: Partial<KevRow> = {}): KevRow =>
  ({
    cve, vendor: 'v', product: 'p', name: 'n', desc: '', added: '2024-01-01', due: null, ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [],
    epss: 0.5, percentile: 0.5, epssSort: 0.5, ransomwareKnown: false, nvd: { published: '', modified: '', status: null, desc: '', cvss: [], best: null, cwes: [], ssvc: null, cpes, cpes_total: cpes.length, refs: [] },
    cvssBest: null, cvssSort: 5, allCwes: [], allRefs: [], ...over,
  }) as KevRow;

const item = (product: string, version = '', vendor = ''): InventoryItem => ({ id: 'i', vendor, product, version });
const cpe = (vendor: string, product: string, version = '*') => `cpe:2.3:a:${vendor}:${product}:${version}:*:*:*:*:*:*:*`;

describe('inventory matching', () => {
  const rows = [
    row('CVE-1', [{ c: cpe('fortinet', 'fortios'), si: '6.0.0', ee: '6.0.5' }]),
    row('CVE-2', [{ c: cpe('fortinet', 'fortios', '5.6.3') }]),
    row('CVE-3', [{ c: cpe('acme', 'fortios') }]), // same product name, other vendor, all versions
    row('CVE-4', [{ c: cpe('fortinet', 'fortios', '-') }]),
    row('CVE-5', [{ c: cpe('cisco', 'ios') }], { nvd: null }),
  ];
  const index = buildIndex(rows);

  it('normalises typed names so spaces, hyphens and underscores do not matter', () => {
    expect(norm('  Palo Alto  PAN-OS ')).toBe('paloaltopanos');
    expect(norm('adaptive_security_appliance_software')).toBe(norm('Adaptive Security Appliance Software'));
  });

  it('matches names however the user spaces them', () => {
    const idx = buildIndex([row('CVE-7', [{ c: cpe('paloaltonetworks', 'pan-os') }])]);
    expect(matchItem(item('PAN OS', '', 'Palo Alto Networks'), idx).length).toBe(1);
    expect(matchItem(item('pan_os', '', 'paloaltonetworks'), idx).length).toBe(1);
    expect(matchItem(item('pan-os', '', 'someone else'), idx).length).toBe(0);
  });

  it('matches a version inside a range, and not one outside', () => {
    expect(matchItem(item('fortios', '6.0.3', 'fortinet'), index).map((m) => m.row.cve)).toEqual(['CVE-1']);
    expect(matchItem(item('fortios', '6.0.5', 'fortinet'), index).map((m) => m.row.cve)).toEqual([]);
  });

  it('matches an exact listed version and ignores the not-applicable dash', () => {
    const m = matchItem(item('fortios', '5.6.3', 'fortinet'), index);
    expect(m.map((x) => x.row.cve)).toEqual(['CVE-2']);
    expect(m[0].status).toBe('affected');
    expect(matchItem(item('fortios', '9.9.9', 'fortinet'), index)).toEqual([]);
  });

  it('flags matches made on the product name alone', () => {
    expect(matchItem(item('fortios', '6.0.3'), index).every((m) => m.nameOnly)).toBe(true);
    expect(matchItem(item('fortios', '6.0.3', 'fortinet'), index).every((m) => !m.nameOnly)).toBe(true);
  });

  it('without a vendor matches the product from any vendor', () => {
    expect(matchItem(item('fortios', '6.0.3'), index).map((m) => m.row.cve).sort()).toEqual(['CVE-1', 'CVE-3']);
  });

  it('without a version every CVE for the product is a possible match', () => {
    const m = matchItem(item('fortios', '', 'fortinet'), index);
    expect(m.map((x) => x.row.cve).sort()).toEqual(['CVE-1', 'CVE-2', 'CVE-4']);
    expect(m.every((x) => x.status === 'possible')).toBe(true);
  });

  it('returns nothing for empty, unknown, or non-NVD products', () => {
    expect(matchItem(item('', '1'), index)).toEqual([]);
    expect(matchItem(item('nonexistent'), index)).toEqual([]);
    expect(matchItem(item('ios'), index)).toEqual([]); // CVE-5 has no NVD data, so nothing to match
  });

  it('reports one match per CVE even when several CPEs support it', () => {
    const r = row('CVE-9', [{ c: cpe('v', 'p', '1.0') }, { c: cpe('v', 'p', '1.0') }, { c: cpe('v', 'p'), ee: '2.0' }]);
    expect(matchItem(item('p', '1.0'), buildIndex([r])).length).toBe(1);
  });

  it('lists distinct vendor/product pairs sorted for autocomplete', () => {
    expect(index.products.map((p) => `${p.vendor}/${p.product}`)).toEqual(['acme/fortios', 'fortinet/fortios']);
  });

  it('ranks ransomware first, then EPSS, then CVSS, then recency', () => {
    const a = row('A', [], { epssSort: 0.9 });
    const b = row('B', [], { epssSort: 0.1, ransomwareKnown: true });
    const c = row('C', [], { epssSort: 0.9, cvssSort: 9 });
    const d = row('D', [], { epssSort: 0.9, cvssSort: 9, added: '2025-01-01' });
    const mk = (r: KevRow) => ({ row: r, item: item('x'), status: 'possible' as const, evidence: { c: '' }, nameOnly: true, via: 'exact' as const });
    expect(rankMatches([a, b, c, d].map(mk)).map((m) => m.row.cve)).toEqual(['B', 'D', 'C', 'A']);
  });

  describe('similar names', () => {
    it('generates progressively simpler keys, exact first', () => {
      expect(candidateKeys('log4j-core')).toEqual([{ key: 'log4jcore', via: 'exact' }, { key: 'log4j', via: 'similar' }]);
      expect(candidateKeys('struts2-core')).toEqual([{ key: 'struts2core', via: 'exact' }, { key: 'struts2', via: 'similar' }, { key: 'struts', via: 'similar' }]);
      expect(candidateKeys('jackson-databind')).toEqual([{ key: 'jacksondatabind', via: 'exact' }]);
      expect(candidateKeys('core').map((k) => k.key)).toEqual(['core']); // a lone generic word is never dropped
      expect(candidateKeys('a-server-common').map((k) => k.key)).toEqual(['aservercommon', 'aserver', 'a']);
      expect(candidateKeys('').length).toBe(0);
    });

    it('finds log4j for log4j-core, marked as a similar-name match, and prefers the exact name when both exist', () => {
      const idx = buildIndex([row('CVE-2021-44228', [{ c: cpe('apache', 'log4j'), si: '2.0', ee: '2.15.0' }])]);
      const m = matchItem(item('log4j-core', '2.14.1'), idx);
      expect(m.map((x) => x.row.cve)).toEqual(['CVE-2021-44228']);
      expect(m[0].via).toBe('similar');
      expect(matchItem(item('log4j-core', '2.16.0'), idx)).toEqual([]);
      const both = buildIndex([row('CVE-A', [{ c: cpe('x', 'thing-core') }]), row('CVE-B', [{ c: cpe('y', 'thing') }])]);
      const r = matchItem(item('thing-core'), both);
      expect(r.find((x) => x.row.cve === 'CVE-A')?.via).toBe('exact');
      expect(r.find((x) => x.row.cve === 'CVE-B')?.via).toBe('similar');
    });
  });
});
