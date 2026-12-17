import { cpeToRow, fmtScore, isCveId, isSafeUrl, sevLabel } from './format';

describe('format helpers', () => {
  it('formats scores, keeping extremes distinguishable', () => {
    expect(fmtScore(null)).toBe('No score');
    expect(fmtScore(0.99999)).toBe('>99.9%');
    expect(fmtScore(1)).toBe('100.0%');
    expect(fmtScore(0.0004)).toBe('<0.1%');
    expect(fmtScore(0)).toBe('0.0%');
    expect(fmtScore(0.1234)).toBe('12.3%');
  });

  it('labels severities', () => {
    expect(sevLabel('critical')).toBe('Critical');
    expect(sevLabel(null)).toBe('Unrated');
  });

  it('accepts only http(s) URLs as links', () => {
    expect(isSafeUrl('https://nvd.nist.gov/vuln/detail/CVE-1')).toBe(true);
    expect(isSafeUrl('http://example.com/x')).toBe(true);
    expect(isSafeUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeUrl('data:text/html,hi')).toBe(false);
    expect(isSafeUrl('ftp://example.com/')).toBe(false);
    expect(isSafeUrl('not a url')).toBe(false);
  });

  it('validates CVE ids', () => {
    expect(isCveId('CVE-2018-13379')).toBe(true);
    expect(isCveId('CVE-2026-145705')).toBe(true);
    for (const bad of ['cve-2018-1', 'CVE-18-1234', 'CVE-2018-123', '<script>', 'CVE-2018-13379/../x', '']) {
      expect(isCveId(bad)).toBe(false);
    }
  });

  it('renders CPE matches readably', () => {
    expect(cpeToRow({ c: 'cpe:2.3:a:fortinet:fortiproxy:*:*:*:*:*:*:*:*', ee: '1.2.9' })).toEqual({
      vendor: 'fortinet', product: 'fortiproxy', versions: 'before 1.2.9', part: 'Application',
    });
    expect(cpeToRow({ c: 'cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*', si: '16.1', ei: '16.12' })?.versions).toBe('from 16.1 up to and including 16.12');
    expect(cpeToRow({ c: 'cpe:2.3:a:v:p:2.0.0:*:*:*:*:*:*:*' })?.versions).toBe('2.0.0');
    expect(cpeToRow({ c: 'cpe:2.3:a:v:p:*:*:*:*:*:*:*:*' })?.versions).toBe('All versions');
    expect(cpeToRow({ c: 'cpe:2.3:h:v:p:-:*:*:*:*:*:*:*' })?.versions).toBe('Not applicable');
    expect(cpeToRow({ c: 'cpe:2.3:a:v\\:x:p:1:*:*:*:*:*:*:*' })?.vendor).toBe('v:x');
    expect(cpeToRow({ c: 'garbage' })).toBeNull();
  });
});
