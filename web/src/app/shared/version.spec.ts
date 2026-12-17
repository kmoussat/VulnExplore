import { compareVersions, hasRange, inRange } from './version';

const sign = (n: number) => Math.sign(n);

describe('compareVersions', () => {
  it('orders dotted numbers numerically, not alphabetically', () => {
    expect(sign(compareVersions('6.0.4', '6.0.5'))).toBe(-1);
    expect(sign(compareVersions('6.0.10', '6.0.9'))).toBe(1);
    expect(sign(compareVersions('10.0', '9.9'))).toBe(1);
    expect(sign(compareVersions('1.2.3', '1.2.3'))).toBe(0);
  });

  it('treats missing trailing zero parts as older than extra numbers but extra words as pre-release', () => {
    expect(sign(compareVersions('1.0', '1.0.1'))).toBe(-1);
    expect(sign(compareVersions('1.0.1', '1.0'))).toBe(1);
    expect(sign(compareVersions('2.0rc1', '2.0'))).toBe(-1);
    expect(sign(compareVersions('2.0', '2.0rc1'))).toBe(1);
  });

  it('handles Cisco/OpenSSH style versions and escapes', () => {
    expect(sign(compareVersions('15.2(4)M', '15.2(5)M'))).toBe(-1);
    expect(sign(compareVersions('15.2(4)M', '15.2(4)M'))).toBe(0);
    expect(sign(compareVersions('15\\.2', '15.3'))).toBe(-1);
  });

  it('a number outranks a word at the same position', () => {
    expect(sign(compareVersions('1.0.1', '1.0.a'))).toBe(1);
  });

  it('is antisymmetric on a sample', () => {
    const vs = ['1', '1.0', '1.0.1', '1.1', '2.0rc1', '2.0', '10.0', '9.9.9', '15.2(4)M'];
    for (const a of vs) for (const b of vs) expect(sign(compareVersions(a, b)) + sign(compareVersions(b, a))).toBe(0);
  });
});

describe('inRange', () => {
  it('applies each bound with the right inclusivity', () => {
    expect(inRange('1.2.9', { c: 'x', ee: '1.2.9' })).toBe(false);
    expect(inRange('1.2.8', { c: 'x', ee: '1.2.9' })).toBe(true);
    expect(inRange('1.2.9', { c: 'x', ei: '1.2.9' })).toBe(true);
    expect(inRange('1.0.0', { c: 'x', si: '1.0.0', ee: '2.0' })).toBe(true);
    expect(inRange('1.0.0', { c: 'x', sx: '1.0.0', ee: '2.0' })).toBe(false);
    expect(inRange('0.9', { c: 'x', si: '1.0.0', ee: '2.0' })).toBe(false);
    expect(inRange('99', { c: 'x' })).toBe(true);
  });

  it('knows whether a match has any bound', () => {
    expect(hasRange({ c: 'x' })).toBe(false);
    expect(hasRange({ c: 'x', ee: '1' })).toBe(true);
  });
});
