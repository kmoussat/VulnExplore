import fixture from './nvd-vectors.fixture.json';
import { severityOf } from './common';
import { V3_DEFAULT, formatV3, parseV3, roundUp30, roundUp31, scoreV3 } from './v3';
import { V4_DEFAULT, V4_GROUPS, V4_ORDER, formatV4, macroVector, nomenclatureV4, parseV4, rawScoreV4, roundV4, scoreV4 } from './v4';
import { V4_LOOKUP } from './v4-lookup';

type Pairs = [string, number][];
const data = fixture as unknown as Record<string, Pairs>;

describe('CVSS 3.x against NVD', () => {
  it('reproduces the published score of every sampled NVD vector (3.1)', () => {
    expect(data['v31'].length).toBeGreaterThan(100);
    for (const [vec, want] of data['v31']) {
      const p = parseV3(vec);
      expect(p.ok, vec).toBe(true);
      if (p.ok) {
        expect(scoreV3(p.value.metrics, p.value.version), vec).toBe(want);
        expect(formatV3(p.value.metrics, p.value.version)).toBe(vec);
      }
    }
  });

  it('reproduces the published score of every sampled NVD vector (3.0, ceiling rounding)', () => {
    expect(data['v30'].length).toBeGreaterThan(30);
    for (const [vec, want] of data['v30']) {
      const p = parseV3(vec);
      expect(p.ok, vec).toBe(true);
      if (p.ok) expect(scoreV3(p.value.metrics, p.value.version), vec).toBe(want);
    }
  });

  it('matches the specification examples', () => {
    const score = (v: string) => { const p = parseV3(v); return p.ok ? scoreV3(p.value.metrics, p.value.version) : NaN; };
    expect(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    expect(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')).toBe(10);
    expect(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')).toBe(0);
    expect(score('CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N')).toBe(1.8);
  });

  it('round-up helpers: 3.1 ignores floating-point noise, 3.0 does not', () => {
    expect(roundUp31(4.0000001)).toBe(4);
    expect(roundUp31(4.02)).toBe(4.1);
    expect(roundUp30(4.0000001)).toBe(4.1);
    expect(roundUp31(0)).toBe(0);
  });

  it('rejects malformed vectors with a reason', () => {
    const bad = (v: string) => { const p = parseV3(v); return p.ok ? '' : p.error; };
    expect(bad('')).toContain('starts with');
    expect(bad('CVSS:3.1/AV:N')).toContain('Missing base metrics');
    expect(bad('CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toContain('twice');
    expect(bad('CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toContain('not a valid value');
    expect(bad('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F')).toContain('not a CVSS 3 base metric');
    expect(bad('CVSS:4.0/AV:N')).toContain('starts with');
    expect(bad('CVSS:3.1/' + 'A:N/'.repeat(80))).toContain('too long');
  });

  it('default metrics give 9.8', () => {
    expect(scoreV3(V3_DEFAULT)).toBe(9.8);
  });
});

describe('CVSS 4.0 against NVD and the FIRST reference', () => {
  it('reproduces the published score of every sampled NVD vector, base only', () => {
    expect(data['v40'].length).toBeGreaterThan(100);
    for (const [vec, want] of data['v40']) {
      const p = parseV4(vec);
      expect(p.ok, vec).toBe(true);
      if (p.ok) expect(scoreV4(p.value), vec).toBe(want);
    }
  });

  it('reproduces NVD scores of vectors that carry threat and environmental metrics', () => {
    expect(data['v40nonbase'].length).toBeGreaterThan(30);
    for (const [vec, want] of data['v40nonbase']) {
      const p = parseV4(vec);
      expect(p.ok, vec).toBe(true);
      if (p.ok) expect(scoreV4(p.value), vec).toBe(want);
    }
  });

  it('matches known values', () => {
    const s = (v: string) => { const p = parseV4(v); return p.ok ? scoreV4(p.value) : NaN; };
    expect(s('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBe(9.3);
    expect(s('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H')).toBe(10);
    expect(s('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N')).toBe(0);
    expect(s('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P')).toBeLessThan(9.3);
    expect(s('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A')).toBe(9.3);
  });

  it('rounds exact halves up where floating point puts them just below', () => {
    expect(roundV4(5.6499999999999995)).toBe(5.7);
    expect(roundV4(4.9499999999999993)).toBe(5);
    expect(roundV4(8.5499999999999989)).toBe(8.6);
    expect(roundV4(5.64)).toBe(5.6);
    // the three vectors from the NVD data that exposed this
    for (const [vec, want] of [
      ['CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:A/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N', 5.7],
      ['CVSS:4.0/AV:L/AC:H/AT:N/PR:H/UI:N/VC:L/VI:L/VA:L/SC:H/SI:H/SA:H', 5],
      ['CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:L/SC:H/SI:H/SA:H', 8.6],
    ] as [string, number][]) {
      const p = parseV4(vec);
      if (!p.ok) throw new Error(p.error);
      expect(scoreV4(p.value), vec).toBe(want);
      expect(Math.round(rawScoreV4(p.value) * 10) / 10, 'plain rounding gives the wrong value: ' + vec).toBeCloseTo(want - 0.1, 9);
    }
  });

  it('the lookup table has every macrovector the scorer can produce', () => {
    expect(Object.keys(V4_LOOKUP).length).toBe(270);
    for (const k of Object.keys(V4_LOOKUP)) expect(k).toMatch(/^[0-2][0-1][0-2][0-2][0-2][0-1]$/);
    // every base vector maps to a known macrovector
    const AV = ['N', 'A', 'L', 'P'], PR = ['N', 'L', 'H'], UI = ['N', 'P', 'A'], AC = ['L', 'H'], AT = ['N', 'P'], H = ['H', 'L', 'N'];
    for (const av of AV) for (const pr of PR) for (const ui of UI) for (const ac of AC) for (const at of AT) for (const vc of H) for (const vi of H) for (const va of H) for (const sc of H) {
      const mv = macroVector({ ...V4_DEFAULT, AV: av, PR: pr, UI: ui, AC: ac, AT: at, VC: vc, VI: vi, VA: va, SC: sc, SI: sc, SA: sc });
      expect(V4_LOOKUP[mv], mv).toBeDefined();
    }
  });

  it('scores stay within 0-10 and never rise when an impact drops', () => {
    const H = ['H', 'L', 'N'];
    for (const vc of H) for (const vi of H) for (const va of H) {
      const sc = scoreV4({ ...V4_DEFAULT, VC: vc, VI: vi, VA: va });
      expect(sc).toBeGreaterThanOrEqual(0);
      expect(sc).toBeLessThanOrEqual(10);
    }
    expect(scoreV4({ ...V4_DEFAULT, VC: 'L' })).toBeLessThanOrEqual(scoreV4(V4_DEFAULT));
    expect(scoreV4({ ...V4_DEFAULT, AV: 'P' })).toBeLessThan(scoreV4(V4_DEFAULT));
  });

  it('formats vectors in canonical order, omitting undefined metrics, and round-trips', () => {
    const v = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P/CR:H/MSI:S';
    const p = parseV4(v);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(formatV4(p.value)).toBe(v);
    const shuffled = parseV4('CVSS:4.0/SA:N/SI:N/SC:N/VA:H/VI:H/VC:H/UI:N/PR:N/AT:N/AC:L/AV:N');
    expect(shuffled.ok && formatV4(shuffled.value)).toBe('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
    const withX = parseV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X');
    expect(withX.ok && formatV4(withX.value)).toBe('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
  });

  it('names the score type as FIRST does', () => {
    expect(nomenclatureV4(V4_DEFAULT)).toBe('CVSS-B');
    expect(nomenclatureV4({ ...V4_DEFAULT, E: 'P' })).toBe('CVSS-BT');
    expect(nomenclatureV4({ ...V4_DEFAULT, CR: 'H' })).toBe('CVSS-BE');
    expect(nomenclatureV4({ ...V4_DEFAULT, E: 'P', MAV: 'L' })).toBe('CVSS-BTE');
    expect(nomenclatureV4({ ...V4_DEFAULT, E: 'X', CR: 'X' })).toBe('CVSS-B');
  });

  it('rejects malformed vectors with a reason', () => {
    const bad = (v: string) => { const p = parseV4(v); return p.ok ? '' : p.error; };
    expect(bad('CVSS:3.1/AV:N')).toContain('starts with CVSS:4.0');
    expect(bad('CVSS:4.0/AV:N')).toContain('Missing base metrics');
    expect(bad('CVSS:4.0/AV:N/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toContain('twice');
    expect(bad('CVSS:4.0/AV:Q/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toContain('not a valid value');
    expect(bad('CVSS:4.0/ZZ:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toContain('not a CVSS 4.0 metric');
    expect(bad('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/<script>')).toContain('not a metric:value pair');
  });

  it('metric definitions are consistent with the canonical order', () => {
    expect(V4_ORDER.length).toBe(new Set(V4_ORDER).size);
    expect(V4_GROUPS.map((g) => g.id)).toEqual(['base', 'threat', 'environmental', 'supplemental']);
    for (const g of V4_GROUPS) for (const d of g.metrics) {
      expect(d.options.length).toBeGreaterThan(1);
      expect(new Set(d.options.map((o) => o.value)).size).toBe(d.options.length);
    }
  });
});

describe('severity bands', () => {
  it('follow the CVSS qualitative scale', () => {
    expect([0, 0.1, 3.9, 4, 6.9, 7, 8.9, 9, 10].map(severityOf)).toEqual(['none', 'low', 'low', 'medium', 'medium', 'high', 'high', 'critical', 'critical']);
  });
});
