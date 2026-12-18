/*
 * CVSS v4.0 scoring. The algorithm, the MacroVector table (v4-lookup.ts) and the composition/severity-distance tables
 * below are derived from the FIRST reference calculator, https://github.com/FIRSTdotorg/cvss-v4-calculator
 * (cvss_score.js, max_composed.js, max_severity.js), Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors,
 * BSD-2-Clause. See THIRD_PARTY_LICENSES.md. CVSS is owned and managed by FIRST.Org, Inc.
 */
import { MetricDef, MetricGroup, MetricOption, ParseResult, Severity, severityOf } from './common';
import { tr } from '../i18n/tr';
import { V4_LOOKUP } from './v4-lookup';

export type V4Metrics = Record<string, string>;

const opts = (spec: string): MetricOption[] =>
  spec.split(',').map((p) => {
    const [value, label] = p.split('=');
    return { value, label };
  });
const def = (key: string, name: string, help: string, spec: string): MetricDef => ({ key, name, help, options: opts(spec) });

const NOT_DEFINED = 'X=Not defined';
const BASE_METRICS: MetricDef[] = [
  def('AV', 'Attack vector', 'How close the attacker must be.', 'N=Network,A=Adjacent,L=Local,P=Physical'),
  def('AC', 'Attack complexity', 'Security measures the attacker must bypass.', 'L=Low,H=High'),
  def('AT', 'Attack requirements', 'Deployment conditions the attack depends on.', 'N=None,P=Present'),
  def('PR', 'Privileges required', 'Access level needed before the attack.', 'N=None,L=Low,H=High'),
  def('UI', 'User interaction', 'Whether a person other than the attacker must act.', 'N=None,P=Passive,A=Active'),
  def('VC', 'Vulnerable system: confidentiality', 'Loss of secrecy in the vulnerable system.', 'H=High,L=Low,N=None'),
  def('VI', 'Vulnerable system: integrity', 'Loss of trustworthiness in the vulnerable system.', 'H=High,L=Low,N=None'),
  def('VA', 'Vulnerable system: availability', 'Loss of availability of the vulnerable system.', 'H=High,L=Low,N=None'),
  def('SC', 'Subsequent systems: confidentiality', 'Loss of secrecy in systems reached afterwards.', 'H=High,L=Low,N=None'),
  def('SI', 'Subsequent systems: integrity', 'Loss of trustworthiness in systems reached afterwards.', 'H=High,L=Low,N=None'),
  def('SA', 'Subsequent systems: availability', 'Loss of availability of systems reached afterwards.', 'H=High,L=Low,N=None'),
];
const baseOf = (key: string): MetricDef => BASE_METRICS.find((d) => d.key === key)!;

export const V4_GROUPS: MetricGroup[] = [
  { id: 'base', title: 'Base', metrics: BASE_METRICS },
  {
    id: 'threat',
    title: 'Threat',
    metrics: [def('E', 'Exploit maturity', 'Whether exploitation is happening or likely. Not defined counts as the worst case (Attacked).', `${NOT_DEFINED},A=Attacked,P=Proof-of-concept,U=Unreported`)],
  },
  {
    id: 'environmental',
    title: 'Environmental',
    metrics: [
  def('CR', 'Confidentiality requirement', 'How much confidentiality matters in your environment.', `${NOT_DEFINED},H=High,M=Medium,L=Low`),
  def('IR', 'Integrity requirement', 'How much integrity matters in your environment.', `${NOT_DEFINED},H=High,M=Medium,L=Low`),
  def('AR', 'Availability requirement', 'How much availability matters in your environment.', `${NOT_DEFINED},H=High,M=Medium,L=Low`),
      ...(['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'] as const).map((k) => ({
        key: 'M' + k,
        name: 'Modified ' + baseOf(k).name.toLowerCase(),
        help: 'Override the base value for your environment.',
        options: [{ value: 'X', label: 'Not defined' }, ...baseOf(k).options, ...((k === 'SI' || k === 'SA') ? [{ value: 'S', label: 'Safety' }] : [])],
      })),
    ],
  },
  {
    id: 'supplemental',
    title: 'Supplemental (these do not change the score)',
    metrics: [
  def('S', 'Safety', 'Safety impact of exploitation.', `${NOT_DEFINED},N=Negligible,P=Present`),
  def('AU', 'Automatable', 'Whether the attack can be automated across targets.', `${NOT_DEFINED},N=No,Y=Yes`),
  def('R', 'Recovery', 'Whether the system recovers by itself.', `${NOT_DEFINED},A=Automatic,U=User,I=Irrecoverable`),
  def('V', 'Value density', 'How much the attacker gains per system.', `${NOT_DEFINED},D=Diffuse,C=Concentrated`),
  def('RE', 'Vulnerability response effort', 'Effort needed to respond.', `${NOT_DEFINED},L=Low,M=Moderate,H=High`),
  def('U', 'Provider urgency', 'Urgency rating given by the supplier.', `${NOT_DEFINED},Clear=Clear,Green=Green,Amber=Amber,Red=Red`),
    ],
  },
];

export const V4_BASE_KEYS = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'] as const;
/** Canonical order of every metric in a vector string (FIRST specification). */
export const V4_ORDER = V4_GROUPS.flatMap((g) => g.metrics.map((d) => d.key));

export const V4_DEFAULT: V4Metrics = { AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'N', VC: 'H', VI: 'H', VA: 'H', SC: 'N', SI: 'N', SA: 'N' };

const ALLOWED: Record<string, string[]> = Object.fromEntries(V4_GROUPS.flatMap((g) => g.metrics).map((d) => [d.key, d.options.map((o) => o.value)]));

const LEVELS: Record<string, Record<string, number>> = {
  AV: { N: 0.0, A: 0.1, L: 0.2, P: 0.3 },
  PR: { N: 0.0, L: 0.1, H: 0.2 },
  UI: { N: 0.0, P: 0.1, A: 0.2 },
  AC: { L: 0.0, H: 0.1 },
  AT: { N: 0.0, P: 0.1 },
  VC: { H: 0.0, L: 0.1, N: 0.2 },
  VI: { H: 0.0, L: 0.1, N: 0.2 },
  VA: { H: 0.0, L: 0.1, N: 0.2 },
  SC: { H: 0.1, L: 0.2, N: 0.3 },
  SI: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  SA: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  CR: { H: 0.0, M: 0.1, L: 0.2 },
  IR: { H: 0.0, M: 0.1, L: 0.2 },
  AR: { H: 0.0, M: 0.1, L: 0.2 },
};

const MAX_COMPOSED = {
  eq1: { 0: ['AV:N/PR:N/UI:N/'], 1: ['AV:A/PR:N/UI:N/', 'AV:N/PR:L/UI:N/', 'AV:N/PR:N/UI:P/'], 2: ['AV:P/PR:N/UI:N/', 'AV:A/PR:L/UI:P/'] },
  eq2: { 0: ['AC:L/AT:N/'], 1: ['AC:H/AT:N/', 'AC:L/AT:P/'] },
  eq3: {
    0: { 0: ['VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/'], 1: ['VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/', 'VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/'] },
    1: {
      0: ['VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/', 'VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/'],
      1: ['VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/', 'VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/', 'VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/', 'VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/', 'VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/'],
    },
    2: { 1: ['VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/'] },
  },
  eq4: { 0: ['SC:H/SI:S/SA:S/'], 1: ['SC:H/SI:H/SA:H/'], 2: ['SC:L/SI:L/SA:L/'] },
  eq5: { 0: ['E:A/'], 1: ['E:P/'], 2: ['E:U/'] },
} as const;

/** Maximal severity distances per EQ (the reference tables are "+1": the step of 0.1 is applied below). */
const MAX_SEVERITY = {
  eq1: { 0: 1, 1: 4, 2: 5 },
  eq2: { 0: 1, 1: 2 },
  eq3eq6: { 0: { 0: 7, 1: 6 }, 1: { 0: 8, 1: 8 }, 2: { 1: 10 } },
  eq4: { 0: 6, 1: 5, 2: 4 },
  eq5: { 0: 1, 1: 1, 2: 1 },
} as const;

/** Effective value of a metric: the modified metric when defined, and the documented defaults for E, CR, IR, AR (worst case). */
function m(sel: V4Metrics, metric: string): string {
  const v = sel[metric];
  if (metric === 'E') return v === undefined || v === 'X' ? 'A' : v;
  if (metric === 'CR' || metric === 'IR' || metric === 'AR') return v === undefined || v === 'X' ? 'H' : v;
  const modified = sel['M' + metric];
  if (modified !== undefined && modified !== 'X') return modified;
  return v;
}

export function macroVector(sel: V4Metrics): string {
  const g = (k: string) => m(sel, k);
  let eq1: string;
  if (g('AV') === 'N' && g('PR') === 'N' && g('UI') === 'N') eq1 = '0';
  else if ((g('AV') === 'N' || g('PR') === 'N' || g('UI') === 'N') && g('AV') !== 'P') eq1 = '1';
  else eq1 = '2';

  const eq2 = g('AC') === 'L' && g('AT') === 'N' ? '0' : '1';

  let eq3: string;
  if (g('VC') === 'H' && g('VI') === 'H') eq3 = '0';
  else if (g('VC') === 'H' || g('VI') === 'H' || g('VA') === 'H') eq3 = '1';
  else eq3 = '2';

  let eq4: string;
  if (g('MSI') === 'S' || g('MSA') === 'S') eq4 = '0';
  else if (g('SC') === 'H' || g('SI') === 'H' || g('SA') === 'H') eq4 = '1';
  else eq4 = '2';

  const e = g('E');
  const eq5 = e === 'A' ? '0' : e === 'P' ? '1' : '2';

  const eq6 = (g('CR') === 'H' && g('VC') === 'H') || (g('IR') === 'H' && g('VI') === 'H') || (g('AR') === 'H' && g('VA') === 'H') ? '0' : '1';
  return eq1 + eq2 + eq3 + eq4 + eq5 + eq6;
}

function vectorToMap(composed: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of composed.split('/')) {
    if (!part) continue;
    const [k, v] = part.split(':');
    out[k] = v;
  }
  return out;
}

const lookup = (key: string): number => V4_LOOKUP[key] ?? NaN;

/** The score before rounding (exposed for tests that check rounding behaviour). */
export function rawScoreV4(sel: V4Metrics): number {
  if (['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].every((k) => m(sel, k) === 'N')) return 0;

  const mv = macroVector(sel);
  let value = lookup(mv);
  const [eq1, eq2, eq3, eq4, eq5, eq6] = mv.split('').map(Number);

  const next = (a: number, b: number, c: number, d: number, e: number, f: number) => lookup(`${a}${b}${c}${d}${e}${f}`);
  const scoreEq1Next = next(eq1 + 1, eq2, eq3, eq4, eq5, eq6);
  const scoreEq2Next = next(eq1, eq2 + 1, eq3, eq4, eq5, eq6);
  let scoreEq3Eq6Next: number;
  if (eq3 === 1 && eq6 === 1) scoreEq3Eq6Next = next(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
  else if (eq3 === 0 && eq6 === 1) scoreEq3Eq6Next = next(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
  else if (eq3 === 1 && eq6 === 0) scoreEq3Eq6Next = next(eq1, eq2, eq3, eq4, eq5, eq6 + 1);
  else if (eq3 === 0 && eq6 === 0) {
    const left = next(eq1, eq2, eq3, eq4, eq5, eq6 + 1);
    const right = next(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
    scoreEq3Eq6Next = left > right ? left : right; // two possible paths: take the higher score (as the reference does)
  } else scoreEq3Eq6Next = next(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1); // 21 -> 32 does not exist: NaN
  const scoreEq4Next = next(eq1, eq2, eq3, eq4 + 1, eq5, eq6);
  const scoreEq5Next = next(eq1, eq2, eq3, eq4, eq5 + 1, eq6);

  const maxes1 = MAX_COMPOSED.eq1[eq1 as 0 | 1 | 2];
  const maxes2 = MAX_COMPOSED.eq2[eq2 as 0 | 1];
  const maxes36 = (MAX_COMPOSED.eq3 as Record<number, Record<number, readonly string[]>>)[eq3][eq6];
  const maxes4 = MAX_COMPOSED.eq4[eq4 as 0 | 1 | 2];
  const maxes5 = MAX_COMPOSED.eq5[eq5 as 0 | 1 | 2];

  const dist: Record<string, number> = {};
  const levelOf = (k: string, v: string) => LEVELS[k][v];
  const KEYS = ['AV', 'PR', 'UI', 'AC', 'AT', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA', 'CR', 'IR', 'AR'];
  search: for (const a of maxes1) for (const b of maxes2) for (const c of maxes36) for (const d of maxes4) for (const e of maxes5) {
    const maxVec = vectorToMap(a + b + c + d + e);
    for (const k of KEYS) dist[k] = levelOf(k, m(sel, k)) - levelOf(k, maxVec[k]);
    // a highest-severity vector that is not below the vector being scored is the right reference
    if (KEYS.every((k) => dist[k] >= 0)) break search;
  }

  const curEq1 = dist['AV'] + dist['PR'] + dist['UI'];
  const curEq2 = dist['AC'] + dist['AT'];
  const curEq3Eq6 = dist['VC'] + dist['VI'] + dist['VA'] + dist['CR'] + dist['IR'] + dist['AR'];
  const curEq4 = dist['SC'] + dist['SI'] + dist['SA'];

  const step = 0.1;
  const availEq1 = value - scoreEq1Next;
  const availEq2 = value - scoreEq2Next;
  const availEq3Eq6 = value - scoreEq3Eq6Next;
  const availEq4 = value - scoreEq4Next;
  const availEq5 = value - scoreEq5Next;

  const maxSevEq1 = MAX_SEVERITY.eq1[eq1 as 0 | 1 | 2] * step;
  const maxSevEq2 = MAX_SEVERITY.eq2[eq2 as 0 | 1] * step;
  const maxSevEq3Eq6 = (MAX_SEVERITY.eq3eq6 as Record<number, Record<number, number>>)[eq3][eq6] * step;
  const maxSevEq4 = MAX_SEVERITY.eq4[eq4 as 0 | 1 | 2] * step;

  let n = 0;
  let n1 = 0, n2 = 0, n36 = 0, n4 = 0, n5 = 0;
  if (!isNaN(availEq1)) { n++; n1 = availEq1 * (curEq1 / maxSevEq1); }
  if (!isNaN(availEq2)) { n++; n2 = availEq2 * (curEq2 / maxSevEq2); }
  if (!isNaN(availEq3Eq6)) { n++; n36 = availEq3Eq6 * (curEq3Eq6 / maxSevEq3Eq6); }
  if (!isNaN(availEq4)) { n++; n4 = availEq4 * (curEq4 / maxSevEq4); }
  if (!isNaN(availEq5)) { n++; n5 = availEq5 * 0; } // the EQ5 percentage is always 0 in the specification

  const mean = n === 0 ? 0 : (n1 + n2 + n36 + n4 + n5) / n;
  value -= mean;
  if (value < 0) value = 0;
  if (value > 10) value = 10;
  return value;
}

/**
 * Round to one decimal, halves up. The reference JavaScript uses Math.round(x * 10) / 10 directly, but the unrounded
 * score is often mathematically an exact x.x5 that floating-point arithmetic stores just below it (5.6499999999999995),
 * so it rounds down. NVD rounds those up. Adding 1e-9 first reproduces NVD's published score for all 55,511 CVSS 4.0
 * vectors in the NVD data of 2026-12-17; the plain reference rounding disagrees on 28 of them (always by 0.1).
 */
export function roundV4(x: number): number {
  return Math.round((x + 1e-9) * 10) / 10;
}

export function scoreV4(sel: V4Metrics): number {
  return roundV4(rawScoreV4(sel));
}

export function severityV4(score: number): Severity {
  return severityOf(score);
}

/** FIRST nomenclature: CVSS-B (base only), CVSS-BT (threat), CVSS-BE (environmental), CVSS-BTE (both). */
export function nomenclatureV4(sel: V4Metrics): 'CVSS-B' | 'CVSS-BT' | 'CVSS-BE' | 'CVSS-BTE' {
  const threat = sel['E'] !== undefined && sel['E'] !== 'X';
  const env = ['CR', 'IR', 'AR', 'MAV', 'MAC', 'MAT', 'MPR', 'MUI', 'MVC', 'MVI', 'MVA', 'MSC', 'MSI', 'MSA'].some((k) => sel[k] !== undefined && sel[k] !== 'X');
  return threat && env ? 'CVSS-BTE' : threat ? 'CVSS-BT' : env ? 'CVSS-BE' : 'CVSS-B';
}

/** Vector string: base metrics always, other metrics only when set to something other than Not defined, in canonical order. */
export function formatV4(sel: V4Metrics): string {
  const parts = V4_ORDER.filter((k) => (V4_BASE_KEYS as readonly string[]).includes(k) || (sel[k] !== undefined && sel[k] !== 'X')).map((k) => `${k}:${sel[k]}`);
  return 'CVSS:4.0/' + parts.join('/');
}

/** Parse a CVSS v4.0 vector. Metrics may come in any order; unknown metrics, bad values, duplicates and missing base metrics are errors. */
export function parseV4(vector: string): ParseResult<V4Metrics> {
  const text = vector.trim();
  if (text.length > 400) return { ok: false, error: tr('The vector is too long.') };
  const parts = text.split('/');
  if (parts[0] !== 'CVSS:4.0') return { ok: false, error: tr('A CVSS 4.0 vector starts with CVSS:4.0/.') };
  const found: V4Metrics = {};
  for (const part of parts.slice(1)) {
    const kv = /^([A-Za-z]+):([A-Za-z]+)$/.exec(part);
    if (!kv) return { ok: false, error: tr('"{0}" is not a metric:value pair.', [part.slice(0, 20)]) };
    const [, key, value] = kv;
    if (!(key in ALLOWED)) return { ok: false, error: tr('"{0}" is not a CVSS 4.0 metric.', [key]) };
    if (key in found) return { ok: false, error: tr('Metric "{0}" appears twice.', [key]) };
    if (!ALLOWED[key].includes(value)) return { ok: false, error: tr('"{0}" is not a valid value for {1}.', [value, key]) };
    found[key] = value;
  }
  const missing = V4_BASE_KEYS.filter((k) => !(k in found));
  if (missing.length) return { ok: false, error: missing.length > 1 ? tr('Missing base metrics: {0}.', [missing.join(', ')]) : tr('Missing base metric: {0}.', [missing.join(', ')]) };
  return { ok: true, value: found };
}
