import { MetricGroup, ParseResult, Severity, severityOf } from './common';
import { tr } from '../i18n/tr';

/** CVSS v3.1 and v3.0 base score (FIRST specification, https://www.first.org/cvss/v3.1/specification-document). */
export type V3Version = '3.1' | '3.0';
export type V3Metrics = Record<'AV' | 'AC' | 'PR' | 'UI' | 'S' | 'C' | 'I' | 'A', string>;

export const V3_GROUPS: MetricGroup[] = [
  {
    id: 'exploitability',
    title: 'Exploitability',
    metrics: [
      { key: 'AV', name: 'Attack vector', help: 'How close the attacker must be.', options: [{ value: 'N', label: 'Network' }, { value: 'A', label: 'Adjacent' }, { value: 'L', label: 'Local' }, { value: 'P', label: 'Physical' }] },
      { key: 'AC', name: 'Attack complexity', help: 'Conditions beyond the attacker\'s control.', options: [{ value: 'L', label: 'Low' }, { value: 'H', label: 'High' }] },
      { key: 'PR', name: 'Privileges required', help: 'Access level needed before the attack.', options: [{ value: 'N', label: 'None' }, { value: 'L', label: 'Low' }, { value: 'H', label: 'High' }] },
      { key: 'UI', name: 'User interaction', help: 'Whether another person must take part.', options: [{ value: 'N', label: 'None' }, { value: 'R', label: 'Required' }] },
    ],
  },
  {
    id: 'scope',
    title: 'Scope',
    metrics: [{ key: 'S', name: 'Scope', help: 'Whether the impact reaches beyond the vulnerable component.', options: [{ value: 'U', label: 'Unchanged' }, { value: 'C', label: 'Changed' }] }],
  },
  {
    id: 'impact',
    title: 'Impact',
    metrics: [
      { key: 'C', name: 'Confidentiality', help: 'Loss of secrecy of data.', options: [{ value: 'H', label: 'High' }, { value: 'L', label: 'Low' }, { value: 'N', label: 'None' }] },
      { key: 'I', name: 'Integrity', help: 'Loss of trustworthiness of data.', options: [{ value: 'H', label: 'High' }, { value: 'L', label: 'Low' }, { value: 'N', label: 'None' }] },
      { key: 'A', name: 'Availability', help: 'Loss of access to the component or data.', options: [{ value: 'H', label: 'High' }, { value: 'L', label: 'Low' }, { value: 'N', label: 'None' }] },
    ],
  },
];

export const V3_KEYS = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'] as const;

export const V3_DEFAULT: V3Metrics = { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' };

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as Record<string, Record<string, number>>;

function prWeight(pr: string, scopeChanged: boolean): number {
  if (pr === 'N') return 0.85;
  if (pr === 'L') return scopeChanged ? 0.68 : 0.62;
  return scopeChanged ? 0.5 : 0.27;
}

/** v3.1 round-up: the smallest number, to one decimal, that is >= x, immune to floating-point noise (spec appendix A). */
export function roundUp31(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

/** v3.0 round-up: plain ceiling to one decimal. */
export function roundUp30(x: number): number {
  return Math.ceil(x * 10) / 10;
}

export function scoreV3(m: V3Metrics, version: V3Version = '3.1'): number {
  const up = version === '3.1' ? roundUp31 : roundUp30;
  const changed = m.S === 'C';
  const iss = 1 - (1 - W['CIA'][m.C]) * (1 - W['CIA'][m.I]) * (1 - W['CIA'][m.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const expl = 8.22 * W['AV'][m.AV] * W['AC'][m.AC] * prWeight(m.PR, changed) * W['UI'][m.UI];
  if (impact <= 0) return 0;
  return changed ? up(Math.min(1.08 * (impact + expl), 10)) : up(Math.min(impact + expl, 10));
}

export function severityV3(score: number): Severity {
  return severityOf(score);
}

export function formatV3(m: V3Metrics, version: V3Version = '3.1'): string {
  return `CVSS:${version}/` + V3_KEYS.map((k) => `${k}:${m[k]}`).join('/');
}

const ALLOWED: Record<string, string[]> = Object.fromEntries(V3_GROUPS.flatMap((g) => g.metrics).map((d) => [d.key, d.options.map((o) => o.value)]));

/** Parse a CVSS v3.0/v3.1 base vector. Strict: all eight metrics exactly once, known values only (temporal/environmental parts are rejected, not ignored). */
export function parseV3(vector: string): ParseResult<{ version: V3Version; metrics: V3Metrics }> {
  const text = vector.trim();
  if (text.length > 200) return { ok: false, error: tr('The vector is too long.') };
  const parts = text.split('/');
  const head = /^CVSS:(3\.[01])$/.exec(parts[0] ?? '');
  if (!head) return { ok: false, error: tr('A CVSS 3 vector starts with CVSS:3.1/ or CVSS:3.0/.') };
  const found: Record<string, string> = {};
  for (const part of parts.slice(1)) {
    const kv = /^([A-Za-z]+):([A-Za-z]+)$/.exec(part);
    if (!kv) return { ok: false, error: tr('"{0}" is not a metric:value pair.', [part.slice(0, 20)]) };
    const [, key, value] = kv;
    if (!(key in ALLOWED)) return { ok: false, error: tr('Metric "{0}" is not a CVSS 3 base metric. Temporal and environmental metrics are not supported here.', [key]) };
    if (key in found) return { ok: false, error: tr('Metric "{0}" appears twice.', [key]) };
    if (!ALLOWED[key].includes(value)) return { ok: false, error: tr('"{0}" is not a valid value for {1}.', [value, key]) };
    found[key] = value;
  }
  const missing = V3_KEYS.filter((k) => !(k in found));
  if (missing.length) return { ok: false, error: missing.length > 1 ? tr('Missing base metrics: {0}.', [missing.join(', ')]) : tr('Missing base metric: {0}.', [missing.join(', ')]) };
  return { ok: true, value: { version: head[1] as V3Version, metrics: found as V3Metrics } };
}
