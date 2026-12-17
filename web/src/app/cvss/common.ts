export type Severity = 'none' | 'low' | 'medium' | 'high' | 'critical';

/** CVSS qualitative rating, identical for v3.x and v4.0: 0.0 none, 0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high, 9.0-10.0 critical. */
export function severityOf(score: number): Severity {
  if (score <= 0) return 'none';
  if (score < 4) return 'low';
  if (score < 7) return 'medium';
  if (score < 9) return 'high';
  return 'critical';
}

export interface MetricOption {
  value: string;
  label: string;
}

export interface MetricDef {
  key: string;
  name: string;
  options: MetricOption[];
  /** one line of help shown with the metric */
  help: string;
}

export interface MetricGroup {
  id: string;
  title: string;
  metrics: MetricDef[];
}

export type ParseResult<T> = { ok: true; value: T } | { ok: false; error: string };
