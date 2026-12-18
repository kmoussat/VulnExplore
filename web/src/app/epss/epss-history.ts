import { Component, computed, input, signal } from '@angular/core';
import { TPipe } from '../i18n/t.pipe';

export interface EpssPoint {
  date: string;
  epss: number;
}

const API = 'https://api.first.org/data/v1/epss';

/** Reads FIRST's time-series answer defensively: anything unexpected yields no points, never an exception. Newest first in, oldest first out. */
export function parseEpssSeries(doc: unknown, cve: string): EpssPoint[] {
  const row = (doc as { data?: unknown })?.data;
  if (!Array.isArray(row)) return [];
  const rec = row.find((r) => r && typeof r === 'object' && (r as { cve?: unknown }).cve === cve) as { epss?: unknown; date?: unknown; 'time-series'?: unknown } | undefined;
  if (!rec) return [];
  const series = Array.isArray(rec['time-series']) ? (rec['time-series'] as unknown[]) : [];
  const all = [...series, { epss: rec.epss, date: rec.date }];
  const out: EpssPoint[] = [];
  for (const p of all) {
    const q = p as { epss?: unknown; date?: unknown };
    const v = Number(q.epss);
    if (typeof q.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(q.date) && Number.isFinite(v) && v >= 0 && v <= 1) out.push({ date: q.date, epss: v });
  }
  const seen = new Map(out.map((p) => [p.date, p]));
  return [...seen.values()].sort((a, b) => a.date.localeCompare(b.date)).slice(-60);
}

/**
 * Daily EPSS score of one CVE for the last weeks. It asks FIRST's public API from the visitor's browser, so it only runs when the
 * visitor clicks: FIRST then sees which CVE is being looked at, which the rest of the site never reveals.
 */
@Component({
  selector: 'app-epss-history',
  imports: [TPipe],
  templateUrl: './epss-history.html',
  styleUrl: './epss-history.scss',
})
export class EpssHistory {
  readonly cve = input.required<string>();
  protected readonly state = signal<'idle' | 'loading' | 'ready' | 'empty' | 'error'>('idle');
  protected readonly points = signal<EpssPoint[]>([]);

  protected readonly path = computed(() => {
    const p = this.points();
    if (p.length < 2) return '';
    const max = Math.max(...p.map((x) => x.epss), 0.001);
    return p.map((x, i) => `${i ? 'L' : 'M'}${((i / (p.length - 1)) * 300).toFixed(1)},${(58 - (x.epss / max) * 52).toFixed(1)}`).join(' ');
  });
  protected readonly first = computed(() => this.points()[0]);
  protected readonly last = computed(() => this.points().at(-1));
  protected readonly peak = computed(() => Math.max(0, ...this.points().map((x) => x.epss)));

  protected async load(): Promise<void> {
    this.state.set('loading');
    try {
      const res = await fetch(`${API}?cve=${encodeURIComponent(this.cve())}&scope=time-series`, { credentials: 'omit', referrerPolicy: 'no-referrer' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const pts = parseEpssSeries(await res.json(), this.cve());
      this.points.set(pts);
      this.state.set(pts.length ? 'ready' : 'empty');
    } catch {
      this.state.set('error');
    }
  }

  protected pct(v: number): string {
    return `${(v * 100).toFixed(v < 0.001 && v > 0 ? 2 : 1)}%`;
  }
}
