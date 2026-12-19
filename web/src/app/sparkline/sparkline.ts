import { Component, computed, input } from '@angular/core';
import { TPipe } from '../i18n/t.pipe';

/** Builds the polyline points for a series (nulls are skipped), scaled to 0..1 in y. Returns [] with fewer than two real values. Pure. */
export function sparkPoints(values: (number | null)[], w: number, h: number, pad = 2): string[] {
  const real = values.map((v, i) => (v === null ? null : { v, i })).filter((x): x is { v: number; i: number } => x !== null);
  if (real.length < 2) return [];
  const max = Math.max(...real.map((x) => x.v), 0.0001);
  const n = Math.max(1, values.length - 1);
  return real.map((x) => `${(pad + (x.i / n) * (w - 2 * pad)).toFixed(1)},${(h - pad - (x.v / max) * (h - 2 * pad)).toFixed(1)}`);
}

/** A tiny trend line. `values` are oldest first; the last one is today's. The label for screen readers states the first and last value. */
@Component({
  selector: 'app-sparkline',
  imports: [TPipe],
  template: `
    @if (points().length) {
      <svg class="ve-sp" [attr.viewBox]="'0 0 ' + w + ' ' + h" role="img" [attr.aria-label]="'{0} 30 days ago, {1} now' | t: [(first()), (last())]">
        <polyline [attr.points]="points().join(' ')" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round" />
        <circle [attr.cx]="end()[0]" [attr.cy]="end()[1]" r="1.8" fill="currentColor" />
      </svg>
    }
  `,
  styles: `
    :host { display: inline-block; vertical-align: middle; }
    .ve-sp { width: 3.2rem; height: 1rem; color: var(--ve-accent); }
  `,
})
export class Sparkline {
  readonly values = input.required<(number | null)[]>();
  protected readonly w = 64;
  protected readonly h = 20;
  protected readonly points = computed(() => sparkPoints(this.values(), this.w, this.h));
  protected readonly end = computed(() => (this.points().at(-1) ?? '0,0').split(',').map(Number));
  private pct(v: number | null | undefined): string {
    return v === null || v === undefined ? '?' : `${(v * 100).toFixed(v < 0.01 && v > 0 ? 2 : 1)}%`;
  }
  protected readonly first = computed(() => this.pct(this.values().find((v) => v !== null)));
  protected readonly last = computed(() => this.pct(this.values().at(-1)));
}
