import { Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { TPipe } from '../i18n/t.pipe';
import { TreeItem, treemap } from './treemap';

export interface AreaSeries {
  name: string;
  values: number[];
}

/** Two series over time: the first as a filled area, the second as a line on top. A table of every value sits under the picture. */
@Component({
  selector: 'app-area-chart',
  imports: [TPipe],
  template: `
    <svg class="ve-ac" viewBox="0 0 600 190" role="img" [attr.aria-label]="label()">
      <line x1="40" y1="160" x2="590" y2="160" class="ve-ac-axis" />
      <text x="36" y="164" text-anchor="end" class="ve-ac-t">0</text>
      <text x="36" y="22" text-anchor="end" class="ve-ac-t">{{ max() }}</text>
      <path [attr.d]="areaPath()" class="ve-ac-area" />
      <path [attr.d]="linePath(0)" class="ve-ac-line" />
      @if (series().length > 1) { <path [attr.d]="linePath(1)" class="ve-ac-line2" /> }
      <text x="40" y="180" class="ve-ac-t">{{ labels()[0] }}</text>
      <text x="590" y="180" text-anchor="end" class="ve-ac-t">{{ labels().at(-1) }}</text>
    </svg>
    <p class="ve-ac-legend">
      <span class="ve-ac-k ve-ac-k1"></span>{{ series()[0].name }}
      @if (series().length > 1) { <span class="ve-ac-k ve-ac-k2"></span>{{ series()[1].name }} }
    </p>
    <details class="ve-ac-d">
      <summary>{{ 'Table of values' | t }}<span class="ve-sr-only">: {{ label() }}</span></summary>
      <table class="table table-compact">
        <thead><tr><th scope="col">{{ 'Month' | t }}</th>@for (s of series(); track s.name) { <th scope="col">{{ s.name }}</th> }</tr></thead>
        <tbody>@for (l of labels(); track l; let i = $index) { <tr><td>{{ l }}</td>@for (s of series(); track s.name) { <td>{{ s.values[i] }}</td> }</tr> }</tbody>
      </table>
    </details>
  `,
  styles: `
    :host { display: block; }
    .ve-ac { width: 100%; height: auto; max-width: 42rem; }
    .ve-ac-axis { stroke: var(--cds-alias-object-border-color); stroke-width: 1; }
    .ve-ac-t { font-size: 9px; fill: var(--ve-text-muted); }
    .ve-ac-area { fill: var(--ve-accent-fill); opacity: 0.28; }
    .ve-ac-line { fill: none; stroke: var(--ve-accent); stroke-width: 2; }
    .ve-ac-line2 { fill: none; stroke: var(--ve-text-muted); stroke-width: 2; stroke-dasharray: 5 3; }
    .ve-ac-legend { font-size: 0.8rem; color: var(--ve-text-muted); }
    .ve-ac-k { display: inline-block; width: 1.4rem; height: 0; border-top: 3px solid var(--ve-accent); margin: 0 0.4rem 0.2rem 0.8rem; }
    .ve-ac-k2 { border-top: 3px dashed var(--ve-text-muted); }
    .ve-ac-k1 { margin-inline-start: 0; }
    summary { cursor: pointer; font-size: 0.8rem; }
  `,
})
export class AreaChart {
  readonly labels = input.required<string[]>();
  readonly series = input.required<AreaSeries[]>();
  readonly label = input('');
  protected readonly max = computed(() => Math.max(1, ...this.series().flatMap((s) => s.values)));
  private x(i: number): number {
    const n = Math.max(1, this.labels().length - 1);
    return 40 + (i / n) * 550;
  }
  private y(v: number): number {
    return 160 - (v / this.max()) * 138;
  }
  protected linePath(k: number): string {
    return (this.series()[k]?.values ?? []).map((v, i) => `${i ? 'L' : 'M'}${this.x(i).toFixed(1)},${this.y(v).toFixed(1)}`).join(' ');
  }
  protected areaPath(): string {
    const v = this.series()[0]?.values ?? [];
    if (!v.length) return '';
    return `${this.linePath(0)} L${this.x(v.length - 1).toFixed(1)},160 L${this.x(0).toFixed(1)},160 Z`;
  }
}

/** A treemap of named items. The picture is for pointer users (tiles link to their pages); screen-reader and keyboard users get the same links in the list under it, because tile names are often clipped to fit. */
@Component({
  selector: 'app-treemap',
  imports: [RouterLink, TPipe],
  template: `
    <svg class="ve-tm" viewBox="0 0 600 260" aria-hidden="true">
      @for (r of rects(); track r.id) {
        <a [routerLink]="link()(r.id)" tabindex="-1">
          <rect [attr.x]="r.x" [attr.y]="r.y" [attr.width]="r.w" [attr.height]="r.h" class="ve-tm-r" [style.opacity]="0.35 + 0.65 * (r.value / top())" />
          @if (r.w > 52 && r.h > 22) { <text [attr.x]="r.x + 5" [attr.y]="r.y + 14" class="ve-tm-t">{{ clip(r.label, r.w) }}</text><text [attr.x]="r.x + 5" [attr.y]="r.y + 27" class="ve-tm-v">{{ r.value }}</text> }
        </a>
      }
    </svg>
    <details>
      <summary>{{ 'Table of values' | t }}<span class="ve-sr-only">: {{ label() }}</span></summary>
      <ul class="ve-tm-l">@for (r of rects(); track r.id) { <li><a [routerLink]="link()(r.id)">{{ r.label }}</a> {{ r.value }}</li> }</ul>
    </details>
  `,
  styles: `
    :host { display: block; }
    .ve-tm { width: 100%; height: auto; max-width: 42rem; }
    .ve-tm-r { fill: var(--ve-accent-fill); stroke: var(--cds-alias-object-app-background); stroke-width: 2; }
    .ve-tm-t { font-size: 10px; font-weight: 600; fill: var(--ve-on-accent); pointer-events: none; }
    .ve-tm-v { font-size: 9px; fill: var(--ve-on-accent); pointer-events: none; }
    a:focus-visible .ve-tm-r { stroke: var(--ve-text-muted); stroke-width: 3; }
    summary { cursor: pointer; font-size: 0.8rem; }
    .ve-tm-l { columns: 2 14rem; margin: 0.25rem 0; padding-inline-start: 1.2rem; font-size: 0.8rem; }
  `,
})
export class Treemap {
  readonly items = input.required<TreeItem[]>();
  readonly label = input('');
  /** where a tile leads, from its id */
  readonly link = input.required<(id: string) => string[]>();
  protected readonly rects = computed(() => treemap(this.items(), 600, 260));
  protected readonly top = computed(() => Math.max(1, ...this.items().map((i) => i.value)));
  protected clip(s: string, w: number): string {
    const max = Math.max(3, Math.floor((w - 8) / 5.6));
    return s.length > max ? s.slice(0, max - 1) + '…' : s;
  }
}
