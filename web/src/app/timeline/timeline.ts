import { Component, computed, input } from '@angular/core';
import { TPipe } from '../i18n/t.pipe';

export interface TimelineEvent {
  /** YYYY-MM-DD */
  date: string;
  /** English source text; translated when shown */
  label: string;
}

const DAY = 86400000;

/** Events in date order, each with its distance in days from the first one. Invalid or missing dates are dropped. Framework-free. */
export function buildTimeline(events: (TimelineEvent | null | undefined)[]): { date: string; label: string; offset: number }[] {
  const ok = events.filter((e): e is TimelineEvent => !!e && /^\d{4}-\d{2}-\d{2}/.test(e.date) && Number.isFinite(Date.parse(e.date.slice(0, 10))));
  const sorted = ok.map((e) => ({ date: e.date.slice(0, 10), label: e.label })).sort((a, b) => a.date.localeCompare(b.date));
  if (!sorted.length) return [];
  const t0 = Date.parse(sorted[0].date);
  return sorted.map((e) => ({ ...e, offset: Math.round((Date.parse(e.date) - t0) / DAY) }));
}

@Component({
  selector: 'app-timeline',
  imports: [TPipe],
  template: `
    @if (items().length > 1) {
      <ol class="ve-tl" [attr.aria-label]="'Timeline' | t">
        @for (e of items(); track $index) {
          <li>
            <span class="ve-tl-dot" aria-hidden="true"></span>
            <span class="ve-tl-date">{{ e.date }}</span>
            <span class="ve-tl-label">{{ e.label | t }}</span>
            @if (e.offset > 0) { <span class="ve-tl-off">{{ '+{0} days' | t: [e.offset] }}</span> }
          </li>
        }
      </ol>
    }
  `,
  styleUrl: './timeline.scss',
})
export class Timeline {
  readonly events = input.required<(TimelineEvent | null | undefined)[]>();
  protected readonly items = computed(() => buildTimeline(this.events()));
}
