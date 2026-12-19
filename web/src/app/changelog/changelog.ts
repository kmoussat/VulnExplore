import { Component, OnInit, signal } from '@angular/core';
import { TPipe } from '../i18n/t.pipe';

export interface ChangelogDay {
  date: string;
  items: string[];
}

/** Validates the file defensively: a page must not break (or render markup) because the changelog is odd. */
export function cleanChangelog(doc: unknown): ChangelogDay[] {
  const days = (doc as { days?: unknown })?.days;
  if (!Array.isArray(days)) return [];
  return days
    .filter((d): d is ChangelogDay => !!d && typeof d.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d.date) && Array.isArray(d.items))
    .map((d) => ({ date: d.date, items: d.items.filter((i: unknown): i is string => typeof i === 'string').map((i: string) => i.slice(0, 400)) }))
    .slice(0, 200);
}

@Component({
  selector: 'app-changelog',
  imports: [TPipe],
  templateUrl: './changelog.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Changelog implements OnInit {
  protected readonly days = signal<ChangelogDay[] | null>(null);

  async ngOnInit(): Promise<void> {
    try {
      const res = await fetch(new URL('changelog.json', document.baseURI).toString());
      this.days.set(res.ok ? cleanChangelog(await res.json()) : []);
    } catch {
      this.days.set([]);
    }
  }
}
