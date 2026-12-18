import { Injectable, signal } from '@angular/core';

export interface SavedView {
  name: string;
  page: 'exploited' | 'recent';
  query: Record<string, string>;
}

const KEY = 've-views-v1';
const MAX = 20;
/** Only these query parameters belong in a view (they are what the two tables understand). */
const ALLOWED = new Set(['q', 'vendor', 'ransom', 'likely', 'new', 'due', 'exploit', 'state']);

function load(): SavedView[] {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) ?? '[]');
    return Array.isArray(raw) ? raw.map(clean).filter((v): v is SavedView => v !== null).slice(0, MAX) : [];
  } catch {
    return [];
  }
}

export function clean(v: unknown): SavedView | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as { name?: unknown; page?: unknown; query?: unknown };
  if (typeof o.name !== 'string' || !o.name.trim() || (o.page !== 'exploited' && o.page !== 'recent') || !o.query || typeof o.query !== 'object') return null;
  const query: Record<string, string> = {};
  for (const [k, val] of Object.entries(o.query as Record<string, unknown>)) if (ALLOWED.has(k) && typeof val === 'string') query[k] = val.slice(0, 200);
  return { name: o.name.trim().slice(0, 60), page: o.page, query };
}

/** Named filter combinations, kept in this browser only. */
@Injectable({ providedIn: 'root' })
export class SavedViewsService {
  readonly views = signal<SavedView[]>(load());
  /** set when the visitor applies a view; the table of that page copies the filters from it (a counter makes repeated applies visible) */
  readonly applied = signal<{ page: SavedView['page']; query: Record<string, string>; seq: number } | null>(null);
  private seq = 0;

  apply(v: SavedView): void {
    this.applied.set({ page: v.page, query: { ...v.query }, seq: ++this.seq });
  }

  private persist(): void {
    try {
      localStorage.setItem(KEY, JSON.stringify(this.views()));
    } catch {
      /* storage blocked: views last for this session */
    }
  }

  /** Saves (or replaces, by name and page) a view. Returns false when the name is empty or the limit is reached. */
  save(name: string, page: SavedView['page'], query: Record<string, unknown>): boolean {
    const v = clean({ name, page, query });
    if (!v) return false;
    const rest = this.views().filter((x) => !(x.page === v.page && x.name.toLowerCase() === v.name.toLowerCase()));
    if (rest.length >= MAX) return false;
    this.views.set([...rest, v]);
    this.persist();
    return true;
  }

  remove(v: SavedView): void {
    this.views.set(this.views().filter((x) => x !== v));
    this.persist();
  }
}
