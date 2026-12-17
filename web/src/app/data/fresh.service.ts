import { Injectable, computed, signal } from '@angular/core';
import { FreshIndex, FreshShard } from './models';
import { RecentRow, toRecentRow } from '../recent/recent-model';

export type FreshState = { status: 'idle' | 'loading' | 'ready' | 'unavailable' } | { status: 'error'; message: string };

const BASE = 'data/v1/fresh/';
/** Days loaded on first view; older days load on request. */
export const INITIAL_DAYS = 3;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;

async function getJson<T>(path: string): Promise<{ status: number; body: T | null }> {
  const res = await fetch(new URL(BASE + path, document.baseURI).toString());
  if (res.status === 404) return { status: 404, body: null };
  if (!res.ok) throw new Error(`fresh/${path}: HTTP ${res.status}`);
  return { status: res.status, body: (await res.json()) as T };
}

@Injectable({ providedIn: 'root' })
export class FreshService {
  readonly state = signal<FreshState>({ status: 'idle' });
  readonly index = signal<FreshIndex['days']>([]);
  private readonly shards = signal<Record<string, RecentRow[]>>({});
  readonly loadedDays = computed(() => Object.keys(this.shards()).sort().reverse());
  readonly rows = computed(() => Object.values(this.shards()).flat());
  readonly moreDays = computed(() => this.index().filter((d) => !(d.date in this.shards())).length);
  readonly loadingMore = signal(false);

  find(cve: string): RecentRow | undefined {
    return this.rows().find((r) => r.cve === cve);
  }

  private async loadDay(date: string): Promise<void> {
    if (!DAY_RE.test(date)) return; // never build a URL from an unvalidated value
    const { body } = await getJson<FreshShard>(`${date}.json`);
    if (!body) return;
    this.shards.update((s) => ({ ...s, [date]: Object.entries(body).map(([cve, rec]) => toRecentRow(cve, rec)) }));
  }

  async load(): Promise<void> {
    if (this.state().status !== 'idle') return;
    this.state.set({ status: 'loading' });
    try {
      const { body } = await getJson<FreshIndex>('index.json');
      if (!body) {
        // A data set built without --fresh-days has no recent-CVE files: not an error.
        this.state.set({ status: 'unavailable' });
        return;
      }
      this.index.set(body.days);
      await Promise.all(body.days.slice(0, INITIAL_DAYS).map((d) => this.loadDay(d.date)));
      this.state.set({ status: 'ready' });
    } catch (err) {
      this.state.set({ status: 'error', message: err instanceof Error ? err.message : String(err) });
    }
  }

  /** Load every remaining day of the window (about 1 MB more over the wire). */
  async loadAll(): Promise<void> {
    if (this.loadingMore()) return;
    this.loadingMore.set(true);
    try {
      await Promise.all(this.index().filter((d) => !(d.date in this.shards())).map((d) => this.loadDay(d.date)));
    } catch (err) {
      this.state.set({ status: 'error', message: err instanceof Error ? err.message : String(err) });
    } finally {
      this.loadingMore.set(false);
    }
  }
}
