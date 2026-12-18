import { Injectable, computed, signal } from '@angular/core';
import { EstimateIndex, EstimateShard, FreshIndex, FreshShard, InferredIndex, InferredShard } from './models';
import { RecentRow, toRecentRow } from '../recent/recent-model';

export type FreshState = { status: 'idle' | 'loading' | 'ready' | 'unavailable' } | { status: 'error'; message: string };

const BASE = 'data/v1/';
/** Days loaded on first view; older days load on request. */
export const INITIAL_DAYS = 3;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;

async function getJson<T>(path: string): Promise<{ status: number; body: T | null }> {
  const res = await fetch(new URL(BASE + path, document.baseURI).toString());
  if (res.status === 404) return { status: 404, body: null };
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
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
  /** model card and notice of the estimates, when the data set has any */
  readonly estimateInfo = signal<EstimateIndex | null>(null);
  private estimateDays = new Set<string>();
  readonly inferredInfo = signal<InferredIndex | null>(null);
  private inferredDays = new Set<string>();

  find(cve: string): RecentRow | undefined {
    return this.rows().find((r) => r.cve === cve);
  }

  private async loadDay(date: string): Promise<void> {
    if (!DAY_RE.test(date)) return; // never build a URL from an unvalidated value
    const { body } = await getJson<FreshShard>(`fresh/${date}.json`);
    if (!body) return;
    let est: EstimateShard = {};
    // Estimates are optional: a data set without them still works, and so does a failed estimate fetch.
    if (this.estimateDays.has(date)) {
      try {
        est = (await getJson<EstimateShard>(`estimates/${date}.json`)).body ?? {};
      } catch (err) {
        console.warn('Estimates unavailable for', date, err);
      }
    }
    let inf: InferredShard = {};
    if (this.inferredDays.has(date)) {
      try {
        inf = (await getJson<InferredShard>(`inferred/${date}.json`)).body ?? {};
      } catch (err) {
        console.warn('Inferred data unavailable for', date, err);
      }
    }
    this.shards.update((s) => ({ ...s, [date]: Object.entries(body).map(([cve, rec]) => toRecentRow(cve, rec, est[cve] ?? null, inf[cve] ?? null)) }));
  }

  /** Just the per-day counts (a few kB), for summaries on other pages. Does not load any day and leaves `state` alone. */
  async loadIndex(): Promise<void> {
    if (this.index().length) return;
    try {
      const { body } = await getJson<FreshIndex>('fresh/index.json');
      if (body) this.index.set(body.days);
    } catch (err) {
      console.warn('Recent-CVE index unavailable:', err);
    }
  }

  /** The model cards and notices of the estimates and inferred data (small files), without loading any day. */
  async loadInfo(): Promise<void> {
    for (const [file, set] of [['estimates/index.json', (b: unknown) => this.estimateInfo.set(b as EstimateIndex)], ['inferred/index.json', (b: unknown) => this.inferredInfo.set(b as InferredIndex)]] as const) {
      try {
        const { body } = await getJson<unknown>(file);
        if (body) set(body);
      } catch (err) {
        console.warn(`${file} unavailable:`, err);
      }
    }
  }

  async load(): Promise<void> {
    if (this.state().status !== 'idle') return;
    this.state.set({ status: 'loading' });
    try {
      const { body } = await getJson<FreshIndex>('fresh/index.json');
      if (!body) {
        // A data set built without --fresh-days has no recent-CVE files: not an error.
        this.state.set({ status: 'unavailable' });
        return;
      }
      try {
        const est = (await getJson<EstimateIndex>('estimates/index.json')).body;
        if (est) {
          this.estimateInfo.set(est);
          this.estimateDays = new Set(est.days.map((d) => d.date));
        }
      } catch (err) {
        console.warn('Estimates unavailable:', err);
      }
      try {
        const inf = (await getJson<InferredIndex>('inferred/index.json')).body;
        if (inf) {
          this.inferredInfo.set(inf);
          this.inferredDays = new Set(inf.days.map((d) => d.date));
        }
      } catch (err) {
        console.warn('Inferred data unavailable:', err);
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
