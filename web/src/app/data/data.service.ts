import { Injectable, signal } from '@angular/core';
import { EpssShard, KevItem, KevRow, Manifest } from './models';

export type LoadState = { status: 'idle' | 'loading' | 'ready' } | { status: 'error'; message: string };

const BASE = 'data/v1/';

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(new URL(BASE + path, document.baseURI).toString());
  if (!res.ok) {
    throw new Error(`${path}: HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

@Injectable({ providedIn: 'root' })
export class DataService {
  readonly state = signal<LoadState>({ status: 'idle' });
  readonly manifest = signal<Manifest | null>(null);
  readonly rows = signal<KevRow[]>([]);

  async load(): Promise<void> {
    if (this.state().status === 'loading' || this.state().status === 'ready') {
      return;
    }
    this.state.set({ status: 'loading' });
    try {
      const manifest = await getJson<Manifest>('manifest.json');
      if (manifest.schema !== 1) {
        throw new Error(`unsupported data schema ${manifest.schema}`);
      }
      const kev = await getJson<{ items: Record<string, KevItem> }>('kev.json');
      const ids = Object.keys(kev.items);
      // Only the EPSS year shards that contain a KEV entry are needed.
      const years = [...new Set(ids.map((id) => Number(id.split('-')[1])))].filter((y) => manifest.epss_years.includes(y));
      const shards = await Promise.all(years.map((y) => getJson<EpssShard>(`epss/${y}.json`)));
      const epss: EpssShard = Object.assign({}, ...shards);
      const rows: KevRow[] = ids.map((cve) => {
        const item = kev.items[cve];
        const score = epss[cve];
        return {
          ...item,
          cve,
          epss: score ? score[0] : null,
          percentile: score ? score[1] : null,
          epssSort: score ? score[0] : -1,
          ransomwareKnown: item.ransomware === 'known',
        };
      });
      this.manifest.set(manifest);
      this.rows.set(rows);
      this.state.set({ status: 'ready' });
    } catch (err) {
      this.state.set({ status: 'error', message: err instanceof Error ? err.message : String(err) });
    }
  }
}
