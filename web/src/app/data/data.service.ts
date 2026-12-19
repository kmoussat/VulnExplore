import { Injectable, signal } from '@angular/core';
import { joinRows, neededYears } from './join';
import { EpssShard, EpssTrend, KevItem, KevRow, Manifest, NvdShard, SignalShard } from './models';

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

  find(cve: string): KevRow | undefined {
    return this.rows().find((r) => r.cve === cve);
  }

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
      // Only the year shards that contain a KEV entry are needed.
      const years = neededYears(ids, manifest);
      const epss: EpssShard = Object.assign({}, ...(await Promise.all(years.epss.map((y) => getJson<EpssShard>(`epss/${y}.json`)))));
      // NVD enrichment is optional: the table still works if it is missing from the data set.
      let nvd: NvdShard = {};
      try {
        nvd = Object.assign({}, ...(await Promise.all(years.nvd.map((y) => getJson<NvdShard>(`nvd/${y}.json`)))));
      } catch (err) {
        console.warn('NVD enrichment unavailable, showing KEV and EPSS only:', err);
      }
      // Exploit signals are optional too.
      let signals: SignalShard = {};
      if (manifest.sources.signals) {
        try {
          signals = (await getJson<{ items: SignalShard }>('signals.json')).items;
        } catch (err) {
          console.warn('Exploit signals unavailable:', err);
        }
      }
      let trend: EpssTrend | null = null;
      if (manifest.sources.trend) {
        try {
          trend = await getJson<EpssTrend>('epss_trend.json');
        } catch (err) {
          console.warn('EPSS trend unavailable:', err);
        }
      }
      const rows = joinRows(kev.items, epss, nvd, signals, trend);
      this.manifest.set(manifest);
      this.rows.set(rows);
      this.state.set({ status: 'ready' });
    } catch (err) {
      this.state.set({ status: 'error', message: err instanceof Error ? err.message : String(err) });
    }
  }
}
