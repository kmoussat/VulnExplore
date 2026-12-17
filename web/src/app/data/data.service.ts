import { Injectable, signal } from '@angular/core';
import { isSafeUrl } from '../shared/format';
import { EpssShard, KevItem, KevRow, Manifest, NvdShard } from './models';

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
      // Only the EPSS year shards that contain a KEV entry are needed.
      const years = [...new Set(ids.map((id) => Number(id.split('-')[1])))].filter((y) => manifest.epss_years.includes(y));
      const shards = await Promise.all(years.map((y) => getJson<EpssShard>(`epss/${y}.json`)));
      const epss: EpssShard = Object.assign({}, ...shards);
      // NVD enrichment is optional: the table still works if it is missing from the data set.
      const nvdYears = (manifest.nvd_years ?? []).filter((y) => years.includes(y));
      let nvd: NvdShard = {};
      try {
        nvd = Object.assign({}, ...(await Promise.all(nvdYears.map((y) => getJson<NvdShard>(`nvd/${y}.json`)))));
      } catch (err) {
        console.warn('NVD enrichment unavailable, showing KEV and EPSS only:', err);
      }
      const rows: KevRow[] = ids.map((cve) => {
        const item = kev.items[cve];
        const score = epss[cve];
        const rec = nvd[cve] ?? null;
        const best = rec && rec.best !== null ? rec.cvss[rec.best] : null;
        const refs = (rec?.refs ?? []).filter((r) => isSafeUrl(r.u));
        for (const u of item.refs) {
          if (isSafeUrl(u) && !refs.some((r) => r.u === u)) refs.push({ u });
        }
        return {
          ...item,
          cve,
          epss: score ? score[0] : null,
          percentile: score ? score[1] : null,
          epssSort: score ? score[0] : -1,
          ransomwareKnown: item.ransomware === 'known',
          nvd: rec,
          cvssBest: best,
          cvssSort: best ? best.score : -1,
          allCwes: [...new Set([...item.cwes, ...(rec?.cwes ?? [])])],
          allRefs: refs,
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
