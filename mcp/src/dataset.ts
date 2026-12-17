import { joinRows, neededYears } from '../../web/src/app/data/join';
import { EpssShard, KevItem, KevRow, Manifest, NvdShard } from '../../web/src/app/data/models';
import { ProductIndex, buildIndex } from '../../web/src/app/inventory/match';
import { DataSource } from './source';

export interface Dataset {
  manifest: Manifest;
  rows: KevRow[];
  byCve: Map<string, KevRow>;
  index: ProductIndex;
  loadedAt: number;
  source: string;
}

export async function loadDataset(source: DataSource): Promise<Dataset> {
  const manifest = (await source.read('manifest.json')) as Manifest;
  if (!manifest || manifest.schema !== 1) throw new Error(`unsupported data schema ${String((manifest as { schema?: unknown })?.schema)}`);
  const kev = (await source.read('kev.json')) as { items: Record<string, KevItem> };
  const years = neededYears(Object.keys(kev.items), manifest);
  const epss: EpssShard = Object.assign({}, ...(await Promise.all(years.epss.map((y) => source.read(`epss/${y}.json`) as Promise<EpssShard>))));
  let nvd: NvdShard = {};
  try {
    nvd = Object.assign({}, ...(await Promise.all(years.nvd.map((y) => source.read(`nvd/${y}.json`) as Promise<NvdShard>))));
  } catch (err) {
    process.stderr.write(`vulnexplore-mcp: NVD enrichment unavailable (${(err as Error).message}); serving KEV and EPSS only\n`);
  }
  const rows = joinRows(kev.items, epss, nvd);
  return { manifest, rows, byCve: new Map(rows.map((r) => [r.cve, r])), index: buildIndex(rows), loadedAt: Date.now(), source: source.description };
}

/** Loads once and reloads after `ttlMs` so a long-running assistant session does not keep serving a stale copy. */
export class DatasetCache {
  private current?: Promise<Dataset>;
  private at = 0;
  constructor(private readonly source: DataSource, private readonly ttlMs = 6 * 3600_000) {}
  get(): Promise<Dataset> {
    if (!this.current || Date.now() - this.at > this.ttlMs) {
      this.at = Date.now();
      const p = loadDataset(this.source);
      this.current = p;
      p.catch(() => {
        if (this.current === p) this.current = undefined; // do not cache a failure
      });
    }
    return this.current;
  }
}
