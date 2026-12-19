import { isSafeUrl } from '../shared/format';
import { EpssShard, EpssTrend, KevItem, KevRow, Manifest, NvdShard, SignalShard } from './models';

/** CVE years whose EPSS/NVD shards contain at least one KEV entry (only these need to be fetched). */
export function neededYears(ids: string[], manifest: Manifest): { epss: number[]; nvd: number[] } {
  const years = [...new Set(ids.map((id) => Number(id.split('-')[1])))];
  return {
    epss: years.filter((y) => manifest.epss_years.includes(y)),
    nvd: years.filter((y) => (manifest.nvd_years ?? []).includes(y)),
  };
}

/** Joins the three published sources into one row per KEV entry. Framework-free: used by the web app and the MCP server. */
export function joinRows(kevItems: Record<string, KevItem>, epss: EpssShard, nvd: NvdShard, signals: SignalShard = {}, trend: EpssTrend | null = null): KevRow[] {
  return Object.keys(kevItems).map((cve) => {
    const item = kevItems[cve];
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
      signals: signals[cve] ?? null,
      exploitCode: !!(signals[cve]?.edb?.length || signals[cve]?.msf?.length),
      trend: trend?.items[cve] && score ? [...trend.items[cve], score[0]] : null,
    };
  });
}
