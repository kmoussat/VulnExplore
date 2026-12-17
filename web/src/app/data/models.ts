/** Shapes of the static data files published by the pipeline (docs/DATA_LAYOUT.md, schema 1). */
export interface Manifest {
  schema: number;
  generated_at: string;
  epss_years: number[];
  nvd_years?: number[];
  /** publication days present under fresh/ (only when a recent-CVE window was published) */
  fresh_days?: string[];
  sources: {
    kev: { catalog_version: string; date_released: string; count: number; license: string };
    epss: { model_version: string; score_date: string; count: number; attribution: string };
    nvd?: { count: number; timestamp: string; notice: string; license: string };
    fresh?: { count: number; states: { nvd: number; cna: number; none: number }; notice: string; copyright: string };
  };
}

export interface KevItem {
  vendor: string;
  product: string;
  name: string;
  desc: string;
  /** CISA's required action (absent in data sets built before it was added) */
  action?: string;
  added: string;
  due: string | null;
  ransomware: string;
  forensic_triage: boolean | null;
  cwes: string[];
  refs: string[];
}

export interface Cvss {
  v: string;
  src: string;
  type: string;
  score: number;
  sev: string | null;
  vec: string | null;
}

/** A vulnerable CPE match; si/sx = start including/excluding, ei/ee = end including/excluding. */
export interface Cpe {
  c: string;
  si?: string;
  sx?: string;
  ei?: string;
  ee?: string;
}

export interface NvdRecord {
  published: string;
  modified: string;
  status: string | null;
  desc: string;
  cvss: Cvss[];
  best: number | null;
  cwes: string[];
  ssvc: { exploitation?: string; automatable?: string; technical_impact?: string } | null;
  cpes: Cpe[];
  cpes_total: number;
  refs: { u: string; t?: string[] }[];
}

export type NvdShard = Record<string, NvdRecord>;
export type EpssShard = Record<string, [number, number]>;

export interface KevRow extends KevItem {
  cve: string;
  /** NVD enrichment (null when NVD data is unavailable for this CVE) */
  nvd: NvdRecord | null;
  cvssBest: Cvss | null;
  cvssSort: number;
  allCwes: string[];
  allRefs: { u: string; t?: string[] }[];
  epss: number | null;
  percentile: number | null;
  /** sort keys: missing EPSS sorts below every real score */
  epssSort: number;
  ransomwareKnown: boolean;
}

/** Recent-CVE record (fresh/<day>.json): NVD data, scored or not. */
export interface FreshRecord {
  published: string;
  modified: string;
  status: string | null;
  desc: string;
  cvss: Cvss[];
  best: number | null;
  /** nvd: NVD scored it; cna: only a CNA/other source did; none: no CVSS 3.x/4.0 score yet */
  state: 'nvd' | 'cna' | 'none';
  cwes: string[];
  ssvc?: { exploitation?: string; automatable?: string; technical_impact?: string } | null;
  products: string[];
  refs: string[];
  refs_total: number;
}
export type FreshShard = Record<string, FreshRecord>;
export interface FreshIndex {
  days: { date: string; count: number; unscored: number; bytes: number }[];
}
