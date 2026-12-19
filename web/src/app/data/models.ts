/** Shapes of the static data files published by the pipeline (docs/DATA_LAYOUT.md, schema 1). */
export interface Manifest {
  schema: number;
  generated_at: string;
  epss_years: number[];
  nvd_years?: number[];
  /** publication days present under fresh/ (only when a recent-CVE window was published) */
  fresh_days?: string[];
  files?: Record<string, { bytes: number; sha256: string }>;
  sources: {
    kev: { catalog_version: string; date_released: string; count: number; license: string };
    epss: { model_version: string; score_date: string; count: number; attribution: string };
    nvd?: { count: number; timestamp: string; notice: string; license: string };
    fresh?: { count: number; states: { nvd: number; cna: number; none: number }; notice: string; copyright: string };
    trend?: { dates: string[]; count: number };
    signals?: { count: number; edb_cves?: number; msf_cves?: number; notices: string[] };
    estimates?: { count: number; model: string; min_conf: number; notice: string };
    inferred?: { cwe: number; affected: number; notice: string };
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
  /** public exploit code listed for this CVE (Exploit-DB, Metasploit); absent when the data set has no signals */
  signals?: Signal | null;
  exploitCode?: boolean;
  /** EPSS 30, 14 and 7 days ago and today, oldest first (null where FIRST had no score); absent without trend data */
  trend?: (number | null)[] | null;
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

/** Model-made severity estimate for a CVE that has no official CVSS 3.x/4.0 score (estimates/<day>.json). Never an official score. */
export interface Estimate {
  band: 'none' | 'low' | 'medium' | 'high' | 'critical';
  /** calibrated chance, measured on held-out recent CVEs, that the band is right */
  conf: number;
  expected: number;
  bands: Record<string, number>;
  vector: string;
  score: number;
  metrics: Record<string, { v: string; p: number; why: string[] }>;
}
export type EstimateShard = Record<string, Estimate>;
export interface EstimateIndex {
  model: {
    version: string;
    min_conf: number;
    trained_on?: { n?: number; last_pub?: string };
    calibration_window?: string[] | null;
    evaluation?: { coverage: number; band_accuracy: number; within_one_band: number } | null;
  };
  notice: string;
  generated_at: string;
  days: { date: string; count: number; bytes: number }[];
  /** how earlier published estimates fared against the official scores that came later (present once 20 are graded) */
  track_record?: { graded: number; pending?: number; band_correct: number; within_one: number; mean_score_error?: number; first_graded?: string; last_graded?: string };
}

/** Inferred, not official: a model-estimated CWE and/or products and versions read from the description (inferred/<day>.json). */
export interface AffectedItem {
  vendor: string;
  product: string;
  op: 'lt' | 'le' | 'ge' | 'gt' | 'eq';
  version: string;
}
export interface Inferred {
  cwe?: { conf: number; top: { id: string; p: number }[]; why?: string[] };
  affected?: AffectedItem[];
}
export type InferredShard = Record<string, Inferred>;
export interface InferredIndex {
  models: {
    cwe?: { version: string; min_conf: number; evaluation?: { top1?: number; top3?: number; published?: { coverage_of_all_test_cves?: number; top1_right?: number } } };
    affected?: { version?: string; evaluation?: { product_precision?: number; version_exact?: number; version_any_bound?: number } };
  };
  notice: string;
  generated_at: string;
  days: { date: string; count: number; bytes: number }[];
}

/** Public exploit code listed for a CVE (signals.json): links to Exploit-DB entries and Metasploit modules, never code. */
export interface Signal {
  edb?: { id: number; title: string; type: string; date: string; verified: boolean }[];
  edb_total?: number;
  msf?: { path: string; name: string; fullname: string; rank: number | null; date: string }[];
  msf_total?: number;
}
export type SignalShard = Record<string, Signal>;

export interface EpssTrend {
  dates: string[];
  items: Record<string, (number | null)[]>;
}
