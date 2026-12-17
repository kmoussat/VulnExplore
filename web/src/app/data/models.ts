/** Shapes of the static data files published by the pipeline (docs/DATA_LAYOUT.md, schema 1). */
export interface Manifest {
  schema: number;
  generated_at: string;
  epss_years: number[];
  sources: {
    kev: { catalog_version: string; date_released: string; count: number; license: string };
    epss: { model_version: string; score_date: string; count: number; attribution: string };
  };
}

export interface KevItem {
  vendor: string;
  product: string;
  name: string;
  desc: string;
  added: string;
  due: string | null;
  ransomware: string;
  forensic_triage: boolean | null;
  cwes: string[];
  refs: string[];
}

export type EpssShard = Record<string, [number, number]>;

export interface KevRow extends KevItem {
  cve: string;
  epss: number | null;
  percentile: number | null;
  /** sort keys: missing EPSS sorts below every real score */
  epssSort: number;
  ransomwareKnown: boolean;
}
