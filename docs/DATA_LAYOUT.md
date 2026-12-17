# Data layout v1 (as produced by Phase 1)
Served under `/data/v1/`. Measured on 2026-12-17 with KEV + EPSS + NVD: 53 files, 21.0 MB raw, about 4.0 MB gzipped in total (the NVD part is about 5 MB raw and 0.7 MB gzipped). A browser never downloads all of it: it fetches `manifest.json`, `kev.json` (about 187 kB gzipped) and only the EPSS year shards it needs (the 2024 shard is about 286 kB gzipped).

| File | Content |
|---|---|
| `manifest.json` | schema version, generation time, per-source metadata (counts, versions, licence/attribution, raw sha256, fetch time), list of EPSS years, size and sha256 of every file |
| `kev.json` | `{"items": {"CVE-...": {vendor, product, name, desc, action (CISA's required action text), added, due, ransomware ("known"/"unknown"), forensic_triage, cwes[], refs[]}}}` |
| `epss/<year>.json` | `{"CVE-<year>-n": [epss, percentile]}`, sharded by the CVE's year |
| `nvd/<year>.json` | NVD records for the KEV CVEs only, by CVE year: `{"CVE-...": {published, modified, status, desc, cvss[{v, src, type, score, sev, vec}], best (index of the headline score), cwes[], ssvc{exploitation, automatable, technical_impact}, cpes[{c, si, sx, ei, ee}], cpes_total, refs[{u, t[]}], tags[]}}` |

Rules: the `v1` prefix changes only on breaking changes; fields may be added; consumers must ignore unknown fields.

The manifest also lists `nvd_years` and, under `sources.nvd`, the count, NVD response timestamp, licence and the required NVD notice.

Note: `nvd/<year>.json` holds only KEV CVEs. Covering all of NVD (about 300,000 CVEs) would make year shards far too large, so it needs a different (bucketed) layout, i.e. a `v2` prefix. See ADR 0006.

`feed.xml` (Atom, newest 100 KEV additions with EPSS, CVSS, ransomware use and deadline) is written only when the pipeline is given `--site-url https://...` (repository variable `SITE_URL` in the daily job), because Atom needs absolute links. It is listed in the manifest like every other file.
