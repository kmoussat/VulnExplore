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


## Recent CVEs (`fresh/`, added 2026-12-17)
Published only when the pipeline runs with `--fresh-days N` (the daily job uses 7).
- `fresh/index.json`: `{days: [{date, count, unscored, bytes}]}`, newest day first.
- `fresh/<YYYY-MM-DD>.json`: `{CVE: {published, modified, status, desc, cvss[], best, state, cwes[], ssvc, products[], refs[], refs_total}}`, grouped by UTC publication day.
- `state`: `nvd` (NVD itself scored it with CVSS 3.x or 4.0), `cna` (only a CNA or other source scored it), `none` (no 3.x/4.0 score yet; CVSS v2 alone counts as none).
- Slim on purpose: description capped at 1,500 characters, at most 8 reference URLs, at most 12 vendor:product pairs. Full records stay in `nvd/<year>.json` (known exploited CVEs only).
- Real run 2026-12-17: 5,413 CVEs in 7 days, 469 unscored, 62 files, fresh part about 1.3 MB gzipped.
- Manifest: `sources.fresh` (count, per-state counts, notice, MITRE copyright) and `fresh_days`.


## Estimates (`estimates/`, added 2026-12-17)
Written by `ml/estimate.py` after the pipeline, only when a model is available. NOT official scores.
- `estimates/index.json`: `{model: {version, min_conf, trained_on, calibration_window, evaluation, evaluation_protocol}, notice, generated_at, days: [{date, count, bytes}]}`. The `notice` must be shown wherever an estimate is.
- `estimates/<YYYY-MM-DD>.json`: `{CVE: {band, conf, expected, bands, vector, score, metrics: {AV..A: {v, p, why[]}}}}`, grouped by CVE publication day.
- Only CVEs with `fresh` state `none` (no CVSS 3.x/4.0 score from anyone) and a calibrated confidence of at least `model.min_conf` appear. A CVE that later gets an official score disappears from the next build.
- Manifest: `sources.estimates` (count, model, min_conf, notice) and `estimate_days`. Schemas: `estimates-index`, `estimates-day`.
- Real run 2026-12-17: 218 estimates for 469 unscored CVEs (47%), about 200 kB.


## Inferred data (`inferred/`, added 2026-12-18)
Written by `ml/estimate.py`. NOT official. See docs/ml/INFERENCE_CARD.md.
- `inferred/index.json`: `{models: {cwe, affected}, notice, generated_at, days: [{date, count, bytes}]}`. The `notice` must be shown wherever inferred data is.
- `inferred/<YYYY-MM-DD>.json`: `{CVE: {cwe?: {conf, top: [{id, p}], why[]}, affected?: [{vendor, product, op, version}]}}`.
- `cwe` appears only for CVEs that list no real CWE (a placeholder such as NVD-CWE-noinfo does not count) and only when the calibrated confidence is at least `models.cwe.min_conf`. `affected` appears only for CVEs for which NVD lists no products yet. Both disappear from the next build once the official data exists.
- Manifest: `sources.inferred` and `inferred_days`. Schemas: `inferred-index`, `inferred-day`.


## Exploit signals (`signals.json`, added 2026-12-18; only with `--signals`)
`{items: {CVE: {edb: [{id, title, type, date, verified}], edb_total, msf: [{path, name, fullname, rank, date}], msf_total}}}` for the CVEs the site shows (known exploited and the recent window) that appear in Exploit-DB or in a Metasploit exploit module. At most 5 entries per source, newest first (Metasploit: highest rank first); the totals say how many exist. Links only: Exploit-DB entries link to exploit-db.com, Metasploit modules to the source in the Metasploit repository; no exploit code is copied. Manifest: `sources.signals` (count, edb_cves, msf_cves, notices). Schema: `signals`. Real run 2026-12-18: 664 CVEs, 485 with Exploit-DB entries, 474 with Metasploit modules.

## Badges (`/badges/<CVE>.svg`, written by the build step, not by the pipeline)
A 20-pixel-high SVG badge per known exploited CVE for READMEs and tickets: `VulnExplore | KEV, ransomware, EPSS 97.4%`. Embed with `![KEV](https://<site>/badges/CVE-2021-44228.svg)`. Plain SVG, ASCII text only, about 1 kB each.

## EPSS trend (`epss_trend.json`, added 2026-12-19; only with `--trend`)
`{ "dates": ["2026-11-19", "2026-12-05", "2026-12-12"], "items": { "CVE-...": [0.91, null, 0.95] } }`. One value per snapshot date (oldest first) for each CVE in the catalog; `null` where that CVE had no score in that snapshot. The web app appends today's score to draw a sparkline. Schema: `schema/v1/epss-trend.schema.json`. Offsets are 30, 14 and 7 days back; an archive that cannot be fetched is skipped with a warning, a malformed one fails the build. The manifest lists the dates under `sources.trend`.
