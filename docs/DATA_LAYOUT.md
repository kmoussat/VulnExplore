# Data layout v1 (as produced by Phase 1)
Served under `/data/v1/`. Measured on 2026-12-17: 29 files, 15.9 MB raw, 3.3 MB gzipped in total. A browser never downloads all of it: it fetches `manifest.json`, `kev.json` (about 187 kB gzipped) and only the EPSS year shards it needs (the 2024 shard is about 286 kB gzipped).

| File | Content |
|---|---|
| `manifest.json` | schema version, generation time, per-source metadata (counts, versions, licence/attribution, raw sha256, fetch time), list of EPSS years, size and sha256 of every file |
| `kev.json` | `{"items": {"CVE-...": {vendor, product, name, desc, added, due, ransomware ("known"/"unknown"), forensic_triage, cwes[], refs[]}}}` |
| `epss/<year>.json` | `{"CVE-<year>-n": [epss, percentile]}`, sharded by the CVE's year |

Rules: the `v1` prefix changes only on breaking changes; fields may be added; consumers must ignore unknown fields.
