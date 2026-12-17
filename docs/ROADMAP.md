# Roadmap
| Phase | Deliverable | State |
|---|---|---|
| 0 | Repo, Angular + Clarity + PWA scaffold, warm theme, CI, docs, Firebase plan | done (scaffold) |
| 0b | Firebase project, preview channel, first deploy, data-source terms check (DEFERRED: after Phases 1-2 run locally, see LOCAL_DEVELOPMENT.md) | after local MVP |
| 1a | Pipeline: KEV + EPSS ingest, validation, static data layout, contract tests | done (2026-12-17), see docs/DATA_LAYOUT.md |
| 1b | Pipeline: NVD records for the KEV CVEs (CVSS, CWE, CPE, SSVC, references) | done (2026-12-17) |
| 1c | Pipeline: NVD for all CVEs (needs bucketed v2 layout and incremental updates), then OSV | planned |
| 2a | Web: KEV + EPSS table (search, filters, sort, expandable details, light/dark tokens), reads local data | done (2026-12-17) |
| 2b | Web: CVE detail page `/cve/<id>` (risk signals, CVSS list, SSVC, timeline, CWE, affected products, references), table links to it | done (2026-12-17) |
| 2c | Web polish: theme toggle (system/light/dark), real icons, offline PWA (data cached), CSP-compatible production build, axe audit, phone layout | done (2026-12-17); Clarity CSS trim deferred (see ADR 0002) |
| 3a | "My stack": manual inventory in the browser, matched against KEV CVEs by NVD CPE data, ranked (ADR 0007) | done (2026-12-17) |
| 3b | SBOM/manifest import (CycloneDX, SPDX, package-lock, requirements.txt) with IndexedDB storage, similar-name matching | done (2026-12-17) |
| 3c | OSV for package ecosystems (exact package versions instead of name matching), push alerts | planned |
| 3d | About and methodology page (sources, licences, what scores mean, matching limits, privacy, data files) | done (2026-12-17) |
| 3e | Data API contract (JSON Schemas, CORS, API.md, CI validation) and a local read-only MCP server (get_cve, search_known_exploited, check_stack, data_status) | done (2026-12-17) |
| 3f | Polish: trends charts, copy-for-ticket, CISA required action, column chooser, vendor filter; inline row expansion removed (fixes the last accessibility error) | done (2026-12-17) |
| 3g | Platform: data freshness banner and stale warning, "new version ready" prompt, static pre-rendered CVE pages + sitemap + robots (ADR 0009), browser checks in CI (offline/CSP, axe, no-blue) on fixture data | done (2026-12-17) |
| 3h | Deploy to Firebase (project, preview channel, verify limits and rewrites, Workload Identity Federation, custom domain) | needs the owner's Google account |
| 4 | CWE explainers, PoC tracking, Android (TWA) | planned |
| 5 | Archive legacy repos (strip to minimum, README pointing here) | planned |

## Intelligence layer (ADR 0010), progress
- Phase A, fresh CVEs: done 2026-12-17. Pipeline `--fresh-days`, `fresh/` files with schemas and CI coverage, Recent page (list, filter by scoring status, v3 and v4 columns) and per-CVE detail page, MITRE notice shown. Not done: Vulnrichment as a separate source, cvelistV5 deltas for the last hour, GHSA/OSV.
- Phase B, CVSS v3.1/3.0/4.0: done 2026-12-17. Scoring libraries in `web/src/app/cvss/` (v4 derived from FIRST's BSD-2-Clause reference, licence in THIRD_PARTY_LICENSES.md), verified against NVD's published score for every vector in its data (v3.1 378,389, v3.0 56,885, v4.0 55,511: all exact). Calculator dialog in the header (v4.0 with threat and environmental, v3.1/3.0 base), vector paste and validation, open-from-detail-page buttons, a11y and colour audits cover it. Note: FIRST's reference rounding disagrees with NVD on 28 of 55,511 v4 vectors (floating point, always 0.1); we round halves up as NVD does (see v4.ts).
- Phase C, labelled estimates: done 2026-12-17. `ml/estimator.py`, `train.py`, `estimate.py` (linear model, per-metric explanations, exact band distribution, isotonic calibration), published as `estimates/` with schemas, shown on the Recent page (dashed, labelled, separate column) and with reasons on the detail page, About section, model card (docs/ml/MODEL_CARD.md). Held-out result: 73% right band at 56% coverage. Not done: running it in the daily CI job (needs a place to keep the 13 MB model file: release asset, Ken's call), and the ledger/grading/retraining loop (phase D).
- Phase D, learning loop: done 2026-12-17 (local). `ml/refresh.py` (incremental NVD, replaces records by id), `grade.py` + ledger (estimates graded against the official score when it appears, track record published once 20 are graded), `retrain.py` (champion/challenger on a common recent holdout, gate, decision log), `run_cycle.sh` (the whole cycle, not scheduled). First dry run: the challenger was not better, the champion stayed. Not done: scheduling (needs a publishing target), the ledger has no entries until estimates are really published, recency weighting and hyperparameter search (ideas, not tried).
- Phase E, weakness type and affected products: done 2026-12-18. `ml/cwe_model.py` + `train_cwe.py` (122-143 classes; held-out: top-1 70.9%, 85.9% right among the 57% of CVEs published at confidence 0.6), `ml/affected.py` + `affected_eval.py` + `train_affected.py` (pattern extractor with a learned-precision product dictionary; held-out: 92.1% product precision, version exact 67.4%), published as `inferred/` (schemas, UI on the recent-CVE detail page, About text, docs/ml/INFERENCE_CARD.md). Note: the CWE model file is 83 MB, so CI cannot carry it in the repo; a release asset or a smaller model (fewer features) is a decision for the owner. Not done: a language model for either task (phase F, only if it beats these numbers), products for operating systems and hardware.
