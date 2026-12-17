# ADR 0010: Intelligence layer (fresh CVEs, estimates, v4, calculators)

Status: proposed, 2026-12-17. Supersedes the "not now" part of ADR 0008 (owner decided to build estimates).

## Decisions from the owner (2026-12-17)
1. Build model-based estimates for unscored CVEs, clearly labelled in the web app.
2. The model keeps learning: when an official score arrives later, the earlier estimate is graded and the data feeds the next training run.
3. Cover the newest CVEs, including those with no score yet.
4. Also estimate likely CWE and likely affected products/versions.
5. Show CVSS v3 and v4; add a CVSS v3.1 / v4.0 calculator available at any time.

## Verified facts (2026-12-17, live checks)
- CVE.org `cvelistV5` (GitHub): updated about every 7 minutes, publishes `cves/delta.json` (new/updated ids). No SPDX licence; use is governed by the CVE Program Terms of Use (to be read and recorded before shipping derived data).
- CISA Vulnrichment (CC0-1.0): per-CVE ADP container with SSVC (exploitation, automatable, technical impact); some records also carry CWE, CPE and CVSS.
- GitHub Advisory Database (CC-BY-4.0) and OSV (Apache-2.0 code; data per source): package-ecosystem advisories, often before NVD analysis.
- NVD API: about 2,050 CVEs published in the last two days, so scoring lag is the norm for fresh CVEs.
- FIRST CVSS v4 calculator source (BSD-2-Clause) is available as the reference for the v4 macrovector tables.

## Design
- Estimates are produced offline (Mac or scheduled CI), published as static files. The browser never runs a model.
- Official data and estimates live in separate files and separate UI elements. An estimate never appears in the official CVSS column, filters or CSV unless the column is explicitly labelled.
- Every estimate carries: model version, training cutoff, confidence, and a short evidence trail (the description phrases and rules that drove each metric). Low confidence means no estimate.
- Affected products/versions: extraction from the description plus candidates from the existing product index. A generative model may only propose spans that exist in the source text; anything else is rejected. Labelled "extracted, unverified".
- CWE: ranked top-3 with confidence, labelled as estimate; CNA/NVD CWE always wins.
- CVSS v4: predicted only if a held-out evaluation beats the baseline; v4 labels are scarcer (v4 adoption is recent), so v4 may ship later than v3.
- Continuous learning: every published estimate is logged with the model version. When an official score appears, grade it (band correct, within one band, score error) and append to a public scoreboard. Retrain on a rolling schedule with a time-based split. A new model replaces the live one only if it beats it on the same held-out recent set (champion/challenger). Models are versioned; rollback is a file change.
- Honesty ceiling: NVD analysts and CNAs agree on the severity band only 63.7% of the time (docs/ml/ESTIMATED_SEVERITY_RESULTS.md). "Correct" is therefore measured against whichever official source arrives first, and the page says so.

## Phases
A. Fresh-CVE ingest (cvelistV5 deltas, Vulnrichment, GHSA) and an "unscored" view.
B. CVSS v3.1 and v4.0 calculators (deterministic, test against FIRST vectors) and v4 display.
C. Estimate v3 vector with justification; publish; label in the UI.
D. Grading loop and scheduled retraining with champion/challenger.
E. CWE and affected-product estimates.
F. Optional fine-tuned language model, only if it beats the classical baseline on the held-out set.
