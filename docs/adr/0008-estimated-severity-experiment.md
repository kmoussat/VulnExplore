# ADR 0008: Estimated severity for unscored CVEs (experiment, not shipped)
Status: proposed / experiment (2026-12-17)
Context: new CVEs often have no CVSS for days or weeks. Measured 2026-12-17: about 29% of a 2,000-record sample published 2026-12-03..09 had no CVSS of any kind; 0% of 1,610 published in June (CNA scores fill in). The known-exploited set we show today has 0 unscored CVEs, so this only matters once the product covers all CVEs.
Decision (for the experiment): predict the eight CVSS v3.x base metrics from the description and derive the score with the official formula; start with a TF-IDF + logistic regression baseline, escalate to a fine-tuned small language model only if the baseline leaves a worthwhile gap. Never predict EPSS (telemetry-based, and published for new CVEs within about a day).
Rules for anything that ships:
- Real scores always win: NVD analyst score, then CNA score, then CISA enrichment. The model only fills genuine gaps.
- Shown only as "Estimated severity (model), not an official score", with confidence and model version, visually distinct, excluded from the official CVSS column, headline score and filters.
- Abstain below a confidence threshold chosen on validation data. Publish only if the model beats the naive baselines by a margin on a time-based test set and is reasonably calibrated.
- Predictions are computed offline and shipped as static files; the browser never runs a model. No user data is involved (descriptions are public).
Consequences: needs the full NVD (about 430,000 CVEs, about 3 GB), a separate Python environment (`ml/`, not part of the dependency-free pipeline), and a new data layout for the app. Training labels are noisy (NVD analysts and CNAs score differently), so results are reported by label source.

Update 2026-12-17 (results): the TF-IDF + logistic-regression baseline reaches 56.6% to 56.8% correct severity band on 151,682 CVEs published in 2025 or later (60.7% to 62.8% against NVD-analyst labels), against 12% for the majority guess, and an NVD analyst and a CNA agree on the band only 63.7% of the time (42% to 49% for 2025 and 2026 CVEs). The baseline is close to the human-agreement ceiling, so a fine-tuned language model is not justified now. Full numbers and limits: docs/ml/ESTIMATED_SEVERITY_RESULTS.md. Decision on shipping estimates is open and depends on covering all CVEs first.
