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
