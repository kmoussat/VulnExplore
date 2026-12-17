# Estimated severity: baseline results (2026-12-17)
Experiment behind ADR 0008. Nothing here ships. Reproduce with `ml/README.md`.

## Data
Full NVD download on 2026-12-17: 429,774 CVEs (215 requests, no API key, 6 s apart). 339,686 have a CVSS v3.0/v3.1 vector: 197,043 scored by NVD analysts (Primary) and 142,643 by CNAs (Secondary). Of CVEs published in 2025 or later, 6,563 have no CVSS of any version (mostly "Received"/"Deferred"): these are the CVEs an estimate could be for.

## Method
Predict the eight CVSS v3 base metrics from the English description alone (TF-IDF word 1-2 grams, one logistic regression per metric), then derive the score with the official v3.1 formula (checked against 10 published scores). Time-based split: train up to 2023-12-31 (148,375), validate 2024 (39,629), test 2025 onward (151,682, of which 32,967 NVD-labelled). The regularisation strength was chosen on validation; the test split was used once per configuration. The "majority" baseline predicts the most common value of every metric.

## Results on the test split (CVEs published 2025 and later)
| | text only | text + CWE + reference hosts | majority baseline |
|---|---|---|---|
| Severity band correct (all labels) | 56.6% | 56.8% | 12.0% |
| Severity band correct (NVD-analyst labels only) | 60.7% | 62.8% | 17.3% |
| Within one band | 91.7% | 91.9% | |
| Mean absolute score error | 1.26 | 1.23 | 2.88 |
| Whole vector exactly right | 32.1% | 33.1% | |
Per metric (text + meta), accuracy vs majority: attack vector 91.5% (76.2%), attack complexity 89.5% (87.9%), privileges required 78.3% (52.4%), user interaction 90.0% (74.0%), scope 89.9% (79.5%), confidentiality 74.7% (49.8%), integrity 75.2% (41.8%), availability 75.9% (47.8%). Attack complexity barely beats the majority guess.
Confidence helps: the most confident 20% of predictions have the right band 78.7% of the time (text only; 77.5% with metadata), and 84% against NVD-analyst labels.
Sanity check: the strongest learned terms are sensible (adjacent/bluetooth for adjacent-network, local/file for local, remote/xss for network, xss/csrf for user interaction required, "scripting"/redirect for scope changed).

## The ceiling: humans disagree too
For the 90,822 CVEs that carry both an NVD analyst score and a CNA score, the two land in the same severity band **63.7%** of the time (within one band 95.0%, mean score difference 1.05, identical vector 39.9%). For CVEs published in 2025 and 2026 the agreement is only 42% and 49%. Per metric the two agree on attack vector 94%, attack complexity 88%, privileges 84%, user interaction 91%, scope 86%, confidentiality 75%, integrity 77%, availability 75%.
So the baseline (60.7% to 62.8% against NVD labels) is already close to what two human scorers achieve against each other (63.7%). Label noise, not model capacity, is the limiting factor.

## What this means
- A text-only estimate is feasible and honest enough to show **if clearly labelled**: it is right about the severity band roughly 6 times in 10, within one band about 9 times in 10, and much better when it is confident.
- A fine-tuned language model is unlikely to be worth it: the simple baseline is near the human-agreement ceiling, and the remaining errors look like scorer disagreement, not missing language understanding. (This is an argument from the numbers, not a proof; a small transformer could still add a few points on confidentiality/integrity/availability.)
- It would be wrong to present an estimate as a score, to sort it with real scores, or to treat low-confidence estimates as meaningful. ADR 0008's rules stand: real scores first (NVD, then CNA, then CISA enrichment), estimate only for CVEs with none, labelled, with confidence, abstaining below a threshold.
- The product does not need it today: the known exploited set has 0 unscored CVEs. It matters only once all CVEs are covered.

## Limits of this experiment
Labels come from two kinds of scorers who disagree. Text-only features. One model family, light tuning. The test period includes a very large 2026 volume (106,296 labelled CVEs) whose labels are mostly CNA-provided. No calibration analysis beyond the confidence curve. No estimate was produced for any real unscored CVE.
