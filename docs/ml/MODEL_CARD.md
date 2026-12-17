# Model card: severity estimator (est-20261217)

Plain statement of what this model is, how it was trained, and how well it works, measured on data it never saw.

## What it does
Given the text of a CVE that has no CVSS 3.x/4.0 score yet, it estimates the eight CVSS 3 base metrics (attack vector, complexity, privileges, user interaction, scope, confidentiality, integrity, availability). The official CVSS 3.1 formula turns them into a score. Because the metrics are uncertain, the model also produces a probability for each severity band and the band with the most probability is the estimate. It is published only when the calibrated confidence is at least 0.60, and only for CVEs with no official score.

## Model
- Features: TF-IDF of the description (word 1-2-grams, about 150,000), the CWE ids, and the reference hostnames (first 8, as in the published data).
- One logistic regression per metric (scikit-learn), regularisation C=1.
- Band distribution: the product of the eight metric probabilities (they are treated as independent, which they are not; this makes the raw numbers over-confident).
- Calibration: isotonic regression from the raw top-band probability to the observed chance that the band is right, fitted on the newest six months of scored CVEs that the model was not trained on.
- Explanations: for each metric, the terms of this description with the largest positive contribution (coefficient times feature value) toward the chosen value. Hostnames and filler words are not shown. These are statistical cues, not causes.

## Training data
NVD, every CVE with a CVSS 3.x vector on 2026-12-17: 339,686. Label: NVD's own vector when present, else the CNA's. The model trained on 264,650 CVEs published up to 2026-06-17 and was calibrated on the 75,036 published after that.

## Evaluation (rolling protocol, the one used in production)
Train on CVEs published up to 2025-06-30, calibrate on 2025-07-01 to 2025-12-31, test on everything after (106,296 CVEs from 2026). Test used once.

| Measure | Result |
|---|---|
| Right severity band, all CVEs | 61.2% (always guessing the commonest band: 41.7%) |
| Right band within one band | 95.6% |
| Mean error of the expected score | 1.06 points |
| Published at confidence 0.60 or more | 55.8% of CVEs |
| Right band among those | 73.0% (within one band 97.4%) |

Calibration on the test set (calibrated confidence vs how often the band was right): 0.37 vs 0.38, 0.46 vs 0.45, 0.55 vs 0.53, 0.67 vs 0.61, 0.77 vs 0.69, 0.85 vs 0.79, 0.94 vs 0.87. The model is still slightly over-confident at the high end, by up to about 7 points; the pages quote the measured 73%, not the nominal confidence.

A less careful protocol (calibrate on 2024, test on 2025 and later) gave 58.9% and a larger gap (0.92 claimed, 0.76 actual), because labels changed over time: more CNA-assigned scores and less agreement between scorers. This is why confidence is calibrated on the newest data and re-checked regularly.

## Limits
- The label itself is noisy. NVD analysts and CNAs agree on the band only 63.7% of the time (2025-26: 42-49%), so the model cannot be trusted to beat that.
- It reads one description. It knows nothing about the actual code, the product's deployment, or an exploit.
- New kinds of vulnerabilities, or descriptions in unusual styles, are handled worse. Vague or very short descriptions give low confidence and no estimate.
- The metrics are modelled independently; real vectors have correlations the model ignores.
- Not for decisions on its own. It is a hint to look at an unscored CVE sooner, and it is replaced by the official score when one appears.

## How it keeps learning
1. `refresh.py` asks NVD only for CVEs modified since the last pull (the way NVD recommends) and replaces the stored records. CVEs that were unscored when estimated, and have since been scored, arrive here as new training examples.
2. `grade.py` compares every estimate in the ledger with the official score that appeared later (CVSS 3.x metric by metric and by band; a CVSS 4.0-only score by band) and appends the result to `ledger/grades.jsonl`. After 20 graded estimates the track record (share of right bands, calibration by confidence) is published in `estimates/index.json` and shown next to every estimate. Until then nothing is claimed.
3. `retrain.py` fits a challenger on the newest data and compares it with the current model on the same recent holdout (the newest 60 days of scored CVEs, used by neither for fitting). The challenger replaces the current model only if it is not worse by more than 0.01 on band accuracy and on the accuracy of published estimates, is not worse-calibrated by more than 0.02, and keeps at least half the coverage. Every decision, with its numbers, is appended to `ledger/retrain_log.jsonl`, whether it promotes or not. The previous model files are kept, so a rollback is repointing `models/current`.
4. Retraining on more data does not by itself make the model better: the first dry run (2026-12-17, 60-day holdout) kept the current model, since the challenger was not better (band accuracy 63.7% vs 64.6%, 49% vs 57% coverage, similar calibration).

What it does not do: it does not learn from its own published estimates as if they were truth (only official scores count), and it does not change its own settings. A person decides on changes to features or hyperparameters.

## Reproduce
`ml/train.py --mode eval --train-end 2025-06-30 --val-end 2025-12-31 --tag rolling` then `ml/train.py --mode final`; `ml/estimate.py --data web/public/data/v1`. The model file (13 MB) is git-ignored; its card is published inside the data (`estimates/index.json`).
