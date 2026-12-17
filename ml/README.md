# ml: predicting CVSS for CVEs that have no score yet (experiment)
Status: experiment, nothing here is used by the app. Question: can the eight CVSS v3.x base metrics be predicted from a CVE description well enough to show a clearly labelled estimate for CVEs that NVD has not scored yet?

Design (see docs/adr/0008-estimated-severity-experiment.md):
- Predict the 8 base metrics (AV, AC, PR, UI, S, C, I, A) and derive the score with the official v3.1 formula (`cvss.py`, tested against published scores), instead of regressing a number.
- Time-based split: train on older CVEs, validate on the next year, test on the most recent. Compare with naive baselines. Report NVD-analyst labels and CNA labels separately.
- Never EPSS: it is built from exploitation telemetry and FIRST publishes it for new CVEs.

## Run
```
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.lock
python3 download_nvd.py                 # about 215 requests, 6 s apart, resumable, ~1.5 h; pages go to cache/nvd (git-ignored)
.venv/bin/python prepare.py             # -> cache/cves.jsonl
.venv/bin/python baseline.py            # -> out/baseline_text.json  (add --features text+meta to test CWE + reference hosts)
.venv/bin/python agreement.py             # how often NVD analysts and CNAs agree (the ceiling)
.venv/bin/python -m unittest test_cvss test_baseline
```
`download_nvd.py` follows NVD's guidance (sequential, default page size, 6 s pause, no API key) and is stdlib-only.
`baseline.py --smoke` runs on a partial download with a random split to check the code path; its numbers are not results.

Results and interpretation: ../docs/ml/ESTIMATED_SEVERITY_RESULTS.md.

## Severity estimator (ADR 0010, phase C)
- `estimator.py`: model, band distribution, calibration, explanations. `test_estimator.py`: unit tests (`.venv/bin/python -m unittest test_estimator`).
- `train.py --mode eval|final`: evaluation on a time-based split, and the production fit (newest six months used only to calibrate). The 13 MB model is written to `ml/models/<version>/` (git-ignored, `current` points at the latest).
- `estimate.py --data <data/v1>`: writes `estimates/` into a published data directory and appends each estimate to `ml/ledger/estimates.jsonl` so it can be graded once an official score exists.
- Model card: `docs/ml/MODEL_CARD.md`.

## Learning loop (ADR 0010, phase D)
`run_cycle.sh [--retrain]` runs: `refresh.py` (incremental NVD update of `cache/cves.jsonl`), `grade.py` (ledger vs official scores), optionally `retrain.py` (champion/challenger with a gate, logs every decision to `ledger/retrain_log.jsonl`), then the pipeline build and `estimate.py`. Tests: `.venv/bin/python -m unittest test_refresh test_grade test_retrain test_estimator`.
