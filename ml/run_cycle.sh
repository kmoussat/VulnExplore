#!/bin/sh
# One learning cycle: refresh the labelled data, grade earlier estimates, (weekly) consider a new model, rebuild the data, estimate.
# Not scheduled anywhere yet; run by hand or from a scheduler once a place to publish exists (docs/FIREBASE_HOSTING_PLAN.md).
#   ml/run_cycle.sh [--retrain]
# Needs: ml/.venv (see requirements.lock), network, and about 30 to 45 minutes (NVD asks for one request every 6 seconds).
set -eu
cd "$(dirname "$0")"
PY=.venv/bin/python

$PY refresh.py                       # newly scored and changed CVEs flow into cache/cves.jsonl
$PY grade.py                         # compare earlier estimates with official scores that have appeared
if [ "${1:-}" = "--retrain" ]; then
  $PY retrain.py                     # fits a challenger, promotes it only if it passes the gate; logs the decision either way
fi
(cd ../pipeline && PYTHONPATH=src python3 -m vulnexplore_pipeline build --out ../web/public/data/v1 --cache .cache --fresh-days 7)
$PY estimate.py --data ../web/public/data/v1
