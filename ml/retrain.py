#!/usr/bin/env python3
"""Retrain the estimator on the latest data and decide whether the new model replaces the current one (champion/challenger).

Steps: (1) the data must already be refreshed (refresh.py); (2) a challenger is fitted as of the start of a recent holdout
window (the newest --holdout-days of scored CVEs): trained on everything older but the calibration window, calibrated on the six
months before the holdout; (3) both the champion (models/current) and the challenger are scored on that same holdout, which
neither used for fitting; (4) the challenger replaces the champion only if it passes the gate below; (5) if it does, the
production model is refitted on all data with the usual protocol (train.py --mode final logic) and `current` is repointed.

Gate (all must hold): challenger band accuracy >= champion's - 0.01; challenger accuracy among published estimates >= champion's
- 0.01; challenger calibration gap <= champion's + 0.02; challenger coverage >= 0.5 * champion's. The champion's calibration window
overlaps the holdout, which can only flatter the champion, so the gate errs toward keeping the current model.
Every run, promoted or not, is appended to ledger/retrain_log.jsonl with the numbers behind the decision.
"""
import argparse
import datetime as dt
import json
import pathlib
import sys

import joblib
import numpy as np

import estimator
import train
from cvss import BANDS

HERE = pathlib.Path(__file__).parent


def evaluate(model, rows):
    """Band accuracy, accuracy and coverage among estimates the model would publish, and the calibration gap, on `rows`."""
    combos = estimator.Combos(model.classes)
    bands, _, arg, _ = train.band_stats(model, rows, combos)
    true = np.array([BANDS.index(r["true_band"]) for r in rows])
    hit = arg == true
    conf = estimator.calibrated(model, bands.max(axis=1))
    pub = conf >= model.min_conf
    gap = 0.0
    n = len(rows)
    for lo, hi in ((0, 0.4), (0.4, 0.5), (0.5, 0.6), (0.6, 0.7), (0.7, 0.8), (0.8, 0.9), (0.9, 1.01)):
        m = (conf >= lo) & (conf < hi)
        if m.sum():
            gap += (m.sum() / n) * abs(float(conf[m].mean()) - float(hit[m].mean()))
    return {"n": n, "band_accuracy": float(hit.mean()), "coverage": float(pub.mean()),
            "published_accuracy": float(hit[pub].mean()) if pub.any() else None, "calibration_gap": round(gap, 4)}


def gate(champ: dict, chall: dict) -> tuple[bool, list[str]]:
    why = []
    if chall["band_accuracy"] < champ["band_accuracy"] - 0.01:
        why.append(f"band accuracy {chall['band_accuracy']:.3f} is more than 0.01 below the champion's {champ['band_accuracy']:.3f}")
    cp, hp = chall["published_accuracy"], champ["published_accuracy"]
    if cp is None or (hp is not None and cp < hp - 0.01):
        why.append(f"accuracy of published estimates {cp} is more than 0.01 below the champion's {hp}")
    if chall["calibration_gap"] > champ["calibration_gap"] + 0.02:
        why.append(f"calibration gap {chall['calibration_gap']} is worse than the champion's {champ['calibration_gap']} by more than 0.02")
    if chall["coverage"] < 0.5 * champ["coverage"]:
        why.append(f"coverage {chall['coverage']:.3f} is under half of the champion's {champ['coverage']:.3f}")
    return (not why), why


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=pathlib.Path, default=HERE / "cache" / "cves.jsonl")
    ap.add_argument("--models", type=pathlib.Path, default=HERE / "models")
    ap.add_argument("--log", type=pathlib.Path, default=HERE / "ledger" / "retrain_log.jsonl")
    ap.add_argument("--holdout-days", type=int, default=60)
    ap.add_argument("--C", type=float, default=1.0)
    ap.add_argument("--dry-run", action="store_true", help="evaluate and log the decision, but do not fit or repoint the production model")
    args = ap.parse_args()
    rows = train.load(args.data)
    last = max(r["pub"] for r in rows)
    hold_start = (dt.date.fromisoformat(last) - dt.timedelta(days=args.holdout_days)).isoformat()
    cal_start = (dt.date.fromisoformat(hold_start) - dt.timedelta(days=183)).isoformat()
    tr = [r for r in rows if r["pub"] <= cal_start]
    cal = [r for r in rows if cal_start < r["pub"] <= hold_start]
    hold = [r for r in rows if r["pub"] > hold_start]
    print(f"data through {last}: train {len(tr)} (to {cal_start}), calibrate {len(cal)}, holdout {len(hold)} (after {hold_start})", flush=True)
    if min(len(cal), len(hold)) < 1000:
        print("not enough recent labelled CVEs for a meaningful comparison", file=sys.stderr)
        return 1

    champ_path = args.models / "current" / "model.joblib"
    champion = joblib.load(champ_path)  # our own artifact
    chall = estimator.fit(tr, version="challenger", C=args.C)
    combos = estimator.Combos(chall.classes)
    cb, _, c_arg, _ = train.band_stats(chall, cal, combos)
    c_true = np.array([BANDS.index(r["true_band"]) for r in cal])
    chall.cal_x, chall.cal_y = estimator.fit_calibration(cb.max(axis=1), c_arg == c_true)
    chall.min_conf = champion.min_conf
    e_champ, e_chall = evaluate(champion, hold), evaluate(chall, hold)
    ok, why = gate(e_champ, e_chall)
    decision = {"at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "data_through": last, "holdout_after": hold_start,
                "champion": {"version": champion.version, **e_champ}, "challenger": e_chall, "promoted": ok and not args.dry_run, "gate_passed": ok, "reasons": why,
                "dry_run": args.dry_run}
    print(json.dumps(decision, indent=1))
    args.log.parent.mkdir(parents=True, exist_ok=True)
    if ok and not args.dry_run:
        import subprocess
        r = subprocess.run([sys.executable, str(HERE / "train.py"), "--mode", "final", "--C", str(args.C)], check=False)
        decision["promoted"] = r.returncode == 0
        if r.returncode != 0:
            decision["reasons"].append("the production refit failed; the champion stays")
    with open(args.log, "a") as fh:
        fh.write(json.dumps(decision, separators=(",", ":")) + "\n")
    print("PROMOTED" if decision["promoted"] else "champion stays" + (": " + "; ".join(decision["reasons"]) if decision["reasons"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
