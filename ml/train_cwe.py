#!/usr/bin/env python3
"""Evaluate and train the CWE estimator. --mode eval: train <= 2025-06-30, calibrate on the next six months, test on later CVEs
(test read once). --mode final: train on all but the newest six months, calibrate on those, save to models/cwe/<version>."""
import argparse
import datetime as dt
import json
import pathlib
import sys

import joblib
import numpy as np

import cwe_model as cm
import estimator
from sklearn.isotonic import IsotonicRegression

HERE = pathlib.Path(__file__).parent


def load(path):
    rows = []
    for line in open(path):
        r = json.loads(line)
        if cm.real_cwes(r["cwes"]):
            r["hosts"] = r["hosts"][: estimator.MAX_HOSTS]
            rows.append(r)
    return rows


def hits(m, rows):
    X = cm.featurize(m, rows)
    p = cm.probs(m, X)
    j = p.argmax(axis=1)
    top3 = np.argsort(-p, axis=1)[:, :3]
    ok1 = np.array([m.classes[j[i]] in rows[i]["cwes"] for i in range(len(rows))])
    ok3 = np.array([any(m.classes[k] in rows[i]["cwes"] for k in top3[i]) for i in range(len(rows))])
    return p[np.arange(len(rows)), j], ok1, ok3


def calibrate(m, rows):
    conf, ok1, _ = hits(m, rows)
    iso = IsotonicRegression(y_min=0.0, y_max=1.0, increasing=True, out_of_bounds="clip").fit(conf, ok1.astype(float))
    m.cal_x, m.cal_y = iso.X_thresholds_.tolist(), iso.y_thresholds_.tolist()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["eval", "final"], required=True)
    ap.add_argument("--data", type=pathlib.Path, default=HERE / "cache" / "cves.jsonl")
    ap.add_argument("--min-conf", type=float, default=0.6)
    ap.add_argument("--models", type=pathlib.Path, default=HERE / "models" / "cwe")
    ap.add_argument("--out", type=pathlib.Path, default=HERE / "out")
    args = ap.parse_args()
    rows = load(args.data)
    if args.mode == "eval":
        tr = [r for r in rows if r["pub"] <= "2025-06-30"]
        va = [r for r in rows if "2025-06-30" < r["pub"] <= "2025-12-31"]
        te = [r for r in rows if r["pub"] > "2025-12-31"]
        m = cm.fit(tr, "eval")
        calibrate(m, va)
        m.min_conf = args.min_conf
        covered = lambda rs: np.array([any(c in m.classes for c in r["cwes"]) for r in rs])  # noqa: E731
        conf, ok1, ok3 = hits(m, te)
        cov = covered(te)
        cc = cm.calibrated(m, conf)
        pub = cc >= m.min_conf
        rep = {"split": {"n_train": len(tr), "n_val": len(va), "n_test": len(te)}, "classes": len(m.classes),
               "test_rows_with_a_modelled_cwe": float(cov.mean()), "top1": float(ok1[cov].mean()), "top3": float(ok3[cov].mean()),
               "published": {"min_conf": m.min_conf, "coverage_of_all_test_cves": float(pub.mean()), "top1_right": float(ok1[pub & cov].mean()),
                             "note": "right means the predicted CWE is among the CWEs NVD or the CNA lists; CVEs whose CWEs are all unmodelled count as wrong here when published"},
               "published_all_rows": {"top1_right": float(ok1[pub].mean())}}
        bins = []
        for lo, hi in ((0, .5), (.5, .6), (.6, .7), (.7, .8), (.8, .9), (.9, 1.01)):
            b = (cc >= lo) & (cc < hi)
            if b.sum():
                bins.append({"claimed": round(float(cc[b].mean()), 3), "actual": round(float(ok1[b].mean()), 3), "n": int(b.sum())})
        rep["calibration"] = bins
        args.out.mkdir(exist_ok=True)
        (args.out / "cwe_eval_rolling.json").write_text(json.dumps(rep, indent=1))
        print(json.dumps(rep, indent=1))
        return 0
    ev = json.loads((args.out / "cwe_eval_rolling.json").read_text())
    last = max(r["pub"] for r in rows)
    cutoff = (dt.date.fromisoformat(last) - dt.timedelta(days=183)).isoformat()
    tr = [r for r in rows if r["pub"] <= cutoff]
    cal = [r for r in rows if r["pub"] > cutoff]
    version = "cwe-" + dt.date.today().strftime("%Y%m%d")
    m = cm.fit(tr, version)
    calibrate(m, cal)
    m.min_conf = args.min_conf
    m.notes = {"train_end": cutoff, "calibration_window": [cutoff, last], "n_calibration": len(cal), "evaluation": ev}
    d = args.models / version
    d.mkdir(parents=True, exist_ok=True)
    joblib.dump(m, d / "model.joblib", compress=3)
    cur = args.models / "current"
    if cur.is_symlink() or cur.exists():
        cur.unlink()
    cur.symlink_to(version)
    print(f"saved {d} ({(d / 'model.joblib').stat().st_size / 1e6:.1f} MB), {len(m.classes)} classes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
