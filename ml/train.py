#!/usr/bin/env python3
"""Train and evaluate the severity estimator (estimator.py).

--mode eval   time-based split: fit on CVEs published up to --train-end, choose the abstain threshold on the next
              year (--val-end), report on everything after (the test set is read once, after the threshold is fixed).
--mode final  fit on every labelled CVE and save the model for estimate.py, using the threshold from the last eval run.

Compared with: the most common band, and the band of the per-metric most likely vector.
"""
import argparse
import datetime as dt
import json
import pathlib
import sys
import time

import joblib
import numpy as np

import estimator
from cvss import BANDS, METRICS, base_score, parse_vector, severity

HERE = pathlib.Path(__file__).parent


def load(path):
    rows = []
    with open(path) as fh:
        for line in fh:
            r = json.loads(line)
            if r["label"]:
                r["y"] = parse_vector(r["label"]["vec"])
                r["true_band"] = severity(base_score(r["y"]))
                r["hosts"] = r["hosts"][: estimator.MAX_HOSTS]
                rows.append(r)
    return rows


def band_stats(model, rows, combos):
    """Per row: band probabilities, argmax-band, argmax-vector band."""
    X = estimator.featurize(model, rows)
    probs = estimator.metric_probs(model, X)
    bands, expected = combos.distribution(probs)
    arg_band = np.argmax(bands, axis=1)
    vec_band = []
    for i in range(len(rows)):
        vec, _ = estimator.argmax_vector(probs, i)
        vec_band.append(BANDS.index(severity(base_score(vec))))
    return bands, expected, arg_band, np.array(vec_band)


def calibration(band_p, hit, edges=(0.0, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0001)):
    out = []
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (band_p >= lo) & (band_p < hi)
        if m.sum():
            out.append({"p_range": [lo, round(min(hi, 1.0), 2)], "n": int(m.sum()), "predicted": round(float(band_p[m].mean()), 3), "actual": round(float(hit[m].mean()), 3)})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["eval", "final"], required=True)
    ap.add_argument("--data", type=pathlib.Path, default=HERE / "cache" / "cves.jsonl")
    ap.add_argument("--train-end", default="2023-12-31")
    ap.add_argument("--val-end", default="2024-12-31")
    ap.add_argument("--C", type=float, default=1.0)
    ap.add_argument("--min-conf", type=float, default=0.60, help="publish an estimate only when its calibrated chance of having the right band is at least this")
    ap.add_argument("--tag", default="", help="suffix for the evaluation report name (for example rolling)")
    ap.add_argument("--out", type=pathlib.Path, default=HERE / "out")
    ap.add_argument("--models", type=pathlib.Path, default=HERE / "models")
    args = ap.parse_args()
    t0 = time.time()
    rows = load(args.data)
    print(f"labelled CVEs: {len(rows)}", flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    eval_path = args.out / ("estimator_eval_" + args.tag + ".json" if args.tag else "estimator_eval.json")

    if args.mode == "eval":
        tr = [r for r in rows if r["pub"] <= args.train_end]
        va = [r for r in rows if args.train_end < r["pub"] <= args.val_end]
        te = [r for r in rows if r["pub"] > args.val_end]
        print(f"train {len(tr)}  val {len(va)}  test {len(te)}", flush=True)
        model = estimator.fit(tr, version="eval", C=args.C)
        print(f"fitted ({time.time() - t0:.0f}s), features {model.trained_on['features']}", flush=True)
        combos = estimator.Combos(model.classes)
        vb, _, va_arg, va_vec = band_stats(model, va, combos)
        va_true = np.array([BANDS.index(r["true_band"]) for r in va])
        va_p = vb.max(axis=1)
        cal_x, cal_y = estimator.fit_calibration(va_p, va_arg == va_true)
        model.cal_x, model.cal_y, model.min_conf = cal_x, cal_y, args.min_conf
        print(f"validation: argmax-band acc {np.mean(va_arg == va_true):.3f}, argmax-vector-band acc {np.mean(va_vec == va_true):.3f}", flush=True)

        tb, texp, te_arg, te_vec = band_stats(model, te, combos)
        te_true = np.array([BANDS.index(r["true_band"]) for r in te])
        te_p = tb.max(axis=1)
        hit = te_arg == te_true
        te_conf = estimator.calibrated(model, te_p)
        maj = max(set(r["true_band"] for r in tr), key=[r["true_band"] for r in tr].count)
        report = {
            "split": {"train_end": args.train_end, "val_end": args.val_end, "n_train": len(tr), "n_val": len(va), "n_test": len(te)},
            "C": args.C, "min_conf": args.min_conf,
            "validation": {"argmax_band_accuracy": float(np.mean(va_arg == va_true)), "argmax_vector_band_accuracy": float(np.mean(va_vec == va_true))},
            "cal_x": cal_x, "cal_y": cal_y,
            "test": {
                "n": len(te),
                "majority_band": maj, "majority_band_accuracy": float(np.mean([r["true_band"] == maj for r in te])),
                "argmax_band_accuracy": float(np.mean(hit)),
                "argmax_vector_band_accuracy": float(np.mean(te_vec == te_true)),
                "within_one_band": float(np.mean(np.abs(te_arg - te_true) <= 1)),
                "expected_score_mae": float(np.mean([abs(base_score(r["y"]) - e) for r, e in zip(te, texp)])),
                "calibration_raw": calibration(te_p, hit),
                "calibration_after": calibration(te_conf, hit),
            },
        }
        acc_mask = te_conf >= args.min_conf
        report["test"]["at_min_conf"] = {"min_conf": args.min_conf, "coverage": float(acc_mask.mean()), "n": int(acc_mask.sum()),
                                         "band_accuracy": float(hit[acc_mask].mean()) if acc_mask.any() else None,
                                         "within_one_band": float(np.mean(np.abs(te_arg[acc_mask] - te_true[acc_mask]) <= 1)) if acc_mask.any() else None}
        for kind in ("Primary", "Secondary"):
            idx = np.array([i for i, r in enumerate(te) if r["label"]["type"] == kind])
            if len(idx) >= 30:
                report["test"][f"labels_{kind.lower()}"] = {"n": int(len(idx)), "argmax_band_accuracy": float(np.mean(hit[idx]))}
        eval_path.write_text(json.dumps(report, indent=1))
        t = report["test"]
        print(f"\nTEST n={t['n']}: argmax-band acc {t['argmax_band_accuracy']:.3f} | argmax-vector band {t['argmax_vector_band_accuracy']:.3f} | majority {t['majority_band_accuracy']:.3f} | within one band {t['within_one_band']:.3f} | expected-score MAE {t['expected_score_mae']:.2f}")
        a = t["at_min_conf"]
        print(f"published only if calibrated confidence >= {args.min_conf}: coverage {a['coverage']:.3f}, band accuracy {a['band_accuracy']:.3f}, within one band {a['within_one_band']:.3f}")
        print("calibration before (raw top-band probability) and after isotonic calibration:")
        for c in t["calibration_raw"]:
            print(f"  raw predicted {c['predicted']:.2f}  actual {c['actual']:.2f}  n={c['n']}")
        for c in t["calibration_after"]:
            print(f"  calibrated    {c['predicted']:.2f}  actual {c['actual']:.2f}  n={c['n']}")
        print(f"report: {eval_path}  ({time.time() - t0:.0f}s)")
        return 0

    # final: fit on everything except the newest ~6 months, calibrate the confidence on those months (the same protocol
    # as the 'rolling' evaluation, so the published numbers describe how this model is actually used)
    rolling = args.out / "estimator_eval_rolling.json"
    if not rolling.exists():
        print("run the rolling evaluation first (--mode eval --train-end 2025-06-30 --val-end 2025-12-31 --tag rolling): its numbers go on the model card", file=sys.stderr)
        return 1
    ev = json.loads(rolling.read_text())
    last = max(r["pub"] for r in rows)
    cutoff = (dt.date.fromisoformat(last) - dt.timedelta(days=183)).isoformat()
    tr = [r for r in rows if r["pub"] <= cutoff]
    cal = [r for r in rows if r["pub"] > cutoff]
    version = "est-" + dt.date.today().strftime("%Y%m%d")
    model = estimator.fit(tr, version=version, C=args.C)
    combos = estimator.Combos(model.classes)
    cb, _, c_arg, _ = band_stats(model, cal, combos)
    c_true = np.array([BANDS.index(r["true_band"]) for r in cal])
    model.cal_x, model.cal_y = estimator.fit_calibration(cb.max(axis=1), c_arg == c_true)
    model.min_conf = args.min_conf
    model.notes = {"train_end": cutoff, "calibration_window": [cutoff, last], "n_calibration": len(cal),
                   "evaluation_protocol": ev["split"], "evaluation_test": ev["test"]}
    d = args.models / version
    d.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, d / "model.joblib", compress=3)
    (d / "card.json").write_text(json.dumps({"version": version, "trained_on": model.trained_on, "min_conf": model.min_conf, "evaluation": model.notes}, indent=1, default=str))
    cur = args.models / "current"
    if cur.is_symlink() or cur.exists():
        cur.unlink()
    cur.symlink_to(version)
    print(f"saved {d}  ({(d / 'model.joblib').stat().st_size / 1e6:.1f} MB, {time.time() - t0:.0f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
