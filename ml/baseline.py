#!/usr/bin/env python3
"""Baseline: predict the eight CVSS v3.x base metrics from a CVE description, then derive the official score.

Honest-evaluation rules built in:
- time-based split (train on older CVEs, validate on the next year, test on the most recent) because the use case is brand-new CVEs;
- the TF-IDF vocabulary and the models see the training split only;
- the test split is used once, after the settings were chosen on validation;
- every number is compared with a naive baseline (most common value per metric);
- accuracy is also reported separately for labels from NVD analysts (Primary) and from CNAs (Secondary).
"""
import argparse
import json
import pathlib
import random
import sys
import time
from collections import Counter

import numpy as np
from joblib import Parallel, delayed
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score

from cvss import BANDS, METRICS, VALUES, base_score, parse_vector, severity

HERE = pathlib.Path(__file__).parent


def load(path):
    rows = []
    with open(path) as fh:
        for line in fh:
            r = json.loads(line)
            if r["label"]:
                r["y"] = parse_vector(r["label"]["vec"])
                rows.append(r)
    return rows


def split(rows, train_end, val_end, smoke):
    if smoke:  # code-path check on a tiny partial download only; NOT a result
        rnd = random.Random(0)
        rnd.shuffle(rows)
        k = len(rows)
        return rows[: int(k * 0.6)], rows[int(k * 0.6): int(k * 0.8)], rows[int(k * 0.8):]
    tr = [r for r in rows if r["pub"] <= train_end]
    va = [r for r in rows if train_end < r["pub"] <= val_end]
    te = [r for r in rows if r["pub"] > val_end]
    return tr, va, te


def meta_text(r):
    return " ".join([c.replace("-", "_") for c in r["cwes"]] + ["host_" + h.replace(".", "_") for h in r["hosts"]])


def fit_metric(X, y, C):
    m = LogisticRegression(alpha=1.0 / C, max_iter=400, solver="lbfgs")
    m.fit(X, y)
    return m


def predict_all(models, X):
    """Per metric: (classes, probability matrix)."""
    return {k: (m.classes_, m.predict_proba(X)) for k, m in models.items()}


def decode(probs, i):
    vec, conf = {}, 1.0
    for k in METRICS:
        classes, p = probs[k]
        j = int(np.argmax(p[i]))
        vec[k] = classes[j]
        conf *= float(p[i][j])
    return vec, conf


def evaluate(rows, probs, majority):
    n = len(rows)
    out = {"n": n, "metrics": {}}
    for k in METRICS:
        yt = [r["y"][k] for r in rows]
        classes, p = probs[k]
        yp = [classes[int(np.argmax(p[i]))] for i in range(n)]
        out["metrics"][k] = {
            "accuracy": float(np.mean([a == b for a, b in zip(yt, yp)])),
            "macro_f1": float(f1_score(yt, yp, average="macro")),
            "majority_accuracy": float(np.mean([a == majority[k] for a in yt])),
        }
    exact, band_ok, within1, abs_err, maj_abs_err, maj_band = 0, 0, 0, [], [], 0
    maj_vec = dict(majority)
    maj_score = base_score(maj_vec)
    confs, band_hits = [], []
    for i, r in enumerate(rows):
        vec, conf = decode(probs, i)
        true_score = base_score(r["y"])
        ps = base_score(vec)
        tb, pb = severity(true_score), severity(ps)
        exact += vec == r["y"]
        hit = tb == pb
        band_ok += hit
        within1 += abs(BANDS.index(tb) - BANDS.index(pb)) <= 1
        abs_err.append(abs(true_score - ps))
        maj_abs_err.append(abs(true_score - maj_score))
        maj_band += tb == severity(maj_score)
        confs.append(conf)
        band_hits.append(hit)
    out.update({
        "vector_exact_match": exact / n,
        "severity_band_accuracy": band_ok / n,
        "severity_within_one_band": within1 / n,
        "score_mae": float(np.mean(abs_err)),
        "majority_vector_score": maj_score,
        "majority_band_accuracy": maj_band / n,
        "majority_score_mae": float(np.mean(maj_abs_err)),
    })
    order = np.argsort(-np.array(confs))
    curve = []
    for frac in (1.0, 0.8, 0.6, 0.4, 0.2):
        idx = order[: max(1, int(n * frac))]
        curve.append({"coverage": frac, "min_confidence": float(np.array(confs)[idx].min()), "band_accuracy": float(np.mean(np.array(band_hits)[idx]))})
    out["confidence_curve"] = curve
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=pathlib.Path, default=HERE / "cache" / "cves.jsonl")
    ap.add_argument("--train-end", default="2023-12-31")
    ap.add_argument("--val-end", default="2024-12-31")
    ap.add_argument("--features", choices=["text", "text+meta"], default="text")
    ap.add_argument("--smoke", action="store_true", help="random split on a partial download: code-path check only, NOT a result")
    ap.add_argument("--max-features", type=int, default=300_000)
    ap.add_argument("--cs", default="2,10,40")
    ap.add_argument("--out", type=pathlib.Path, default=HERE / "out")
    args = ap.parse_args()
    t0 = time.time()
    rows = load(args.data)
    tr, va, te = split(rows, args.train_end, args.val_end, args.smoke)
    print(f"labelled CVEs: {len(rows)}  train {len(tr)}  val {len(va)}  test {len(te)}", flush=True)
    if min(len(tr), len(va), len(te)) < 50:
        print("a split is too small to evaluate", file=sys.stderr)
        return 1

    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=args.max_features, sublinear_tf=True, strip_accents="unicode", dtype=np.float32)
    Xtr = vec.fit_transform([r["desc"] for r in tr])
    Xva, Xte = vec.transform([r["desc"] for r in va]), vec.transform([r["desc"] for r in te])
    if args.features == "text+meta":
        mv = TfidfVectorizer(min_df=3, binary=True, token_pattern=r"\S+", dtype=np.float32)
        Xtr = hstack([Xtr, mv.fit_transform([meta_text(r) for r in tr])]).tocsr()
        Xva = hstack([Xva, mv.transform([meta_text(r) for r in va])]).tocsr()
        Xte = hstack([Xte, mv.transform([meta_text(r) for r in te])]).tocsr()
    print(f"features: {Xtr.shape[1]}  ({time.time() - t0:.0f}s)", flush=True)

    majority = {k: Counter(r["y"][k] for r in tr).most_common(1)[0][0] for k in METRICS}
    ytr = {k: [r["y"][k] for r in tr] for k in METRICS}

    # choose C on validation (mean accuracy over the eight metrics); the test split is untouched here
    best_c, best_acc, val_scores = None, -1, {}
    for c in [float(x) for x in args.cs.split(",")]:
        models = dict(zip(METRICS, Parallel(n_jobs=-1)(delayed(fit_metric)(Xtr, ytr[k], c) for k in METRICS)))
        ev = evaluate(va, predict_all(models, Xva), majority)
        acc = float(np.mean([ev["metrics"][k]["accuracy"] for k in METRICS]))
        val_scores[c] = {"mean_metric_accuracy": acc, "severity_band_accuracy": ev["severity_band_accuracy"]}
        print(f"C={c}: val mean metric accuracy {acc:.4f}, band accuracy {ev['severity_band_accuracy']:.4f} ({time.time() - t0:.0f}s)", flush=True)
        if acc > best_acc:
            best_c, best_acc, best_models = c, acc, models

    probs_te = predict_all(best_models, Xte)
    report = {"smoke": args.smoke, "features": args.features, "chosen_C": best_c, "validation": val_scores,
              "split": {"train_end": args.train_end, "val_end": args.val_end, "n_train": len(tr), "n_val": len(va), "n_test": len(te)},
              "majority_vector": majority, "test_all": evaluate(te, probs_te, majority)}
    for kind in ("Primary", "Secondary"):
        idx = [i for i, r in enumerate(te) if r["label"]["type"] == kind]
        if len(idx) >= 30:
            sub = {k: (probs_te[k][0], probs_te[k][1][idx]) for k in METRICS}
            report[f"test_{kind.lower()}_labels"] = evaluate([te[i] for i in idx], sub, majority)
    # sanity: the strongest terms for attack vector and user interaction (are the models learning sensible things?)
    names = np.array(vec.get_feature_names_out())
    top = {}
    for k in ("AV", "UI", "S"):
        m = best_models[k]
        for ci, cl in enumerate(m.classes_):
            coef = m.coef_[ci] if len(m.classes_) > 2 else (m.coef_[0] if ci == 1 else -m.coef_[0])
            top[f"{k}={cl}"] = names[np.argsort(-coef[: len(names)])[:10]].tolist()
    report["top_terms"] = top
    args.out.mkdir(parents=True, exist_ok=True)
    name = f"baseline_{args.features.replace('+', '_')}{'_SMOKE' if args.smoke else ''}.json"
    (args.out / name).write_text(json.dumps(report, indent=1, default=str))
    t = report["test_all"]
    print(f"\nTEST n={t['n']}  band acc {t['severity_band_accuracy']:.3f} (majority {t['majority_band_accuracy']:.3f})  "
          f"within-1 {t['severity_within_one_band']:.3f}  MAE {t['score_mae']:.2f} (majority {t['majority_score_mae']:.2f})  exact vector {t['vector_exact_match']:.3f}")
    for k in METRICS:
        m = t["metrics"][k]
        print(f"  {k}: acc {m['accuracy']:.3f} (majority {m['majority_accuracy']:.3f})  macroF1 {m['macro_f1']:.3f}")
    print(f"report: {args.out / name}  ({time.time() - t0:.0f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
