#!/usr/bin/env python3
"""Can the weakness type (CWE) be predicted from the description? Time-based evaluation, same protocol as the severity estimator."""
import json
import sys
import time
from collections import Counter

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

import estimator

ROWS = [json.loads(l) for l in open("cache/cves.jsonl")]
ROWS = [r for r in ROWS if any(c.startswith("CWE-") for c in r["cwes"])]
for r in ROWS:
    r["hosts"] = r["hosts"][: estimator.MAX_HOSTS]
TRAIN_END, VAL_END = "2025-06-30", "2025-12-31"
MIN_CLASS = int(sys.argv[1]) if len(sys.argv) > 1 else 150
tr = [r for r in ROWS if r["pub"] <= TRAIN_END]
va = [r for r in ROWS if TRAIN_END < r["pub"] <= VAL_END]
te = [r for r in ROWS if r["pub"] > VAL_END]
cnt = Counter(c for r in tr for c in set(r["cwes"]) if c.startswith("CWE-"))
classes = sorted(c for c, n in cnt.items() if n >= MIN_CLASS)
print(f"rows with a CWE: {len(ROWS)}; train {len(tr)} val {len(va)} test {len(te)}; classes with >= {MIN_CLASS} training CVEs: {len(classes)}", flush=True)
cset = set(classes)


def primary(r):
    """Training label: the rarest-in-training CWE of those we model (a specific CWE says more than a generic one), else None."""
    c = [x for x in r["cwes"] if x in cset]
    return min(c, key=lambda x: cnt[x]) if c else None


trl = [(r, primary(r)) for r in tr]
trl = [(r, y) for r, y in trl if y]
print(f"train rows with a modelled CWE: {len(trl)} of {len(tr)}", flush=True)
t0 = time.time()
vec = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=150_000, sublinear_tf=True, strip_accents="unicode", dtype=np.float32)
mv = TfidfVectorizer(min_df=3, binary=True, token_pattern=r"\S+", dtype=np.float32)
def meta(r): return " ".join("host_" + h.replace(".", "_") for h in r["hosts"])
X = hstack([vec.fit_transform([r["desc"] for r, _ in trl]), mv.fit_transform([meta(r) for r, _ in trl])]).tocsr()
clf = LogisticRegression(alpha=1.0 / 10, max_iter=60, solver="lbfgs")
clf.fit(X, [y for _, y in trl])
print(f"fitted in {time.time() - t0:.0f}s, {X.shape[1]} features", flush=True)


def predict(rows):
    Xr = hstack([vec.transform([r["desc"] for r in rows]), mv.transform([meta(r) for r in rows])]).tocsr()
    return clf.predict_proba(Xr)


def score(rows, name):
    p = predict(rows)
    order = np.argsort(-p, axis=1)[:, :3]
    top1 = np.array([clf.classes_[order[i, 0]] for i in range(len(rows))])
    n = len(rows)
    ok1 = np.array([top1[i] in rows[i]["cwes"] for i in range(n)])
    ok3 = np.array([any(clf.classes_[j] in rows[i]["cwes"] for j in order[i]) for i in range(n)])
    # only rows whose true CWEs include a modelled class count toward the headline (the others cannot be hit)
    cov = np.array([any(c in cset for c in r["cwes"]) for r in rows])
    conf = p[np.arange(n), order[:, 0]]
    print(f"{name}: n={n}; rows with a modelled CWE {cov.mean():.3f}; top-1 {ok1[cov].mean():.3f}; top-3 {ok3[cov].mean():.3f}", flush=True)
    return conf, ok1, cov


cv, ok_v, cov_v = score(va, "validation")
ct, ok_t, cov_t = score(te, "test")
cm = ct[cov_t]; om = ok_t[cov_t]
for lo in (0.3, 0.5, 0.7, 0.9):
    m = cm >= lo
    print(f"  confidence >= {lo}: share {m.mean():.3f}, top-1 right {om[m].mean():.3f}")
maj = cnt.most_common(1)[0][0]
print("majority class", maj, "accuracy on test", np.mean([maj in r["cwes"] for r in te if any(c in cset for c in r["cwes"])]))
