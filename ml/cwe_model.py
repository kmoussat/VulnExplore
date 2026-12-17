"""Weakness-type (CWE) estimator: a multinomial logistic regression on the description text and reference hosts.

Only classes that appear in at least MIN_CLASS training CVEs are modelled; the rest are never predicted. The top-1 probability is
recalibrated (isotonic) on recent data into "the chance that the predicted CWE is among the CWEs NVD or the CNA lists", which is what
the pages quote. The CWE assigned by the CNA or NVD always wins over this estimate.
"""
import json
import re
import time
from collections import Counter
from dataclasses import dataclass, field

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS, TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from estimator import MAX_HOSTS

MIN_CLASS = 150
CWE_RE = re.compile(r"^CWE-\d+$")


def real_cwes(cwes) -> list[str]:
    return [c for c in cwes if CWE_RE.match(c)]


def host_text(hosts) -> str:
    return " ".join("host_" + h.replace(".", "_") for h in hosts[:MAX_HOSTS])


@dataclass
class CweModel:
    version: str
    trained_on: dict
    text_vec: TfidfVectorizer
    meta_vec: TfidfVectorizer
    coef: np.ndarray
    intercept: np.ndarray
    classes: list
    cal_x: list | None = None
    cal_y: list | None = None
    min_conf: float = 0.6
    notes: dict = field(default_factory=dict)
    _names: np.ndarray | None = None


def primary(cwes: list[str], cset: set, freq: Counter):
    """Training label: of the CWEs we model, the one that is rarest in training (specific says more than generic)."""
    c = [x for x in real_cwes(cwes) if x in cset]
    return min(c, key=lambda x: freq[x]) if c else None


def fit(rows, version: str, C: float = 10.0, max_iter: int = 100) -> CweModel:
    t0 = time.time()
    freq = Counter(c for r in rows for c in set(real_cwes(r["cwes"])))
    cset = {c for c, n in freq.items() if n >= MIN_CLASS}
    data = [(r, primary(r["cwes"], cset, freq)) for r in rows]
    data = [(r, y) for r, y in data if y]
    tv = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=150_000, sublinear_tf=True, strip_accents="unicode", dtype=np.float32)
    mv = TfidfVectorizer(min_df=3, binary=True, token_pattern=r"\S+", dtype=np.float32)
    X = hstack([tv.fit_transform([r["desc"] for r, _ in data]), mv.fit_transform([host_text(r["hosts"]) for r, _ in data])]).tocsr()
    clf = LogisticRegression(alpha=1.0 / C, max_iter=max_iter, solver="lbfgs")
    clf.fit(X, [y for _, y in data])
    return CweModel(version=version, trained_on={"n": len(data), "classes": len(clf.classes_), "features": X.shape[1], "min_class": MIN_CLASS, "fit_seconds": round(time.time() - t0)},
                    text_vec=tv, meta_vec=mv, coef=clf.coef_.astype(np.float32), intercept=clf.intercept_.astype(np.float64), classes=[str(c) for c in clf.classes_])


def featurize(m: CweModel, rows):
    return hstack([m.text_vec.transform([r["desc"] for r in rows]), m.meta_vec.transform([host_text(r.get("hosts", [])) for r in rows])]).tocsr()


def probs(m: CweModel, X) -> np.ndarray:
    z = np.asarray(X @ m.coef.T + m.intercept)
    z = z - z.max(axis=1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(axis=1, keepdims=True)


def calibrated(m: CweModel, p):
    return np.asarray(p, dtype=float) if not m.cal_x else np.interp(p, m.cal_x, m.cal_y)


def explain(m: CweModel, X, i: int, cls: str, top: int = 3) -> list[str]:
    if m._names is None:
        m._names = np.concatenate([m.text_vec.get_feature_names_out(), ["meta:" + n for n in m.meta_vec.get_feature_names_out()]])
    row = m.coef[m.classes.index(cls)]
    x = X[i]
    contrib = x.data * row[x.indices]
    out = []
    for j in np.argsort(-contrib)[: top * 12]:
        if contrib[j] <= 0:
            break
        name = str(m._names[x.indices[j]])
        if name.startswith("meta:") or all(w in ENGLISH_STOP_WORDS for w in name.split()):
            continue
        if any(name in o or o in name for o in out):
            continue
        out.append(name)
        if len(out) == top:
            break
    return out


def predict_rows(m: CweModel, rows, topn: int = 3, min_p: float = 0.1):
    """Per row: {'conf': calibrated chance that the top CWE is right, 'top': [{id, p}], 'why': terms for the top CWE}."""
    X = featurize(m, rows)
    p = probs(m, X)
    order = np.argsort(-p, axis=1)[:, :topn]
    conf = calibrated(m, p[np.arange(len(rows)), order[:, 0]])
    out = []
    for i in range(len(rows)):
        top = [{"id": m.classes[j], "p": round(float(p[i, j]), 3)} for j in order[i] if p[i, j] >= min_p] or [{"id": m.classes[order[i, 0]], "p": round(float(p[i, order[i, 0]]), 3)}]
        out.append({"conf": round(float(conf[i]), 3), "accept": bool(conf[i] >= m.min_conf), "top": top, "why": explain(m, X, i, top[0]["id"])})
    return out
