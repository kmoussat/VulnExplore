"""Severity estimator: predict the eight CVSS v3.x base metrics from a CVE description (plus CWE ids and reference
hosts when present), turn the per-metric probabilities into a distribution over severity bands, and explain each
metric with the terms that drove it.

Everything here is a plain linear model on TF-IDF features, so every prediction can be explained exactly: the
contribution of a term to a metric is coefficient * feature value.

Assumption stated up front: the eight metrics are treated as independent when the band distribution is computed
(the product of their marginal probabilities). They are not independent in reality, which makes the distribution
somewhat over-confident; the abstain threshold is therefore calibrated empirically on held-out data, never taken from
these numbers at face value.
"""
import itertools
import json
import re
import time
from dataclasses import dataclass, field

import numpy as np
from joblib import Parallel, delayed
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS, TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from cvss import BANDS, METRICS, VALUES, base_score, severity

MAX_HOSTS = 8  # the published records carry at most 8 reference URLs; train on the same view


def meta_text(cwes, hosts) -> str:
    return " ".join([c.replace("-", "_") for c in cwes] + ["host_" + h.replace(".", "_") for h in hosts[:MAX_HOSTS]])


@dataclass
class Model:
    version: str
    trained_on: dict
    text_vec: TfidfVectorizer
    meta_vec: TfidfVectorizer
    coefs: dict          # metric -> float32 array (n_classes or 1, n_features)
    intercepts: dict     # metric -> float64 array
    classes: dict        # metric -> list of class labels (sorted, as sklearn orders them)
    cal_x: list | None = None   # isotonic calibration of the band probability: raw -> chance the band is right
    cal_y: list | None = None
    min_conf: float = 0.6       # estimates below this calibrated confidence are not published
    notes: dict = field(default_factory=dict)

    @property
    def n_text(self) -> int:
        return len(self.text_vec.vocabulary_)


def _fit_one(X, y, C):
    m = LogisticRegression(alpha=1.0 / C, max_iter=400, solver="lbfgs")
    m.fit(X, y)
    return m


def fit(rows, version: str, C: float = 1.0, max_features: int = 150_000, min_df: int = 3, n_jobs: int = -1) -> Model:
    """rows: dicts with desc, cwes, hosts and y (metric -> value)."""
    t0 = time.time()
    tv = TfidfVectorizer(ngram_range=(1, 2), min_df=min_df, max_features=max_features, sublinear_tf=True, strip_accents="unicode", dtype=np.float32)
    mv = TfidfVectorizer(min_df=min_df, binary=True, token_pattern=r"\S+", dtype=np.float32)
    X = hstack([tv.fit_transform([r["desc"] for r in rows]), mv.fit_transform([meta_text(r["cwes"], r["hosts"]) for r in rows])]).tocsr()
    ys = {k: [r["y"][k] for r in rows] for k in METRICS}
    models = dict(zip(METRICS, Parallel(n_jobs=n_jobs)(delayed(_fit_one)(X, ys[k], C) for k in METRICS)))
    pubs = sorted(r["pub"] for r in rows)
    return Model(
        version=version,
        trained_on={"n": len(rows), "first_pub": pubs[0], "last_pub": pubs[-1], "C": C, "features": X.shape[1], "fit_seconds": round(time.time() - t0)},
        text_vec=tv, meta_vec=mv,
        coefs={k: m.coef_.astype(np.float32) for k, m in models.items()},
        intercepts={k: m.intercept_.astype(np.float64) for k, m in models.items()},
        classes={k: [str(c) for c in m.classes_] for k, m in models.items()},
    )


def featurize(model: Model, rows) -> csr_matrix:
    return hstack([
        model.text_vec.transform([r["desc"] for r in rows]),
        model.meta_vec.transform([meta_text(r.get("cwes", []), r.get("hosts", [])) for r in rows]),
    ]).tocsr()


def metric_probs(model: Model, X) -> dict:
    """metric -> (classes, probability matrix n x n_classes)."""
    out = {}
    for k in METRICS:
        z = X @ model.coefs[k].T + model.intercepts[k]
        z = np.asarray(z)
        if z.shape[1] == 1:  # binary: sklearn stores one coefficient row for classes_[1]
            p1 = 1.0 / (1.0 + np.exp(-z[:, 0]))
            p = np.column_stack([1.0 - p1, p1])
        else:
            z = z - z.max(axis=1, keepdims=True)
            e = np.exp(z)
            p = e / e.sum(axis=1, keepdims=True)
        out[k] = (model.classes[k], p)
    return out


class Combos:
    """All 2,592 value combinations of the eight metrics with their official score and band, for exact band distributions."""

    def __init__(self, classes: dict):
        self.classes = classes
        self.shape = tuple(len(classes[k]) for k in METRICS)
        scores = np.zeros(self.shape)
        for idx in itertools.product(*[range(n) for n in self.shape]):
            vec = {k: classes[k][i] for k, i in zip(METRICS, idx)}
            scores[idx] = base_score(vec)
        self.scores = scores.reshape(-1)
        band_idx = np.array([BANDS.index(severity(s)) for s in self.scores])
        self.band_matrix = np.zeros((len(self.scores), len(BANDS)))
        self.band_matrix[np.arange(len(self.scores)), band_idx] = 1.0

    def distribution(self, probs: dict, chunk: int = 4000):
        """Per row: band probabilities (n x 5) and expected score (n)."""
        n = probs[METRICS[0]][1].shape[0]
        bands = np.zeros((n, len(BANDS)))
        expected = np.zeros(n)
        for s in range(0, n, chunk):
            e = slice(s, min(n, s + chunk))
            joint = None
            for pos, k in enumerate(METRICS):
                p = probs[k][1][e]
                shape = [p.shape[0]] + [1] * len(METRICS)
                shape[pos + 1] = p.shape[1]
                p = p.reshape(shape)
                joint = p if joint is None else joint * p
            joint = joint.reshape(joint.shape[0], -1)
            bands[e] = joint @ self.band_matrix
            expected[e] = joint @ self.scores
        return bands, expected


def argmax_vector(probs: dict, i: int):
    vec, per = {}, {}
    for k in METRICS:
        classes, p = probs[k]
        j = int(np.argmax(p[i]))
        vec[k] = classes[j]
        per[k] = float(p[i][j])
    return vec, per


_NAMES: dict[int, np.ndarray] = {}


def _feature_names(model: Model) -> np.ndarray:
    """Feature names, built once per model object (rebuilding 150,000 names for every explanation made estimation very slow)."""
    key = id(model)
    if key not in _NAMES:
        _NAMES[key] = np.concatenate([model.text_vec.get_feature_names_out(), ["meta:" + n for n in model.meta_vec.get_feature_names_out()]])
    return _NAMES[key]


def explain(model: Model, X, i: int, metric: str, value: str, top: int = 4) -> list[str]:
    """Terms of this description that pushed `metric` toward `value`, strongest first (positive contribution only)."""
    cls = model.classes[metric]
    coef = model.coefs[metric]
    if coef.shape[0] == 1:
        row = coef[0] if cls.index(value) == 1 else -coef[0]
    else:
        row = coef[cls.index(value)]
    x = X[i]
    contrib = x.data * row[x.indices]
    order = np.argsort(-contrib)
    names = _feature_names(model)
    out = []
    for j in order[: top * 12]:
        if contrib[j] <= 0:
            break
        name = str(names[x.indices[j]])
        if name.startswith("meta:"):
            # the weakness type is a real, human reason; the reporting host is only a statistical cue, so it is not shown
            m = re.fullmatch(r"meta:cwe_(\d+)", name)
            if not m:
                continue
            name = f"weakness type CWE-{m.group(1)}"
        elif all(w in ENGLISH_STOP_WORDS for w in name.split()):
            continue  # "the", "can be": no information for a reader
        # a term that only repeats a stronger one (for example "remote" and "remote attacker") adds nothing
        if any(name in o or o in name for o in out):
            continue
        out.append(name)
        if len(out) == top:
            break
    return out


def fit_calibration(band_p: np.ndarray, hit: np.ndarray):
    """Isotonic map from the raw top-band probability to the observed chance that the band is right, fitted on held-out data."""
    from sklearn.isotonic import IsotonicRegression
    iso = IsotonicRegression(y_min=0.0, y_max=1.0, increasing=True, out_of_bounds="clip")
    iso.fit(band_p, hit.astype(float))
    return iso.X_thresholds_.tolist(), iso.y_thresholds_.tolist()


def calibrated(model: Model, band_p):
    if not model.cal_x:
        return np.asarray(band_p, dtype=float)
    return np.interp(band_p, model.cal_x, model.cal_y)


def estimate_rows(model: Model, rows, combos: Combos | None = None, with_explanations: bool = True):
    """One estimate dict per row (a row needs desc, optional cwes and hosts). Does not apply the abstain threshold."""
    combos = combos or Combos(model.classes)
    X = featurize(model, rows)
    probs = metric_probs(model, X)
    bands, expected = combos.distribution(probs)
    out = []
    conf = calibrated(model, bands.max(axis=1))
    for i in range(len(rows)):
        vec, per = argmax_vector(probs, i)
        b = int(np.argmax(bands[i]))
        est = {
            "band": BANDS[b],
            "band_p": round(float(bands[i][b]), 4),
            "conf": round(float(conf[i]), 3),
            "accept": bool(conf[i] >= model.min_conf),
            "bands": {BANDS[j]: round(float(bands[i][j]), 4) for j in range(len(BANDS)) if bands[i][j] >= 0.005},
            "expected": round(float(expected[i]), 1),
            "vector": "CVSS:3.1/" + "/".join(f"{k}:{vec[k]}" for k in METRICS),
            "vector_score": base_score(vec),
            "metrics": {k: {"v": vec[k], "p": round(per[k], 3)} for k in METRICS},
        }
        if with_explanations:
            for k in METRICS:
                est["metrics"][k]["why"] = explain(model, X, i, k, vec[k])
        out.append(est)
    return out


def calibrate_threshold(band_p: np.ndarray, hit: np.ndarray, target: float, min_coverage: float = 0.05):
    """Smallest band-probability threshold whose accepted predictions reach `target` band accuracy on this (held-out) data.
    Returns (threshold or None, coverage, accuracy). None means the target is not reachable with at least `min_coverage`."""
    order = np.argsort(-band_p)
    sp, sh = band_p[order], hit[order].astype(float)
    cum = np.cumsum(sh) / np.arange(1, len(sh) + 1)
    ok = np.where((cum >= target) & (np.arange(1, len(sh) + 1) >= max(1, int(min_coverage * len(sh)))))[0]
    if len(ok) == 0:
        return None, 0.0, 0.0
    k = int(ok[-1])
    return float(sp[k]), (k + 1) / len(sh), float(cum[k])


def model_summary(model: Model) -> str:
    return json.dumps({"version": model.version, "trained_on": model.trained_on, "min_conf": model.min_conf}, default=str)
