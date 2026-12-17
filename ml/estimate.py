#!/usr/bin/env python3
"""Add severity estimates to a published data directory.

Reads fresh/ (recent CVEs) from the data directory, estimates a CVSS v3 severity for every CVE that has NO CVSS 3.x/4.0
score from anyone yet (state "none"), keeps the estimates whose calibrated confidence reaches the model's minimum, and writes
estimates/<day>.json and estimates/index.json next to the rest of the data, updating manifest.json.

Estimates are only ever published for unscored CVEs. When an official score appears the CVE drops out of the next run,
and the estimate it had is graded against the official score (grade.py, via the ledger).
"""
import argparse
import datetime as dt
import json
import pathlib
import sys
from urllib.parse import urlparse

import joblib

import cwe_model
import estimator
import affected
import grade

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "pipeline" / "src"))
from vulnexplore_pipeline import publish  # noqa: E402

NOTICE = ("Estimated severity: produced by a statistical model from the CVE text, not by NVD, the CNA or any other scorer. "
          "It can be wrong, and it is replaced by the official score as soon as one exists.")
KEEP_WHY = 4
INFERRED_NOTICE = ("Inferred, not official: the weakness type (CWE) is estimated by a statistical model and the affected products and versions are read "
                   "out of the description by pattern matching. Both can be wrong or incomplete; the CWE and product data that NVD or the CNA publishes always wins.")
MIN_PRODUCT_PRECISION = 0.6


def _hosts(refs):
    out = []
    for u in refs or []:
        try:
            h = urlparse(u).hostname
        except ValueError:
            h = None
        if h and h.lower() not in out:
            out.append(h.lower())
    return out


def build_estimates(model, fresh: dict[str, dict], combos=None) -> tuple[dict[str, dict], dict]:
    """fresh: CVE -> record from fresh/<day>.json. Returns ({CVE: published estimate}, stats)."""
    cand = [(cid, r) for cid, r in sorted(fresh.items()) if r.get("state") == "none" and r.get("desc")]
    rows = [{"desc": r["desc"], "cwes": r.get("cwes", []), "hosts": _hosts(r.get("refs"))} for _, r in cand]
    ests = estimator.estimate_rows(model, rows, combos) if rows else []
    out = {}
    for (cid, _), e in zip(cand, ests):
        if not e["accept"]:
            continue
        out[cid] = {
            "band": e["band"], "conf": e["conf"], "expected": e["expected"], "bands": e["bands"],
            "vector": e["vector"], "score": e["vector_score"],
            "metrics": {k: {"v": m["v"], "p": m["p"], "why": m["why"][:KEEP_WHY]} for k, m in e["metrics"].items()},
        }
    return out, {"candidates": len(cand), "published": len(out)}


def build_inferred(cwe, dictionary: dict | None, fresh: dict[str, dict]) -> tuple[dict[str, dict], dict]:
    """CWE estimates for CVEs that list no CWE yet, and products/versions read from descriptions of CVEs for which NVD lists no products yet."""
    out: dict[str, dict] = {}
    stats = {"cwe": 0, "affected": 0}
    if cwe is not None:
        cand = [(cid, r) for cid, r in sorted(fresh.items()) if not cwe_model.real_cwes(r.get("cwes", [])) and r.get("desc")]
        rows = [{"desc": r["desc"], "hosts": _hosts(r.get("refs"))} for _, r in cand]
        for (cid, _), p in zip(cand, cwe_model.predict_rows(cwe, rows) if rows else []):
            if p["accept"]:
                out.setdefault(cid, {})["cwe"] = {"conf": p["conf"], "top": p["top"], "why": p["why"]}
                stats["cwe"] += 1
    if dictionary:
        for cid, r in sorted(fresh.items()):
            if r.get("products") or not r.get("desc"):
                continue
            items = [i for i in affected.extract(r["desc"], dictionary)
                     if (dictionary.get(affected.norm_name(i["product"])) or {}).get("precision") is None
                     or dictionary[affected.norm_name(i["product"])]["precision"] >= MIN_PRODUCT_PRECISION]
            if items:
                out.setdefault(cid, {})["affected"] = items
                stats["affected"] += 1
    return out, stats


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=pathlib.Path, required=True, help="published data directory (data/v1)")
    ap.add_argument("--model", type=pathlib.Path, default=HERE / "models" / "current" / "model.joblib")
    ap.add_argument("--cwe-model", type=pathlib.Path, default=HERE / "models" / "cwe" / "current" / "model.joblib")
    ap.add_argument("--affected-dict", type=pathlib.Path, default=HERE / "models" / "affected" / "current" / "dictionary.json")
    ap.add_argument("--ledger", type=pathlib.Path, default=HERE / "ledger" / "estimates.jsonl")
    args = ap.parse_args()
    if not (args.data / "fresh" / "index.json").exists():
        print("no fresh/ data to estimate (run the pipeline with --fresh-days)", file=sys.stderr)
        return 1
    model = joblib.load(args.model)  # our own artifact; never load a model file from an untrusted source
    index = json.loads((args.data / "fresh" / "index.json").read_text())
    fresh: dict[str, dict] = {}
    for d in index["days"]:
        fresh.update(json.loads((args.data / "fresh" / f"{d['date']}.json").read_text()))
    estimates, stats = build_estimates(model, fresh)

    by_day: dict[str, dict] = {}
    for cid, e in estimates.items():
        by_day.setdefault(fresh[cid]["published"][:10], {})[cid] = e
    files, days = {}, []
    for date, group in sorted(by_day.items(), reverse=True):
        blob = publish.dumps(group)
        files[f"estimates/{date}.json"] = blob
        days.append({"date": date, "count": len(group), "bytes": len(blob)})
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    card = {"version": model.version, "trained_on": model.trained_on, "min_conf": model.min_conf,
            "calibration_window": model.notes.get("calibration_window"), "evaluation": model.notes.get("evaluation_test", {}).get("at_min_conf"),
            "evaluation_protocol": model.notes.get("evaluation_protocol")}
    grades_path = args.ledger.parent / "grades.jsonl"
    grades = grade.read_jsonl(grades_path)
    ledger_n = len(grade.read_jsonl(args.ledger))
    track = grade.summarize(grades, pending=max(0, ledger_n - len(grades)))
    index_doc = {"model": card, "notice": NOTICE, "generated_at": now, "days": days}
    if track:
        index_doc["track_record"] = track
    files["estimates/index.json"] = publish.dumps(index_doc)

    # ledger: one line per (CVE, model version), so each estimate can be graded later against the official score
    args.ledger.parent.mkdir(parents=True, exist_ok=True)
    seen = set()
    if args.ledger.exists():
        for line in args.ledger.read_text().splitlines():
            r = json.loads(line)
            seen.add((r["cve"], r["model"]))
    new = 0
    with open(args.ledger, "a") as fh:
        for cid, e in sorted(estimates.items()):
            if (cid, model.version) in seen:
                continue
            fh.write(json.dumps({"cve": cid, "model": model.version, "at": now, "published": fresh[cid]["published"][:10], "band": e["band"], "conf": e["conf"], "vector": e["vector"], "score": e["score"], "expected": e["expected"]}, separators=(",", ":")) + "\n")
            new += 1

    cwe = joblib.load(args.cwe_model) if args.cwe_model.exists() else None  # our own artifact
    dictionary = json.loads(args.affected_dict.read_text()) if args.affected_dict.exists() else None
    inferred, istats = build_inferred(cwe, dictionary, fresh)
    ifiles, idays, by_iday = {}, [], {}
    for cid, e in inferred.items():
        by_iday.setdefault(fresh[cid]["published"][:10], {})[cid] = e
    for date, group in sorted(by_iday.items(), reverse=True):
        blob = publish.dumps(group)
        ifiles[f"inferred/{date}.json"] = blob
        idays.append({"date": date, "count": len(group), "bytes": len(blob)})
    if cwe is not None or dictionary:
        cards = {}
        if cwe is not None:
            cards["cwe"] = {"version": cwe.version, "min_conf": cwe.min_conf, "trained_on": cwe.trained_on, "calibration_window": cwe.notes.get("calibration_window"),
                            "evaluation": {k: cwe.notes.get("evaluation", {}).get(k) for k in ("top1", "top3", "published", "split")}}
        if dictionary:
            card_path = args.affected_dict.parent / "card.json"
            cards["affected"] = json.loads(card_path.read_text()) if card_path.exists() else {}
        ifiles["inferred/index.json"] = publish.dumps({"models": cards, "notice": INFERRED_NOTICE, "generated_at": now, "days": idays})
    files.update(ifiles)

    publish.add_files(args.data, files, sources={**({"inferred": {"cwe": istats["cwe"], "affected": istats["affected"], "notice": INFERRED_NOTICE}} if ifiles else {}), "estimates": {"count": len(estimates), "model": model.version, "min_conf": model.min_conf, "notice": NOTICE, **stats}},
                      extra={"estimate_days": sorted(by_day), **({"inferred_days": sorted(by_iday)} if ifiles else {})}, replace_prefix=("estimates/", "inferred/"))
    print(f"inferred: CWE for {istats['cwe']} CVEs, affected products for {istats['affected']} CVEs")
    print(f"estimates: {stats['published']} published of {stats['candidates']} unscored CVEs (model {model.version}, min confidence {model.min_conf}); ledger +{new}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
