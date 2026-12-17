#!/usr/bin/env python3
"""Grade published estimates against the official score once one exists, and summarise the track record.

The ledger (ledger/estimates.jsonl) holds one line per estimate that was published. When a CVE later gets an official CVSS score
(found in ml/cache/cves.jsonl after refresh.py), the estimate is compared with it and one line is appended to ledger/grades.jsonl.
The official score is the first one that NVD or a CNA published: a CVSS 3.x score is compared metric by metric and by band; if only a
CVSS 4.0 score exists, only the band can be compared.
"""
import argparse
import json
import pathlib
import sys
import time

from cvss import BANDS, METRICS, base_score, parse_vector, severity

HERE = pathlib.Path(__file__).parent


def official(rec: dict):
    """(kind, band, vector or None, score) from a training record, or None when it has no usable official score yet."""
    lab = rec.get("label")
    if lab:
        y = parse_vector(lab["vec"])
        score = base_score(y)
        return "v3", severity(score), y, score, lab.get("type", "")
    v4 = rec.get("v4")
    if v4:
        return "v4", severity(v4["score"]), None, v4["score"], v4.get("type", "")
    return None


def grade_entry(entry: dict, rec: dict, now: str):
    off = official(rec)
    if off is None:
        return None
    kind, band, y, score, src_type = off
    est_vec = parse_vector(entry["vector"])
    g = {
        "cve": entry["cve"], "model": entry["model"], "graded_at": now, "est_at": entry["at"],
        "est_band": entry["band"], "est_conf": entry["conf"], "est_score": entry["score"], "est_expected": entry["expected"],
        "official": kind, "official_source": src_type, "official_band": band, "official_score": score,
        "band_correct": entry["band"] == band,
        "within_one": abs(BANDS.index(entry["band"]) - BANDS.index(band)) <= 1,
        "score_err": round(abs(entry["expected"] - score), 1),
    }
    if y is not None and est_vec is not None:
        g["metrics_correct"] = {k: est_vec[k] == y[k] for k in METRICS}
    return g


def grade_ledger(ledger: list[dict], graded: set[tuple[str, str]], records: dict[str, dict], now: str) -> list[dict]:
    out = []
    for e in ledger:
        key = (e["cve"], e["model"])
        if key in graded:
            continue
        rec = records.get(e["cve"])
        if rec is None:
            continue
        g = grade_entry(e, rec, now)
        if g:
            out.append(g)
            graded.add(key)
    return out


def summarize(grades: list[dict], pending: int = 0, min_n: int = 20) -> dict | None:
    """Track record of the published estimates. None until there are `min_n` graded estimates (a handful proves nothing)."""
    if len(grades) < min_n:
        return None
    n = len(grades)
    buckets = []
    for lo, hi in ((0.6, 0.7), (0.7, 0.8), (0.8, 0.9), (0.9, 1.01)):
        sub = [g for g in grades if lo <= g["est_conf"] < hi]
        if len(sub) >= 5:
            buckets.append({"conf_from": lo, "conf_to": min(hi, 1.0), "n": len(sub), "claimed": round(sum(g["est_conf"] for g in sub) / len(sub), 3), "band_correct": round(sum(g["band_correct"] for g in sub) / len(sub), 3)})
    v3 = [g for g in grades if g["official"] == "v3"]
    return {
        "graded": n, "pending": pending,
        "band_correct": round(sum(g["band_correct"] for g in grades) / n, 3),
        "within_one": round(sum(g["within_one"] for g in grades) / n, 3),
        "mean_score_error": round(sum(g["score_err"] for g in grades) / n, 2),
        "against_cvss3": len(v3), "against_cvss4_band_only": n - len(v3),
        "first_graded": min(g["graded_at"] for g in grades)[:10], "last_graded": max(g["graded_at"] for g in grades)[:10],
        "by_confidence": buckets,
        "models": sorted({g["model"] for g in grades}),
    }


def read_jsonl(path: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=pathlib.Path, default=HERE / "cache" / "cves.jsonl", help="training records, refreshed by refresh.py")
    ap.add_argument("--ledger", type=pathlib.Path, default=HERE / "ledger" / "estimates.jsonl")
    ap.add_argument("--grades", type=pathlib.Path, default=HERE / "ledger" / "grades.jsonl")
    args = ap.parse_args()
    ledger = read_jsonl(args.ledger)
    if not ledger:
        print("the ledger is empty: nothing has been estimated yet")
        return 0
    from refresh import read_jsonl as read_records
    records = read_records(args.records)
    grades = read_jsonl(args.grades)
    done = {(g["cve"], g["model"]) for g in grades}
    new = grade_ledger(ledger, done, records, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    if new:
        args.grades.parent.mkdir(parents=True, exist_ok=True)
        with open(args.grades, "a") as fh:
            for g in new:
                fh.write(json.dumps(g, separators=(",", ":")) + "\n")
    grades += new
    s = summarize(grades, pending=len(ledger) - len(grades))
    print(f"ledger {len(ledger)} estimates; {len(new)} newly graded; {len(grades)} graded in total; {len(ledger) - len(grades)} waiting for an official score")
    if s:
        print(f"track record: band right {s['band_correct']:.1%}, within one {s['within_one']:.1%}, mean score error {s['mean_score_error']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
