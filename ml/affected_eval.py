#!/usr/bin/env python3
"""Measure how well affected products and version bounds can be read from descriptions, against NVD's own CPE data.
Time-based: the product dictionary is built from CVEs published up to 2025-06-30 and tested on CVEs published after 2025-12-31."""
import json
import sys

import affected

cpe = {}
for line in open("cache/cpe.jsonl"):
    r = json.loads(line)
    cpe[r["id"]] = r
recs = {}
for line in open("cache/cves.jsonl"):
    r = json.loads(line)
    recs[r["id"]] = r
TRAIN_END, TEST_AFTER = "2025-06-30", "2025-12-31"
raw = affected.build_dictionary({i: c["cpe"] for i, c in cpe.items() if c["pub"] <= TRAIN_END})
train = [(recs[i]["desc"], {affected.norm_name(x["p"]) for x in c["cpe"]}) for i, c in cpe.items() if c["pub"] <= TRAIN_END and i in recs]
dictionary = affected.learn_precision(raw, train)
print(f"dictionary: {len(raw)} product names, {len(dictionary)} after dropping names that are mostly ordinary words", flush=True)
test = [i for i, c in cpe.items() if c["pub"] > TEST_AFTER and i in recs]
print(f"test CVEs with CPE data: {len(test)}", flush=True)

OPMAP = {"lt": "ee", "le": "ei", "ge": "si", "gt": "sx"}


def unesc(s):
    """Compare versions loosely: no escapes, no leading v, trailing .0 segments ignored (9.5 is 9.5.0)."""
    s = s.replace("\\", "").lower().lstrip("v")
    while s.endswith(".0") and s.count(".") > 1:
        s = s[:-2]
    return s


tot = {"cves": 0, "with_output": 0, "items": 0, "prod_ok": 0, "ver_checked": 0, "ver_ok": 0, "ver_anywhere": 0, "cve_prod_hit": 0, "cve_prod_gold_known": 0}
for cid in test:
    gold = cpe[cid]["cpe"]
    gprod = {affected.norm_name(c["p"]) for c in gold}
    items = affected.extract(recs[cid]["desc"], dictionary)
    tot["cves"] += 1
    known = [g for g in gprod if g in dictionary]
    if known:
        tot["cve_prod_gold_known"] += 1
    if not items:
        continue
    tot["with_output"] += 1
    pred_prod = {affected.norm_name(i["product"]) for i in items}
    if pred_prod & gprod:
        tot["cve_prod_hit"] += 1
    for it in items:
        tot["items"] += 1
        pn = affected.norm_name(it["product"])
        if pn in gprod:
            tot["prod_ok"] += 1
            tot["ver_checked"] += 1
            bounds = [(OPMAP.get(it["op"], "ver"), unesc(it["version"]))]
            g = [c for c in gold if affected.norm_name(c["p"]) == pn]
            if any(c.get(OPMAP.get(it["op"], "ver"), None) and unesc(c[OPMAP.get(it["op"], "ver")]) == unesc(it["version"]) for c in g):
                tot["ver_ok"] += 1
            if any(unesc(str(c.get(k, ""))) == unesc(it["version"]) for c in g for k in ("si", "sx", "ei", "ee", "ver")):
                tot["ver_anywhere"] += 1
t = tot
print(json.dumps(t, indent=1))
print(f"CVEs where the extractor says something: {t['with_output'] / t['cves']:.3f} of {t['cves']}")
print(f"extracted items whose product is in NVD's own product list for that CVE (precision): {t['prod_ok'] / max(1, t['items']):.3f}")
print(f"CVEs where at least one product matched, among those with output: {t['cve_prod_hit'] / max(1, t['with_output']):.3f}")
print(f"product recall (CVEs with a gold product in the dictionary where we named one right): {t['cve_prod_hit'] / max(1, t['cve_prod_gold_known']):.3f}")
print(f"version bound exactly right (same operator, same version), among items with a right product: {t['ver_ok'] / max(1, t['ver_checked']):.3f}")
print(f"version equals some NVD bound for that product (any operator): {t['ver_anywhere'] / max(1, t['ver_checked']):.3f}")

import pathlib
out = {"protocol": {"dictionary_from": f"CVEs published up to {TRAIN_END}", "tested_on": f"{t['cves']} CVEs published after {TEST_AFTER} that have NVD application CPE data"},
       "dictionary_names": len(dictionary), "cves": t["cves"], "share_with_output": round(t["with_output"] / t["cves"], 3),
       "product_precision": round(t["prod_ok"] / max(1, t["items"]), 3), "product_recall_known": round(t["cve_prod_hit"] / max(1, t["cve_prod_gold_known"]), 3),
       "version_exact": round(t["ver_ok"] / max(1, t["ver_checked"]), 3), "version_any_bound": round(t["ver_anywhere"] / max(1, t["ver_checked"]), 3)}
pathlib.Path("out").mkdir(exist_ok=True)
pathlib.Path("out/affected_eval.json").write_text(json.dumps(out, indent=1))
