#!/usr/bin/env python3
"""Turn the downloaded NVD pages into one compact JSONL file for training (ml/cache/cves.jsonl).

Per CVE we keep only what exists for a brand-new, not yet scored CVE: the English description, publication date,
CWE ids and reference hostnames (CNAs usually supply these at publication), plus the label: the CVSS v3.0/v3.1 base vector.
Label preference: NVD's own assessment (type Primary), else a CNA's (Secondary); v3.1 before v3.0.
Vendor/product (CPE) is deliberately NOT kept: NVD adds it during analysis, so it is not available for the CVEs we want to score.
"""
import argparse
import glob
import gzip
import json
import pathlib
import sys
from urllib.parse import urlparse

from cvss import parse_vector

HERE = pathlib.Path(__file__).parent


def pick_label(metrics: dict):
    cands = []
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        for m in metrics.get(key) or []:
            vec = (m.get("cvssData") or {}).get("vectorString")
            parsed = parse_vector(vec)
            if parsed:
                cands.append({"vec": vec, "type": m.get("type", ""), "ver": ver, "src": m.get("source", ""), "base": (m.get("cvssData") or {}).get("baseScore")})
    if not cands:
        return None
    cands.sort(key=lambda c: (c["type"] != "Primary", c["ver"] != "3.1"))
    return cands[0]


def hosts(refs) -> list[str]:
    out = []
    for r in refs or []:
        try:
            h = urlparse(r.get("url", "")).hostname
        except ValueError:
            h = None
        if h and h not in out:
            out.append(h.lower())
    return out[:30]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pages", type=pathlib.Path, default=HERE / "cache" / "nvd")
    ap.add_argument("--out", type=pathlib.Path, default=HERE / "cache" / "cves.jsonl")
    args = ap.parse_args()
    files = sorted(glob.glob(str(args.pages / "page_*.json.gz")))
    if not files:
        print("no pages found", file=sys.stderr)
        return 1
    seen, n, labeled = set(), 0, 0
    tmp = args.out.with_suffix(".tmp")
    with open(tmp, "w") as out:
        for f in files:
            with gzip.open(f, "rb") as fh:
                doc = json.load(fh)
            for item in doc["vulnerabilities"]:
                c = item["cve"]
                cid = c["id"]
                if cid in seen:
                    continue  # pagination over a changing dataset can repeat a CVE
                seen.add(cid)
                desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
                if not desc:
                    continue
                metrics = c.get("metrics") or {}
                label = pick_label(metrics)
                any_cvss = any(metrics.get(k) for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"))
                cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d.get("value", "").startswith("CWE-")})
                rec = {"id": cid, "pub": c["published"][:10], "status": c.get("vulnStatus"), "desc": desc, "cwes": cwes,
                       "hosts": hosts(c.get("references")), "label": label, "any_cvss": any_cvss}
                out.write(json.dumps(rec, separators=(",", ":")) + "\n")
                n += 1
                labeled += label is not None
    tmp.replace(args.out)
    print(f"{len(files)} pages -> {n} CVEs ({labeled} with a CVSS v3.x vector, {n - labeled} without) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
