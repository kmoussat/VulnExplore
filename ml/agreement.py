#!/usr/bin/env python3
"""How often do two human scorers agree? For CVEs that carry both an NVD (Primary) and a CNA (Secondary) CVSS v3.x vector,
compare them. This is the practical ceiling for any model trained on these labels. Usage: .venv/bin/python agreement.py"""
import collections
import glob
import gzip
import json
import pathlib

from cvss import BANDS, base_score, parse_vector, severity

HERE = pathlib.Path(__file__).parent


def main() -> None:
    pairs = agree = within1 = exact = 0
    abs_err = []
    metric = collections.Counter()
    by_year = collections.defaultdict(lambda: [0, 0])
    for f in sorted(glob.glob(str(HERE / "cache" / "nvd" / "page_*.json.gz"))):
        for item in json.load(gzip.open(f))["vulnerabilities"]:
            c = item["cve"]
            prim, sec = [], []
            for key in ("cvssMetricV31", "cvssMetricV30"):
                for x in (c.get("metrics") or {}).get(key) or []:
                    v = parse_vector((x.get("cvssData") or {}).get("vectorString"))
                    if v:
                        (prim if x.get("type") == "Primary" else sec).append(v)
            if not (prim and sec):
                continue
            a, b = prim[0], sec[0]
            sa, sb = base_score(a), base_score(b)
            ba, bb = severity(sa), severity(sb)
            pairs += 1
            agree += ba == bb
            within1 += abs(BANDS.index(ba) - BANDS.index(bb)) <= 1
            exact += a == b
            abs_err.append(abs(sa - sb))
            for k in a:
                metric[k] += a[k] == b[k]
            y = c["published"][:4]
            by_year[y][0] += 1
            by_year[y][1] += ba == bb
    print(f"CVEs scored by both an NVD analyst and a CNA (v3.x): {pairs}")
    print(f"same severity band {agree / pairs:.3f} | within one band {within1 / pairs:.3f} | mean abs score difference {sum(abs_err) / len(abs_err):.2f} | identical vector {exact / pairs:.3f}")
    print("per-metric agreement:", {k: round(v / pairs, 3) for k, v in metric.items()})
    print("band agreement by year:", {y: round(a[1] / a[0], 2) for y, a in sorted(by_year.items())[-8:]})


if __name__ == "__main__":
    main()
