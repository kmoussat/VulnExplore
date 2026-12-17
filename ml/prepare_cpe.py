#!/usr/bin/env python3
"""Extract affected-product ground truth (vendor, product, version bounds from NVD's CPE configurations) per CVE into cache/cpe.jsonl.
Used to learn which product names exist and to measure how well versions and products can be read out of descriptions."""
import glob
import gzip
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).parent


def cpe_rows(configs: list) -> list[dict]:
    seen, out = set(), []
    for conf in configs or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable") or "criteria" not in m:
                    continue
                p = m["criteria"].split(":")
                if len(p) < 6 or p[0] != "cpe" or p[2] != "a":
                    continue  # applications only: hardware and operating systems are named differently in text
                row = {"v": p[3], "p": p[4]}
                if p[5] not in ("*", "-"):
                    row["ver"] = p[5]
                for src, short in (("versionStartIncluding", "si"), ("versionStartExcluding", "sx"), ("versionEndIncluding", "ei"), ("versionEndExcluding", "ee")):
                    if m.get(src):
                        row[short] = m[src]
                key = json.dumps(row, sort_keys=True)
                if key not in seen:
                    seen.add(key)
                    out.append(row)
    return out[:200]


def main() -> int:
    files = sorted(glob.glob(str(HERE / "cache" / "nvd" / "page_*.json.gz")))
    n = with_cpe = 0
    seen = set()
    tmp = HERE / "cache" / "cpe.tmp"
    with open(tmp, "w") as out:
        for f in files:
            with gzip.open(f, "rb") as fh:
                doc = json.load(fh)
            for item in doc["vulnerabilities"]:
                c = item["cve"]
                if c["id"] in seen:
                    continue
                seen.add(c["id"])
                rows = cpe_rows(c.get("configurations"))
                n += 1
                if rows:
                    with_cpe += 1
                    out.write(json.dumps({"id": c["id"], "pub": c["published"][:10], "cpe": rows}, separators=(",", ":")) + "\n")
    tmp.replace(HERE / "cache" / "cpe.jsonl")
    print(f"{n} CVEs, {with_cpe} with application CPE data")
    return 0


if __name__ == "__main__":
    sys.exit(main())
