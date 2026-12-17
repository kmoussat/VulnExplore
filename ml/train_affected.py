#!/usr/bin/env python3
"""Build the production product dictionary for affected.py from all NVD CPE data to date, with the precision of every name measured on
the same data. Writes models/affected/<version>/dictionary.json (+ card with the held-out evaluation from affected_eval.py)."""
import datetime as dt
import json
import pathlib
import sys

import affected

HERE = pathlib.Path(__file__).parent


def main() -> int:
    ev_path = HERE / "out" / "affected_eval.json"
    if not ev_path.exists():
        print("run affected_eval.py first: its held-out numbers go into the card", file=sys.stderr)
        return 1
    cpe = {}
    for line in open(HERE / "cache" / "cpe.jsonl"):
        r = json.loads(line)
        cpe[r["id"]] = r
    recs = {}
    for line in open(HERE / "cache" / "cves.jsonl"):
        r = json.loads(line)
        recs[r["id"]] = r
    raw = affected.build_dictionary({i: c["cpe"] for i, c in cpe.items()})
    train = [(recs[i]["desc"], {affected.norm_name(x["p"]) for x in c["cpe"]}) for i, c in cpe.items() if i in recs]
    d = affected.learn_precision(raw, train)
    version = "aff-" + dt.date.today().strftime("%Y%m%d")
    out = HERE / "models" / "affected" / version
    out.mkdir(parents=True, exist_ok=True)
    (out / "dictionary.json").write_text(json.dumps(d, separators=(",", ":"), sort_keys=True))
    card = {"version": version, "cves_used": len(train), "names": len(d), "names_before_precision_filter": len(raw), "evaluation": json.loads(ev_path.read_text())}
    (out / "card.json").write_text(json.dumps(card, indent=1))
    cur = out.parent / "current"
    if cur.is_symlink() or cur.exists():
        cur.unlink()
    cur.symlink_to(version)
    print(f"saved {out}: {len(d)} names ({(out / 'dictionary.json').stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
