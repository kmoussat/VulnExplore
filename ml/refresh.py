#!/usr/bin/env python3
"""Bring ml/cache/cves.jsonl up to date from NVD, incrementally.

NVD guidance (nvd.nist.gov/developers/start-here, read 2026-12-17): after a full download, keep a copy current by asking only for
CVEs modified since the last pull (lastModStartDate..lastModEndDate, at most 120 days per request window), one request at a
time, 6 seconds apart, no more often than every two hours. Changed records replace the stored ones by CVE id.

This is also how the estimator "learns more as more data comes": newly scored CVEs, and CVEs whose scores changed, flow into the
training file here; retrain.py then decides whether a new model is better.
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import sys
import time
import urllib.parse

import download_nvd
from prepare import record_from_cve

HERE = pathlib.Path(__file__).parent
WINDOW_DAYS = 100  # NVD allows 120
FMT = "%Y-%m-%dT%H:%M:%S.000"


def windows(start: dt.datetime, end: dt.datetime, days: int = WINDOW_DAYS):
    """Consecutive (start, end) pairs covering [start, end], each at most `days` long."""
    out, cur = [], start
    while cur < end:
        nxt = min(end, cur + dt.timedelta(days=days))
        out.append((cur, nxt))
        cur = nxt
    return out


def merge(existing: dict[str, dict], cves: list[dict]) -> tuple[int, int]:
    """Replace or add records from NVD CVE objects. Returns (added, replaced). CVEs without a description are skipped."""
    added = replaced = 0
    for c in cves:
        rec = record_from_cve(c)
        if rec is None:
            continue
        if rec["id"] in existing:
            replaced += 1
        else:
            added += 1
        existing[rec["id"]] = rec
    return added, replaced


def read_jsonl(path: pathlib.Path) -> dict[str, dict]:
    out = {}
    with open(path) as fh:
        for line in fh:
            r = json.loads(line)
            out[r["id"]] = r
    return out


def write_jsonl(path: pathlib.Path, records: dict[str, dict]) -> None:
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w") as fh:
        for cid in sorted(records):
            fh.write(json.dumps(records[cid], separators=(",", ":")) + "\n")
    os.replace(tmp, path)


def fetch_window(start: dt.datetime, end: dt.datetime, sleep: float, timeout: int = 600) -> list[dict]:
    import urllib.request
    cves, idx = [], 0
    while True:
        q = urllib.parse.urlencode({"lastModStartDate": start.strftime(FMT), "lastModEndDate": end.strftime(FMT), "startIndex": idx})
        body = None
        for attempt in range(len(download_nvd.BACKOFF) + 1):
            try:
                req = urllib.request.Request(f"{download_nvd.URL}?{q}", headers={"User-Agent": download_nvd.UA, "Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    body = json.loads(resp.read())
                if body.get("format") != "NVD_CVE" or body.get("version") != "2.0":
                    raise ValueError("unexpected NVD response header")
                break
            except Exception as exc:  # noqa: BLE001 - retry any network/parse failure, then give up loudly
                if attempt == len(download_nvd.BACKOFF):
                    raise SystemExit(f"giving up: {type(exc).__name__} {str(exc)[:100]}")
                time.sleep(download_nvd.BACKOFF[attempt])
        cves += [v["cve"] for v in body["vulnerabilities"]]
        idx += body["resultsPerPage"]
        if idx >= body["totalResults"] or not body["vulnerabilities"]:
            return cves
        time.sleep(sleep)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=pathlib.Path, default=HERE / "cache" / "cves.jsonl")
    ap.add_argument("--state", type=pathlib.Path, default=HERE / "cache" / "refresh_state.json")
    ap.add_argument("--since", help="ISO timestamp; default: where the last refresh (or the full download) ended")
    ap.add_argument("--sleep", type=float, default=6.0)
    args = ap.parse_args()
    if args.sleep < 6:
        print("refusing a pause under 6 seconds (NVD guidance)", file=sys.stderr)
        return 2
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)
    if args.since:
        since = dt.datetime.fromisoformat(args.since)
    elif args.state.exists():
        since = dt.datetime.fromisoformat(json.loads(args.state.read_text())["last_end"])
    else:
        prog = json.loads((HERE / "cache" / "nvd" / "progress.json").read_text())
        since = dt.datetime.fromisoformat(prog["last_timestamp"].split(".")[0])
    if now - since < dt.timedelta(hours=2) and not args.since:
        print("last refresh was under two hours ago; NVD asks for at most one update every two hours", file=sys.stderr)
        return 0
    records = read_jsonl(args.data)
    before = len(records)
    total_new = total_rep = 0
    for a, b in windows(since, now):
        cves = fetch_window(a, b, args.sleep)
        added, replaced = merge(records, cves)
        total_new += added
        total_rep += replaced
        print(f"{a:%Y-%m-%d} -> {b:%Y-%m-%d}: {len(cves)} modified CVEs ({added} new, {replaced} updated)", flush=True)
        write_jsonl(args.data, records)  # after every window, so an interruption loses at most one window
        args.state.write_text(json.dumps({"last_end": b.isoformat()}))
        time.sleep(args.sleep)
    print(f"{before} -> {len(records)} records ({total_new} new, {total_rep} updated)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
