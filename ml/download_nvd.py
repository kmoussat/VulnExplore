#!/usr/bin/env python3
"""Download the full NVD CVE dataset (API 2.0) politely and resumably, for model training only.

Follows NVD's published guidance (read 2026-12-17, nvd.nist.gov/developers/start-here and /api-workflows):
one request at a time, default page size, a pause of at least 6 seconds between requests, no API key.
Pages are stored gzip-compressed under --out as page_<startIndex>.json.gz; progress.json records the total.
Re-running resumes after the last complete page. Stops (instead of hammering) after repeated failures.

Usage: python3 download_nvd.py [--out cache/nvd] [--sleep 6] [--max-pages N]
"""
import argparse
import gzip
import json
import os
import pathlib
import shutil
import sys
import time
import urllib.error
import urllib.request

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = "VulnExplore-ml/0.1 (open-source vulnerability research; sequential, rate-limited)"
BACKOFF = (35, 70, 120, 240, 300)  # NVD answers 403 when the 30 s window is exceeded; wait it out
MIN_FREE_BYTES = 5 * 1024**3


def log(msg: str, fh) -> None:
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
    print(line, flush=True)
    fh.write(line + "\n")
    fh.flush()


def fetch(start: int, timeout: int) -> bytes:
    req = urllib.request.Request(f"{URL}?noRejected&startIndex={start}", headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path(__file__).parent / "cache" / "nvd")
    ap.add_argument("--sleep", type=float, default=6.0, help="seconds between requests (NVD recommends 6)")
    ap.add_argument("--max-pages", type=int, default=0, help="stop after this many new pages (0 = all)")
    ap.add_argument("--timeout", type=int, default=600)
    args = ap.parse_args()
    if args.sleep < 6:
        print("refusing a pause under 6 seconds (NVD guidance)", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    progress_path = args.out / "progress.json"
    progress = json.loads(progress_path.read_text()) if progress_path.exists() else {"next": 0, "total": None, "pages": 0}
    fetched = 0
    with open(args.out / "download.log", "a") as fh:
        log(f"start: next={progress['next']} total={progress['total']}", fh)
        while progress["total"] is None or progress["next"] < progress["total"]:
            if shutil.disk_usage(args.out).free < MIN_FREE_BYTES:
                log("stopping: less than 5 GB free disk", fh)
                return 3
            start = progress["next"]
            body = None
            for attempt in range(len(BACKOFF) + 1):
                try:
                    t0 = time.time()
                    body = fetch(start, args.timeout)
                    doc = json.loads(body)
                    if doc.get("format") != "NVD_CVE" or doc.get("version") != "2.0" or doc.get("startIndex") != start:
                        raise ValueError(f"unexpected page header: {doc.get('format')} {doc.get('version')} {doc.get('startIndex')}")
                    n = len(doc["vulnerabilities"])
                    if n == 0 or (n != doc["resultsPerPage"] and start + n < doc["totalResults"]):
                        raise ValueError(f"short or empty page: {n} of {doc['resultsPerPage']} at {start}/{doc['totalResults']}")
                    break
                except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError) as exc:
                    body = None
                    code = getattr(exc, "code", "")
                    if attempt == len(BACKOFF):
                        log(f"giving up at start={start} after {attempt + 1} attempts: {type(exc).__name__} {code} {str(exc)[:120]}", fh)
                        return 1
                    wait = BACKOFF[attempt]
                    log(f"start={start} attempt {attempt + 1} failed ({type(exc).__name__} {code} {str(exc)[:80]}); waiting {wait}s", fh)
                    time.sleep(wait)
            tmp = args.out / f".page_{start:07d}.tmp"
            with gzip.open(tmp, "wb", compresslevel=6) as gz:
                gz.write(body)
            os.replace(tmp, args.out / f"page_{start:07d}.json.gz")
            progress.update(next=start + n, total=doc["totalResults"], pages=progress["pages"] + 1, last_timestamp=doc["timestamp"])
            tmp_p = progress_path.with_suffix(".tmp")
            tmp_p.write_text(json.dumps(progress))
            os.replace(tmp_p, progress_path)
            fetched += 1
            log(f"page {progress['pages']}: start={start} n={n} {progress['next']}/{progress['total']} in {time.time() - t0:.0f}s ({len(body) / 1e6:.1f} MB)", fh)
            if args.max_pages and fetched >= args.max_pages:
                log("stopping: --max-pages reached", fh)
                return 0
            time.sleep(args.sleep)
        log("complete", fh)
    return 0


if __name__ == "__main__":
    sys.exit(main())
