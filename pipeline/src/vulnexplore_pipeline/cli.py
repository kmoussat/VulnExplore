import argparse
import hashlib
import json
import pathlib
import sys
import datetime as dt
import time

from . import feed, publish
from .errors import ContractError, FetchError
from .http import fetch_cached
from .sources import epss, fresh, kev, nvd, signals, trend


def _load(name, url, file_arg, cache, offline):
    if file_arg:
        raw = pathlib.Path(file_arg).read_bytes()
        return raw, {"source": "file", "sha256": hashlib.sha256(raw).hexdigest()}
    raw, meta = fetch_cached(name, url, cache, offline)
    return raw, {"fetched_at": meta.get("fetched_at"), "sha256": meta.get("sha256"), "last_modified": meta.get("last_modified")}


def _load_nvd(args):
    """Return (pages, fetch_info). From files, the cache (offline) or the network, 6 s apart."""
    if args.nvd_file:
        pages = [pathlib.Path(f).read_bytes() for f in args.nvd_file]
        return pages, {"source": "file", "sha256": hashlib.sha256(b"".join(pages)).hexdigest()}
    metas = []

    def fetch_page(start):
        raw, meta = fetch_cached(f"nvd_kev_{start}.json", nvd.page_url(start), args.cache, args.offline, timeout=300, retry_delays=nvd.RETRY_DELAYS)
        metas.append(meta)
        return raw

    pages = nvd.fetch_all(fetch_page, sleep=(lambda _s: None) if args.offline else time.sleep)
    info = {"fetched_at": metas[0].get("fetched_at"), "sha256": hashlib.sha256(b"".join(pages)).hexdigest(), "pages": len(pages)}
    return pages, info


def _load_fresh(args):
    """Return (pages, fetch_info) for the recent-CVE window, from files, the cache (offline) or the network."""
    if args.fresh_file:
        pages = [pathlib.Path(f).read_bytes() for f in args.fresh_file]
        return pages, {"source": "file", "sha256": hashlib.sha256(b"".join(pages)).hexdigest()}
    start_date, end_date = fresh.window(args.fresh_days, dt.datetime.now(dt.timezone.utc))
    metas = []

    def fetch_page(start):
        raw, meta = fetch_cached(f"nvd_fresh_{start}.json", fresh.page_url(start_date, end_date, start), args.cache, args.offline, timeout=300, retry_delays=nvd.RETRY_DELAYS)
        metas.append(meta)
        return raw

    pages = fresh.fetch_all(fetch_page, sleep=(lambda _s: None) if args.offline else time.sleep)
    info = {"fetched_at": metas[0].get("fetched_at"), "sha256": hashlib.sha256(b"".join(pages)).hexdigest(), "pages": len(pages), "window": [start_date, end_date]}
    return pages, info


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vulnexplore-pipeline")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="fetch KEV + EPSS, validate, publish static data")
    b.add_argument("--out", required=True, type=pathlib.Path, help="output directory (e.g. ../web/public/data/v1)")
    b.add_argument("--cache", type=pathlib.Path, default=pathlib.Path(".cache"))
    b.add_argument("--offline", action="store_true", help="use cached raw downloads only")
    b.add_argument("--kev-file", help="read KEV JSON from this file instead of downloading")
    b.add_argument("--epss-file", help="read EPSS .csv.gz from this file instead of downloading")
    b.add_argument("--nvd-file", action="append", help="read an NVD page from this file (repeatable) instead of downloading")
    b.add_argument("--skip-nvd", action="store_true", help="do not fetch NVD records")
    b.add_argument("--previous-manifest", type=pathlib.Path, help="manifest.json of the previously published data, used by the shrink guard (default: the one in --out). A missing or unreadable file is ignored with a warning.")
    b.add_argument("--site-url", help="public https origin of the site (for example https://vulnexplore.web.app); enables feed.xml, which needs absolute links")
    b.add_argument("--fresh-days", type=int, default=0, help="also publish NVD records published in the last N days (1..90), scored or not; 0 = off")
    b.add_argument("--fresh-file", action="append", help="read a recent-CVE NVD page from this file (repeatable) instead of downloading; implies a fresh window")
    b.add_argument("--min-fresh", type=int, default=50, help="refuse to publish a fresh window with fewer records than this")
    b.add_argument("--signals", action="store_true", help="also publish public exploit code signals (Exploit-DB and Metasploit; two downloads of about 11 MB each)")
    b.add_argument("--edb-file", help="read the Exploit-DB CSV from this file instead of downloading (implies --signals)")
    b.add_argument("--msf-file", help="read the Metasploit metadata JSON from this file instead of downloading (implies --signals)")
    b.add_argument("--trend", action="store_true", help="also publish the EPSS of the known exploited CVEs 30, 14 and 7 days ago (three daily archive files of about 3 MB)")
    b.add_argument("--trend-file", action="append", help="DATE=path of an EPSS archive file (repeatable) instead of downloading; implies --trend")
    b.add_argument("--min-edb", type=int, default=signals.MIN_EDB_ROWS)
    b.add_argument("--min-msf", type=int, default=signals.MIN_MSF_MODULES)
    b.add_argument("--min-kev", type=int, default=500)
    b.add_argument("--min-epss", type=int, default=100_000)
    b.add_argument("--force", action="store_true", help="skip the shrink guard")
    args = ap.parse_args(argv)

    try:
        kraw, kinfo = _load("kev.json", kev.KEV_URL, args.kev_file, args.cache, args.offline)
        eraw, einfo = _load("epss.csv.gz", epss.EPSS_URL, args.epss_file, args.cache, args.offline)
        kmeta, kitems, kwarn = kev.parse_kev(kraw, min_items=args.min_kev)
        emeta, escores, ewarn = epss.parse_epss(eraw, min_rows=args.min_epss)
        for w in kwarn + ewarn:
            print("warning:", w, file=sys.stderr)
        site_url = feed.normalize_site_url(args.site_url) if args.site_url else None
        previous = None
        if args.previous_manifest:
            try:
                previous = json.loads(args.previous_manifest.read_text())
                if not isinstance(previous, dict):
                    raise ValueError("not an object")
            except (OSError, ValueError) as exc:
                previous = None
                print(f"warning: previous manifest unusable ({exc}); shrink guard compares against --out only", file=sys.stderr)
        nvd_result, ninfo = None, None
        if not args.skip_nvd:
            pages, ninfo = _load_nvd(args)
            nmeta, nrecs, nwarn = nvd.parse_nvd(pages, kev_ids=set(kitems))
            for w in nwarn:
                print("warning:", w, file=sys.stderr)
            nvd_result = (nmeta, nrecs)
        fresh_result, finfo = None, None
        if args.fresh_days or args.fresh_file:
            fpages, finfo = _load_fresh(args)
            fmeta, frecs, fwarn = fresh.parse_fresh(fpages, min_items=args.min_fresh)
            for w in fwarn:
                print("warning:", w, file=sys.stderr)
            fresh_result = (fmeta, frecs)
        signals_result, sinfo = None, None
        if args.signals or args.edb_file or args.msf_file:
            eraw, einfo2 = _load("edb.csv", signals.EDB_URL, args.edb_file, args.cache, args.offline)
            mraw, minfo = _load("msf.json", signals.MSF_URL, args.msf_file, args.cache, args.offline)
            wanted = set(kitems) | (set(fresh_result[1]) if fresh_result else set())
            sigs = signals.build_signals(signals.parse_edb(eraw, args.min_edb), signals.parse_msf(mraw, args.min_msf), wanted)
            signals_result = ({"count": len(sigs), "edb_cves": sum(1 for v in sigs.values() if "edb" in v), "msf_cves": sum(1 for v in sigs.values() if "msf" in v), "notices": [signals.EDB_NOTICE, signals.MSF_NOTICE]}, sigs)
            sinfo = {"edb": einfo2, "msf": minfo}
        trend_result = None
        if args.trend or args.trend_file:
            files_by_date = dict(x.split("=", 1) for x in (args.trend_file or []))

            def fetch_day(d):
                if files_by_date:
                    if d not in files_by_date:
                        raise FetchError("no file given for this date")
                    return pathlib.Path(files_by_date[d]).read_bytes()
                return fetch_cached(f"epss_{d}.csv.gz", trend.ARCHIVE_URL.format(date=d), args.cache, args.offline)[0]

            snaps, twarn = trend.load_snapshots(emeta["score_date"], fetch_day, args.min_epss)
            for w in twarn:
                print("warning:", w, file=sys.stderr)
            if snaps:
                trend_result = trend.build_trend(snaps, set(kitems))
        fetch_info = {"kev": kinfo, "epss": einfo, **({"nvd": ninfo} if ninfo else {}), **({"fresh": finfo} if finfo else {}), **({"signals": sinfo} if sinfo else {})}
        manifest = publish.build(args.out, kmeta, kitems, emeta, escores, fetch_info, force=args.force, nvd=nvd_result, previous_manifest=previous, site_url=site_url, fresh=fresh_result, signals=signals_result, trend=trend_result)
    except (ContractError, FetchError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    total = sum(f["bytes"] for f in manifest["files"].values())
    nvd_part = (f"NVD {nvd_result[0]['count']}, " if nvd_result else "") + (f"fresh {fresh_result[0]['count']} ({fresh_result[0]['states']['none']} unscored), " if fresh_result else "")
    print(f"published to {args.out}: KEV {kmeta['count']} (catalog {kmeta['catalog_version']}), "
          f"EPSS {emeta['count']} (model {emeta['model_version']}, {emeta['score_date']}), "
          f"{nvd_part}{len(manifest['files'])} files, {total/1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
