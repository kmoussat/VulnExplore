import argparse
import hashlib
import pathlib
import sys

from . import publish
from .errors import ContractError, FetchError
from .http import fetch_cached
from .sources import epss, kev


def _load(name, url, file_arg, cache, offline):
    if file_arg:
        raw = pathlib.Path(file_arg).read_bytes()
        return raw, {"source": "file", "sha256": hashlib.sha256(raw).hexdigest()}
    raw, meta = fetch_cached(name, url, cache, offline)
    return raw, {"fetched_at": meta.get("fetched_at"), "sha256": meta.get("sha256"), "last_modified": meta.get("last_modified")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vulnexplore-pipeline")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="fetch KEV + EPSS, validate, publish static data")
    b.add_argument("--out", required=True, type=pathlib.Path, help="output directory (e.g. ../web/public/data/v1)")
    b.add_argument("--cache", type=pathlib.Path, default=pathlib.Path(".cache"))
    b.add_argument("--offline", action="store_true", help="use cached raw downloads only")
    b.add_argument("--kev-file", help="read KEV JSON from this file instead of downloading")
    b.add_argument("--epss-file", help="read EPSS .csv.gz from this file instead of downloading")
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
        manifest = publish.build(args.out, kmeta, kitems, emeta, escores, {"kev": kinfo, "epss": einfo}, force=args.force)
    except (ContractError, FetchError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    total = sum(f["bytes"] for f in manifest["files"].values())
    print(f"published to {args.out}: KEV {kmeta['count']} (catalog {kmeta['catalog_version']}), "
          f"EPSS {emeta['count']} (model {emeta['model_version']}, {emeta['score_date']}), "
          f"{len(manifest['files'])} files, {total/1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
