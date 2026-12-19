"""Write the static data layout (v1) and its manifest, atomically and deterministically.

Layout under <out>/:
  manifest.json            sources, counts, licences, per-file sha256
  kev.json                 {"items": {CVE: {...}}}
  epss/<year>.json         {CVE: [epss, percentile]}  (sharded by CVE year)
  feed.xml                 Atom feed of the newest KEV additions (only when a site URL is given)
  feeds/vendor/<slug>.xml  the same per vendor; feeds/unscored.xml: recent CVEs with no score yet (only with a site URL)
  nvd/<year>.json          {CVE: {published, modified, status, desc, cvss[], best, cwes[], ssvc, cpes[], refs[], tags[]}}
                           (NVD records for the KEV CVEs only, sharded by CVE year)
  epss_trend.json          {dates: [3 dates, oldest first], items: {CVE: [EPSS on each date or null]}} for the known exploited CVEs (only with --trend)
  signals.json             {items: {CVE: {edb: [...], msf: [...], edb_total, msf_total}}} public exploit code (Exploit-DB, Metasploit) for the CVEs shown
  fresh/index.json         {window, days: [{date, count, unscored, bytes}]} newest first (only with a fresh window)
  fresh/<YYYY-MM-DD>.json  {CVE: {published, modified, status, desc, cvss[], best, state, cwes[], ssvc, products[], refs[], refs_total}}
                           (recent NVD records by publication day, scored or not; state: nvd | cna | none)
"""
import datetime as dt
import hashlib
import json
import os
import pathlib
import shutil

from .common import cve_year
from .errors import ContractError
from .feed import build_feed, build_unscored_feed, build_vendor_feeds
from .sources.fresh import by_day as fresh_by_day

SCHEMA = 1
MAX_DROP = 0.10  # refuse to publish if a source shrinks by more than this vs. the previous run


def dumps(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def _guard(previous: dict | None, metas: dict[str, dict]) -> None:
    if not previous:
        return
    for name, meta in metas.items():
        old = previous.get("sources", {}).get(name, {}).get("count")
        if old and meta["count"] < old * (1 - MAX_DROP):
            raise ContractError(f"{name}: record count fell from {old} to {meta['count']} (more than {MAX_DROP:.0%}); use --force to publish anyway")


def build(out_dir: pathlib.Path, kev_meta, kev_items, epss_meta, epss_scores, fetch_info: dict, now: dt.datetime | None = None, force: bool = False, nvd: tuple[dict, dict] | None = None, previous_manifest: dict | None = None, site_url: str | None = None, fresh: tuple[dict, dict] | None = None, signals: tuple[dict, dict] | None = None, trend: dict | None = None) -> dict:
    out_dir = pathlib.Path(out_dir)
    previous = previous_manifest  # e.g. the manifest of the live site, when the output directory is fresh (CI)
    if previous is None and (out_dir / "manifest.json").exists():
        try:
            previous = json.loads((out_dir / "manifest.json").read_text())
        except ValueError:
            previous = None
    if not force:
        metas = {"kev": kev_meta, "epss": epss_meta}
        if nvd:
            metas["nvd"] = nvd[0]
        _guard(previous, metas)

    files: dict[str, bytes] = {"kev.json": dumps({"items": kev_items})}
    shards: dict[int, dict] = {}
    for cve, (e, p) in epss_scores.items():
        shards.setdefault(cve_year(cve), {})[cve] = [e, p]
    for year, shard in sorted(shards.items()):
        files[f"epss/{year}.json"] = dumps(shard)

    nvd_shards: dict[int, dict] = {}
    if nvd:
        for cve, rec in nvd[1].items():
            nvd_shards.setdefault(cve_year(cve), {})[cve] = rec
        for year, shard in sorted(nvd_shards.items()):
            files[f"nvd/{year}.json"] = dumps(shard)

    fresh_days: dict[str, dict] = {}
    if fresh:
        fresh_days = fresh_by_day(fresh[1])
        index = []
        for date, recs in sorted(fresh_days.items(), reverse=True):
            blob = dumps(recs)
            files[f"fresh/{date}.json"] = blob
            index.append({"date": date, "count": len(recs), "unscored": sum(1 for r in recs.values() if r["state"] == "none"), "bytes": len(blob)})
        files["fresh/index.json"] = dumps({"days": index})

    if trend and trend.get("items"):
        files["epss_trend.json"] = dumps(trend)
    if signals:
        files["signals.json"] = dumps({"items": signals[1]})

    now = now or dt.datetime.now(dt.timezone.utc)
    if site_url:
        files["feed.xml"] = build_feed(site_url, kev_items, epss_scores, nvd[1] if nvd else None, now)
        files.update(build_vendor_feeds(site_url, kev_items, epss_scores, nvd[1] if nvd else None, now))
        if fresh:
            files["feeds/unscored.xml"] = build_unscored_feed(site_url, fresh[1], now)
    manifest = {
        "schema": SCHEMA,
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": {
            "kev": {**kev_meta, **fetch_info.get("kev", {})},
            "epss": {**epss_meta, **fetch_info.get("epss", {})},
            **({"nvd": {**nvd[0], **fetch_info.get("nvd", {})}} if nvd else {}),
            **({"fresh": {**fresh[0], **fetch_info.get("fresh", {})}} if fresh else {}),
            **({"signals": {**signals[0], **fetch_info.get("signals", {})}} if signals else {}),
            **({"trend": {"dates": trend["dates"], "count": len(trend["items"])}} if trend and trend.get("items") else {}),
        },
        **({"fresh_days": sorted(fresh_days)} if fresh else {}),
        "epss_years": sorted(shards),
        "nvd_years": sorted(nvd_shards),
        "files": {n: {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()} for n, b in sorted(files.items())},
    }
    files["manifest.json"] = dumps(manifest) + b"\n"

    tmp = out_dir.with_name(out_dir.name + f".tmp-{os.getpid()}")
    if tmp.exists():
        shutil.rmtree(tmp)
    for name, blob in files.items():
        path = tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
    old = None
    if out_dir.exists():
        old = out_dir.with_name(out_dir.name + f".old-{os.getpid()}")
        out_dir.rename(old)
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp.rename(out_dir)
    if old:
        shutil.rmtree(old)
    return manifest


def add_files(out_dir: pathlib.Path, files: dict[str, bytes], sources: dict | None = None, extra: dict | None = None, replace_prefix: str | tuple[str, ...] | None = None) -> dict:
    """Add (or replace) files in an already published data directory and update its manifest.

    For add-on steps that run after `build`, such as the severity estimates, which need a heavier toolchain than the
    pipeline itself. `replace_prefix` removes the files under that prefix that are not in `files` (a stale day must not
    linger). Each file is written through a temporary name and renamed; the manifest goes last, so a reader never
    sees a manifest that lists a missing file. Returns the new manifest.
    """
    out_dir = pathlib.Path(out_dir)
    mpath = out_dir / "manifest.json"
    manifest = json.loads(mpath.read_text())
    for name in files:
        if name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts or name == "manifest.json":
            raise ContractError(f"refusing to write {name!r}")
    if replace_prefix:
        for name in [n for n in manifest["files"] if n.startswith(replace_prefix if isinstance(replace_prefix, str) else tuple(replace_prefix)) and n not in files]:
            (out_dir / name).unlink(missing_ok=True)
            del manifest["files"][name]
    for name, blob in files.items():
        path = out_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
        tmp.write_bytes(blob)
        os.replace(tmp, path)
        manifest["files"][name] = {"bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}
    manifest["files"] = dict(sorted(manifest["files"].items()))
    if sources:
        manifest["sources"].update(sources)
    if extra:
        manifest.update(extra)
    tmp = mpath.with_name(mpath.name + f".tmp-{os.getpid()}")
    tmp.write_bytes(dumps(manifest) + b"\n")
    os.replace(tmp, mpath)
    return manifest
