"""Recently published CVEs from the NVD API (pubStartDate..pubEndDate), scored or not.

Why NVD and not cvelistV5 directly: NVD ingests the CVE List within hours, and its record already merges the CNA's
data, NVD's own analysis and CISA's ADP (SSVC). cvelistV5 `cves/deltaLog.json` (30 MB for 30 days) would only close the
gap of the last hour or so, and is deferred (ADR 0010, phase A notes).

Terms: same as nvd.py (public domain; show the NVD notice; 6 s between requests; date range at most 120 days).
CVE.org licence (read 2026-12-17, cve.org/Legal/TermsOfUse): perpetual, worldwide, royalty-free licence to reproduce,
prepare derivative works and distribute, provided that MITRE's copyright designation and the licence are reproduced.
"""
import datetime as dt
import json
from typing import Callable

from ..common import CVE_RE
from ..errors import ContractError
from . import nvd

COPYRIGHT = "CVE is a trademark of The MITRE Corporation. Copyright 1999-2026, The MITRE Corporation. CVE Records are used under the CVE Program Terms of Use (https://www.cve.org/Legal/TermsOfUse)."
MAX_DESC = 1500
MAX_REFS = 8
MAX_PRODUCTS = 12
MAX_DAYS = 90  # NVD allows at most 120; keep well inside


def window(days: int, now: dt.datetime) -> tuple[str, str]:
    if not 1 <= days <= MAX_DAYS:
        raise ValueError(f"fresh window must be 1..{MAX_DAYS} days")
    end = now.astimezone(dt.timezone.utc).replace(microsecond=0, tzinfo=None)
    start = (end - dt.timedelta(days=days)).replace(hour=0, minute=0, second=0)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    return start.strftime(fmt), end.strftime(fmt)


def page_url(start_date: str, end_date: str, start: int) -> str:
    return f"{nvd.NVD_URL}?pubStartDate={start_date}&pubEndDate={end_date}&startIndex={start}"


def score_state(cvss: list[dict]) -> str:
    """'nvd' when NVD itself scored it (Primary), 'cna' when only the CNA/other source did, 'none' when unscored."""
    usable = [c for c in cvss if c["v"] in ("3.0", "3.1", "4.0")]
    if any(c["type"] == "Primary" for c in usable):
        return "nvd"
    if usable:
        return "cna"
    return "none"


def _products(cpes: list[dict]) -> list[str]:
    seen: list[str] = []
    for c in cpes:
        parts = c["c"].split(":")
        if len(parts) > 4:
            name = f"{parts[3]}:{parts[4]}"
            if name not in seen:
                seen.append(name)
    return seen[:MAX_PRODUCTS]


def slim(cve: dict) -> dict:
    full = nvd.normalize(cve)
    return {
        "published": full["published"],
        "modified": full["modified"],
        "status": full["status"],
        "desc": full["desc"][:MAX_DESC],
        "cvss": full["cvss"],
        "best": full["best"],
        "state": score_state(full["cvss"]),
        "cwes": full["cwes"],
        "ssvc": full["ssvc"],
        "products": _products(full["cpes"]),
        "refs": [r["u"] for r in full["refs"][:MAX_REFS]],
        "refs_total": len(full["refs"]),
    }


def parse_fresh(pages: list[bytes], min_items: int = 0) -> tuple[dict, dict[str, dict], list[str]]:
    if not pages:
        raise ContractError("NVD fresh: no pages")
    records: dict[str, dict] = {}
    total = None
    first_ts = None
    for n, raw in enumerate(pages):
        doc = nvd._page_header(raw)
        if total is None:
            total, first_ts = doc["totalResults"], doc["timestamp"]
        elif doc["totalResults"] != total:
            raise ContractError(f"NVD fresh: totalResults changed between pages ({total} -> {doc['totalResults']})")
        for i, item in enumerate(doc["vulnerabilities"]):
            cve = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve, dict):
                raise ContractError(f"NVD fresh: page {n} item {i} has no 'cve' object")
            for key in ("id", "published", "lastModified", "descriptions"):
                if key not in cve:
                    raise ContractError(f"NVD fresh: page {n} item {i} missing {key!r}")
            cid = cve["id"]
            if not isinstance(cid, str) or not CVE_RE.match(cid):
                raise ContractError(f"NVD fresh: invalid CVE id {cid!r}")
            if cid in records:
                raise ContractError(f"NVD fresh: duplicate {cid}")
            records[cid] = slim(cve)
    if len(records) != total:
        raise ContractError(f"NVD fresh: got {len(records)} records but totalResults is {total}")
    if len(records) < min_items:
        raise ContractError(f"NVD fresh: only {len(records)} records, expected at least {min_items}")
    states = {"nvd": 0, "cna": 0, "none": 0}
    for r in records.values():
        states[r["state"]] += 1
    meta = {"count": len(records), "timestamp": first_ts, "license": nvd.LICENSE, "notice": nvd.NOTICE, "copyright": COPYRIGHT, "url": nvd.NVD_URL, "states": states}
    return meta, records, []


def by_day(records: dict[str, dict]) -> dict[str, dict[str, dict]]:
    """Group by the UTC publication date (the first 10 characters of NVD's 'published')."""
    days: dict[str, dict[str, dict]] = {}
    for cid, rec in records.items():
        days.setdefault(rec["published"][:10], {})[cid] = rec
    return days


def fetch_all(fetch_page: Callable[[int], bytes], sleep, pause: float = nvd.SLEEP_SECONDS) -> list[bytes]:
    return nvd.fetch_all(fetch_page, sleep=sleep, pause=pause)
