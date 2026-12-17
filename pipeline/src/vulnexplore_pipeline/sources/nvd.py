"""NIST NVD API 2.0, restricted to CVEs in the CISA KEV catalog (query parameter `hasKev`).

Terms (read from nvd.nist.gov/developers/start-here and the NVD FAQ on 2026-12-17):
  - public domain; services using the API are asked to show the notice in NOTICE;
  - public rate limit is 5 requests per rolling 30 s without an API key; NVD recommends a 6 s sleep between requests;
  - automated incremental updates no more than once every two hours (lastModStartDate..lastModEndDate).
Contract verified live on 2026-12-17: one request (28 s, 20 MB) returned all 1,850 KEV CVEs, exactly the KEV set.
We do not use an API key (a secret) and stay well inside the public limit.
"""
import json
import time
from typing import Callable

from ..common import CVE_RE
from ..errors import ContractError

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD."
LICENSE = "Public domain (US government work)"
SLEEP_SECONDS = 6
MAX_CPES = 150
RETRY_DELAYS = (35, 35, 35)  # NVD answers 403 when the rate limit is exceeded; wait out the window

_METRIC_KEYS = [("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0")]
_VERSION_RANK = {"3.1": 0, "3.0": 1, "4.0": 2, "2.0": 3}


def page_url(start: int) -> str:
    return f"{NVD_URL}?hasKev&startIndex={start}"


def _page_header(raw: bytes) -> dict:
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ContractError(f"NVD: not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ContractError("NVD: top level is not an object")
    for key in ("resultsPerPage", "startIndex", "totalResults", "format", "version", "timestamp", "vulnerabilities"):
        if key not in doc:
            raise ContractError(f"NVD: missing top-level key {key!r}")
    if doc["format"] != "NVD_CVE" or doc["version"] != "2.0":
        raise ContractError(f"NVD: unexpected format/version {doc['format']!r}/{doc['version']!r}")
    if not isinstance(doc["vulnerabilities"], list):
        raise ContractError("NVD: 'vulnerabilities' is not a list")
    return doc


def fetch_all(fetch_page: Callable[[int], bytes], sleep: Callable[[float], None] = time.sleep, pause: float = SLEEP_SECONDS) -> list[bytes]:
    """Fetch every page of the hasKev query, pausing between requests as NVD recommends."""
    pages: list[bytes] = []
    start = 0
    while True:
        raw = fetch_page(start)
        doc = _page_header(raw)
        pages.append(raw)
        step = doc["resultsPerPage"]
        if not isinstance(step, int) or step <= 0 or not doc["vulnerabilities"]:
            raise ContractError("NVD: page returned no results or a bad page size")
        start += step
        if start >= doc["totalResults"]:
            return pages
        sleep(pause)


def _best_index(cvss: list[dict]) -> int | None:
    """Headline score: prefer NVD's own (Primary) assessment, then the newest widely used version (3.1, 3.0, 4.0, 2.0)."""
    if not cvss:
        return None
    return min(range(len(cvss)), key=lambda i: (cvss[i]["type"] != "Primary", _VERSION_RANK.get(cvss[i]["v"], 9), i))


def _cvss(metrics: dict) -> list[dict]:
    out = []
    for key, version in _METRIC_KEYS:
        for m in metrics.get(key, []) or []:
            data = m.get("cvssData", {})
            score = data.get("baseScore")
            if not isinstance(score, (int, float)):
                continue
            out.append({
                "v": data.get("version", version),
                "src": m.get("source", ""),
                "type": m.get("type", ""),
                "score": score,
                "sev": (data.get("baseSeverity") or m.get("baseSeverity") or "").lower() or None,
                "vec": data.get("vectorString"),
            })
    return out


def _ssvc(metrics: dict) -> dict | None:
    entries = metrics.get("ssvcV203") or []
    if not entries:
        return None
    pick = next((e for e in entries if e.get("ssvcData", {}).get("role") == "CISA Coordinator"), entries[0])
    merged: dict = {}
    for opt in pick.get("ssvcData", {}).get("options", []):
        merged.update(opt)
    keys = {"exploitation": "exploitation", "automatable": "automatable", "technicalImpact": "technical_impact"}
    out = {new: merged[old] for old, new in keys.items() if old in merged}
    return out or None


def _cpes(configurations: list) -> tuple[list[dict], int]:
    seen, out = set(), []
    for conf in configurations or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable") or "criteria" not in m:
                    continue
                item = {"c": m["criteria"]}
                for src, short in (("versionStartIncluding", "si"), ("versionStartExcluding", "sx"), ("versionEndIncluding", "ei"), ("versionEndExcluding", "ee")):
                    if m.get(src):
                        item[short] = m[src]
                key = json.dumps(item, sort_keys=True)
                if key not in seen:
                    seen.add(key)
                    out.append(item)
    return out[:MAX_CPES], len(out)


def _refs(references: list) -> list[dict]:
    """One entry per URL (NVD repeats a URL once per reporting source); tags are merged, order of first appearance kept."""
    order: list[str] = []
    tags: dict[str, list[str]] = {}
    for r in references:
        url = r.get("url")
        if not url:
            continue
        if url not in tags:
            order.append(url)
            tags[url] = []
        for t in r.get("tags") or []:
            if t not in tags[url]:
                tags[url].append(t)
    return [{"u": u, **({"t": tags[u]} if tags[u] else {})} for u in order]


def normalize(cve: dict) -> dict:
    desc = next((d["value"] for d in cve["descriptions"] if d.get("lang") == "en"), None)
    if desc is None and cve["descriptions"]:
        desc = cve["descriptions"][0].get("value")
    cvss = _cvss(cve.get("metrics", {}))
    cwes: list[str] = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("value") and d["value"] not in cwes:
                cwes.append(d["value"])
    cpes, cpes_total = _cpes(cve.get("configurations", []))
    return {
        "published": cve["published"],
        "modified": cve["lastModified"],
        "status": cve.get("vulnStatus"),
        "desc": desc or "",
        "cvss": cvss,
        "best": _best_index(cvss),
        "cwes": cwes,
        "ssvc": _ssvc(cve.get("metrics", {})),
        "cpes": cpes,
        "cpes_total": cpes_total,
        "refs": _refs(cve.get("references", [])),
        "tags": [t.get("tag") if isinstance(t, dict) else t for t in cve.get("cveTags", [])],
    }


def parse_nvd(pages: list[bytes], kev_ids: set[str] | None = None, max_missing: float = 0.05) -> tuple[dict, dict[str, dict], list[str]]:
    """Validate and normalize all pages. Returns (meta, records keyed by CVE id, warnings)."""
    if not pages:
        raise ContractError("NVD: no pages")
    warnings: list[str] = []
    records: dict[str, dict] = {}
    total = None
    first_ts = None
    for n, raw in enumerate(pages):
        doc = _page_header(raw)
        if total is None:
            total, first_ts = doc["totalResults"], doc["timestamp"]
        elif doc["totalResults"] != total:
            raise ContractError(f"NVD: totalResults changed between pages ({total} -> {doc['totalResults']})")
        for i, item in enumerate(doc["vulnerabilities"]):
            cve = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve, dict):
                raise ContractError(f"NVD: page {n} item {i} has no 'cve' object")
            for key in ("id", "published", "lastModified", "descriptions"):
                if key not in cve:
                    raise ContractError(f"NVD: page {n} item {i} missing {key!r}")
            cid = cve["id"]
            if not isinstance(cid, str) or not CVE_RE.match(cid):
                raise ContractError(f"NVD: invalid CVE id {cid!r}")
            if cid in records:
                raise ContractError(f"NVD: duplicate {cid}")
            records[cid] = normalize(cve)
    if len(records) != total:
        raise ContractError(f"NVD: got {len(records)} records but totalResults is {total}")
    missing = 0
    if kev_ids is not None:
        absent = kev_ids - records.keys()
        extra = records.keys() - kev_ids
        missing = len(absent)
        if kev_ids and missing / len(kev_ids) > max_missing:
            raise ContractError(f"NVD: {missing} of {len(kev_ids)} KEV CVEs are missing from NVD (limit {max_missing:.0%})")
        if absent:
            warnings.append(f"NVD: {missing} KEV CVEs not returned by NVD, e.g. {sorted(absent)[:3]}")
        if extra:
            warnings.append(f"NVD: {len(extra)} CVEs returned that are not in the KEV file we fetched (catalog timing), e.g. {sorted(extra)[:3]}")
    meta = {"count": len(records), "timestamp": first_ts, "license": LICENSE, "notice": NOTICE, "url": NVD_URL, "kev_missing": missing}
    return meta, records, warnings
