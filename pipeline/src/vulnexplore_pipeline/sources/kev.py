"""CISA Known Exploited Vulnerabilities catalog (CC0 1.0).

Contract verified against the live feed on 2026-12-17: top-level title, catalogVersion,
dateReleased, count, vulnerabilities[]; every record has the keys in REQUIRED plus cwes and forensicTriage.
"""
import json
import re

from ..common import CVE_RE, parse_iso_date
from ..errors import ContractError

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
LICENSE = "CC0-1.0"

REQUIRED = {
    "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
    "shortDescription", "requiredAction", "dueDate", "knownRansomwareCampaignUse", "notes",
}
OPTIONAL = {"cwes", "forensicTriage"}  # added after the original schema; tolerated if absent
_URL_RE = re.compile(r"https?://[^\s;,<>\"']+")


def _refs(notes: str) -> list[str]:
    seen: list[str] = []
    for url in _URL_RE.findall(notes or ""):
        url = url.rstrip(").")
        if url not in seen:
            seen.append(url)
    return seen


def parse_kev(raw: bytes, min_items: int = 500) -> tuple[dict, dict[str, dict], list[str]]:
    """Validate and normalize the KEV feed. Returns (meta, items keyed by CVE id, warnings)."""
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ContractError(f"KEV: not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ContractError("KEV: top level is not an object")
    for key in ("catalogVersion", "dateReleased", "count", "vulnerabilities"):
        if key not in doc:
            raise ContractError(f"KEV: missing top-level key {key!r}")
    vulns = doc["vulnerabilities"]
    if not isinstance(vulns, list):
        raise ContractError("KEV: 'vulnerabilities' is not a list")
    if doc["count"] != len(vulns):
        raise ContractError(f"KEV: count {doc['count']} != {len(vulns)} records")
    if len(vulns) < min_items:
        raise ContractError(f"KEV: only {len(vulns)} records, expected at least {min_items}")

    warnings: list[str] = []
    unknown_keys: set[str] = set()
    items: dict[str, dict] = {}
    for i, v in enumerate(vulns):
        if not isinstance(v, dict):
            raise ContractError(f"KEV: record {i} is not an object")
        missing = REQUIRED - v.keys()
        if missing:
            raise ContractError(f"KEV: record {i} missing keys {sorted(missing)}")
        unknown_keys |= set(v) - REQUIRED - OPTIONAL
        cve = v["cveID"]
        if not isinstance(cve, str) or not CVE_RE.match(cve):
            raise ContractError(f"KEV: record {i} has invalid cveID {cve!r}")
        if cve in items:
            raise ContractError(f"KEV: duplicate cveID {cve}")
        try:
            added = parse_iso_date(v["dateAdded"], "dateAdded")
            due = parse_iso_date(v["dueDate"], "dueDate") if v["dueDate"] else None
        except ValueError as exc:
            raise ContractError(f"KEV: {cve}: {exc}") from exc
        cwes = v.get("cwes", [])
        if not isinstance(cwes, list) or not all(isinstance(c, str) for c in cwes):
            raise ContractError(f"KEV: {cve}: cwes is not a list of strings")
        ransomware = str(v["knownRansomwareCampaignUse"]).strip().lower()
        triage = v.get("forensicTriage")
        items[cve] = {
            "vendor": v["vendorProject"],
            "product": v["product"],
            "name": v["vulnerabilityName"],
            "desc": v["shortDescription"],
            "action": v["requiredAction"],
            "added": added,
            "due": due,
            "ransomware": ransomware,
            "forensic_triage": {"yes": True, "no": False}.get(str(triage).strip().lower()) if triage is not None else None,
            "cwes": cwes,
            "refs": _refs(v["notes"]),
        }
    if unknown_keys:
        warnings.append(f"KEV: new unrecognised record keys {sorted(unknown_keys)} (ignored)")
    meta = {
        "catalog_version": doc["catalogVersion"],
        "date_released": doc["dateReleased"],
        "count": len(items),
        "license": LICENSE,
        "url": KEV_URL,
    }
    return meta, items, warnings
