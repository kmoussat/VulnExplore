"""Atom feeds: the most recently added CISA KEV entries (data/v1/feed.xml), the same per vendor (feeds/vendor/<slug>.xml) and the
recent CVEs that have no score yet (feeds/unscored.xml).

Atom needs absolute links, so the feed is only produced when a site URL is given (--site-url). Text comes from third-party
vulnerability data: ElementTree escapes it, and characters that are illegal in XML 1.0 are removed first.
"""
import datetime as dt
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

NS = "http://www.w3.org/2005/Atom"
_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
LIMIT = 100


def normalize_site_url(url: str) -> str:
    """https URL without trailing slash; anything else is rejected."""
    parts = urlsplit(url.strip())
    if parts.scheme != "https" or not parts.netloc or parts.query or parts.fragment or parts.username:
        raise ValueError(f"site URL must be a plain https origin or path, got {url!r}")
    return url.strip().rstrip("/")


def _clean(text: str) -> str:
    return _ILLEGAL.sub("", text)


def _el(parent, tag, text=None, **attrs):
    e = ET.SubElement(parent, f"{{{NS}}}{tag}", attrs)
    if text is not None:
        e.text = _clean(text)
    return e


def slug(text: str) -> str:
    """URL slug of a vendor name; the web app uses the same rule (shared/slug.ts), so keep them identical."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "unknown"


def _generic(site: str, path: str, title: str, subtitle: str, alternate: str, generated_at: dt.datetime, entries: list[dict]) -> bytes:
    """entries: {id, title, link, updated (YYYY-MM-DDTHH:MM:SSZ), summary}"""
    ET.register_namespace("", NS)
    feed = ET.Element(f"{{{NS}}}feed")
    _el(feed, "title", title)
    _el(feed, "subtitle", subtitle)
    _el(feed, "id", f"{site}/data/v1/{path}")
    _el(feed, "updated", generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"))
    _el(feed, "link", rel="self", type="application/atom+xml", href=f"{site}/data/v1/{path}")
    _el(feed, "link", rel="alternate", type="text/html", href=alternate)
    author = _el(feed, "author")
    _el(author, "name", "VulnExplore")
    for e in entries:
        entry = _el(feed, "entry")
        _el(entry, "title", e["title"])
        _el(entry, "id", e["id"])
        _el(entry, "link", rel="alternate", type="text/html", href=e["link"])
        _el(entry, "updated", e["updated"])
        _el(entry, "summary", e["summary"][:700], type="text")
    ET.indent(feed)
    return ET.tostring(feed, encoding="utf-8", xml_declaration=True)


def build_vendor_feeds(site_url: str, kev_items: dict, epss_scores: dict, nvd_records: dict | None, generated_at: dt.datetime, limit: int = 50) -> dict[str, bytes]:
    """feeds/vendor/<slug>.xml for every vendor in the catalog (newest first). Vendors whose names give the same slug share a feed."""
    site = normalize_site_url(site_url)
    groups: dict[str, list[tuple[str, dict]]] = {}
    for cve, item in kev_items.items():
        groups.setdefault(slug(item["vendor"]), []).append((cve, item))
    out = {}
    for sl, items in sorted(groups.items()):
        items.sort(key=lambda kv: (kv[1]["added"], kv[0]), reverse=True)
        entries = []
        for cve, item in items[:limit]:
            rec = (nvd_records or {}).get(cve)
            desc = (rec or {}).get("desc") or item["desc"]
            sc = epss_scores.get(cve)
            bits = [f"added {item['added']}", f"ransomware use: {item['ransomware']}"] + ([f"EPSS {sc[0] * 100:.1f}%"] if sc else [])
            entries.append({"id": f"{site}/cve/{cve}", "title": f"{cve}: {item['name']}", "link": f"{site}/cve/{cve}", "updated": f"{item['added']}T00:00:00Z",
                            "summary": f"{item['vendor']} {item['product']}. {' | '.join(bits)}. {desc}"})
        vendor = items[0][1]["vendor"]
        out[f"feeds/vendor/{sl}.xml"] = _generic(site, f"feeds/vendor/{sl}.xml", f"VulnExplore: known exploited vulnerabilities in {vendor}", f"CISA KEV entries for {vendor}, newest first.",
                                                 f"{site}/vendor/{sl}", generated_at, entries)
    return out


def build_unscored_feed(site_url: str, fresh_records: dict, generated_at: dt.datetime, limit: int = 100) -> bytes:
    """Recent CVEs with no CVSS 3.x/4.0 score from anyone yet, newest first."""
    site = normalize_site_url(site_url)
    items = sorted(((c, r) for c, r in fresh_records.items() if r.get("state") == "none"), key=lambda kv: (kv[1]["published"], kv[0]), reverse=True)[:limit]
    entries = [{"id": f"{site}/recent/{c}", "title": f"{c}: no severity score yet", "link": f"{site}/recent/{c}", "updated": r["published"][:19] + "Z",
                "summary": f"Not scored yet. {r['desc']}"} for c, r in items]
    return _generic(site, "feeds/unscored.xml", "VulnExplore: new CVEs without a severity score", "Recently published CVEs that no one has scored yet.", f"{site}/recent", generated_at, entries)


def build_feed(site_url: str, kev_items: dict, epss_scores: dict, nvd_records: dict | None, generated_at: dt.datetime, limit: int = LIMIT) -> bytes:
    site = normalize_site_url(site_url)
    ET.register_namespace("", NS)
    feed = ET.Element(f"{{{NS}}}feed")
    _el(feed, "title", "VulnExplore: newly known exploited vulnerabilities")
    _el(feed, "subtitle", "Most recent additions to the CISA Known Exploited Vulnerabilities catalog, with EPSS and CVSS where available.")
    _el(feed, "id", f"{site}/data/v1/feed.xml")
    _el(feed, "updated", generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"))
    _el(feed, "link", rel="self", type="application/atom+xml", href=f"{site}/data/v1/feed.xml")
    _el(feed, "link", rel="alternate", type="text/html", href=f"{site}/")
    author = _el(feed, "author")
    _el(author, "name", "VulnExplore")
    newest = sorted(kev_items.items(), key=lambda kv: (kv[1]["added"], kv[0]), reverse=True)[:limit]
    for cve, item in newest:
        entry = _el(feed, "entry")
        _el(entry, "title", f"{cve}: {item['name']}")
        _el(entry, "id", f"{site}/cve/{cve}")
        _el(entry, "link", rel="alternate", type="text/html", href=f"{site}/cve/{cve}")
        _el(entry, "updated", f"{item['added']}T00:00:00Z")
        parts = []
        score = epss_scores.get(cve)
        if score:
            parts.append(f"EPSS {score[0] * 100:.1f}%")
        rec = (nvd_records or {}).get(cve)
        if rec and rec.get("best") is not None:
            c = rec["cvss"][rec["best"]]
            parts.append(f"CVSS {c['score']} {c['sev'] or ''}".strip())
        parts.append(f"ransomware use: {item['ransomware']}")
        if item.get("due"):
            parts.append(f"federal due date {item['due']}")
        desc = (rec or {}).get("desc") or item["desc"]
        summary = f"{item['vendor']} {item['product']}. {' | '.join(parts)}. {desc}"
        _el(entry, "summary", summary[:700], type="text")
    ET.indent(feed)
    return ET.tostring(feed, encoding="utf-8", xml_declaration=True)
