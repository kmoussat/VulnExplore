"""Atom feed of the most recently added CISA KEV entries (data/v1/feed.xml).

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
