import datetime as dt
import unittest
import xml.etree.ElementTree as ET

from vulnexplore_pipeline import feed

NS = {"a": "http://www.w3.org/2005/Atom"}
NOW = dt.datetime(2026, 12, 17, 12, 0, 0, tzinfo=dt.timezone.utc)


def item(added, name="Thing flaw", ransom="unknown", desc="desc", due=None):
    return {"added": added, "name": name, "ransomware": ransom, "desc": desc, "vendor": "Acme", "product": "Widget", "due": due}


def parse(xml: bytes):
    return ET.fromstring(xml)


class Feed(unittest.TestCase):
    def test_newest_first_with_absolute_links_and_stable_ids(self):
        kev = {"CVE-2020-0001": item("2026-01-01"), "CVE-2026-0002": item("2026-12-10"), "CVE-2026-0003": item("2026-12-10")}
        root = parse(feed.build_feed("https://example.web.app/", kev, {}, None, NOW))
        ids = [e.find("a:id", NS).text for e in root.findall("a:entry", NS)]
        self.assertEqual(ids, ["https://example.web.app/cve/CVE-2026-0003", "https://example.web.app/cve/CVE-2026-0002", "https://example.web.app/cve/CVE-2020-0001"])
        self.assertEqual(root.find("a:updated", NS).text, "2026-12-17T12:00:00Z")
        for link in root.iter("{http://www.w3.org/2005/Atom}link"):
            self.assertTrue(link.get("href").startswith("https://example.web.app/"))

    def test_summary_carries_the_signals(self):
        kev = {"CVE-2026-0002": item("2026-12-10", ransom="known", due="2026-12-31")}
        nvd = {"CVE-2026-0002": {"best": 0, "cvss": [{"score": 9.8, "sev": "critical"}], "desc": "NVD text"}}
        root = parse(feed.build_feed("https://s.example", kev, {"CVE-2026-0002": [0.5, 0.9]}, nvd, NOW))
        summary = root.find("a:entry/a:summary", NS).text
        for part in ("EPSS 50.0%", "CVSS 9.8 critical", "ransomware use: known", "federal due date 2026-12-31", "NVD text"):
            self.assertIn(part, summary)

    def test_untrusted_text_is_escaped_and_illegal_characters_removed(self):
        kev = {"CVE-2026-0002": item("2026-12-10", name="<script>alert(1)</script> & \x00\x0b bad", desc="x" * 5000)}
        xml = feed.build_feed("https://s.example", kev, {}, None, NOW)
        self.assertNotIn(b"<script>", xml)
        root = parse(xml)  # still well-formed
        title = root.find("a:entry/a:title", NS).text
        self.assertIn("<script>alert(1)</script> &", title)
        self.assertNotIn("\x00", title)
        self.assertLessEqual(len(root.find("a:entry/a:summary", NS).text), 700)

    def test_limit_and_determinism(self):
        kev = {f"CVE-2026-{i:04d}": item(f"2026-11-{(i % 28) + 1:02d}") for i in range(1, 300)}
        a = feed.build_feed("https://s.example", kev, {}, None, NOW)
        self.assertEqual(len(parse(a).findall("a:entry", NS)), feed.LIMIT)
        self.assertEqual(a, feed.build_feed("https://s.example", kev, {}, None, NOW))

    def test_site_url_must_be_plain_https(self):
        for bad in ("http://x.example", "ftp://x.example", "https://", "https://u:p@x.example", "https://x.example/?a=1", "https://x.example/#f", "javascript:alert(1)", ""):
            with self.assertRaises(ValueError, msg=bad):
                feed.normalize_site_url(bad)
        self.assertEqual(feed.normalize_site_url(" https://x.example/app/ "), "https://x.example/app")


if __name__ == "__main__":
    unittest.main()
