import datetime as dt
import json
import pathlib
import tempfile
import unittest
import xml.etree.ElementTree as ET

from vulnexplore_pipeline import cli, feed

FIX = pathlib.Path(__file__).parent / "fixtures"
NS = {"a": "http://www.w3.org/2005/Atom"}
NOW = dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc)
KEV = {"CVE-2026-0001": {"vendor": "Acme & Co", "product": "Widget", "name": "Flaw <b>one</b>", "desc": "d", "added": "2026-12-01", "due": None, "ransomware": "known"},
       "CVE-2026-0002": {"vendor": "ACME & co.", "product": "Gadget", "name": "Flaw two", "desc": "d", "added": "2026-12-02", "due": None, "ransomware": "unknown"},
       "CVE-2026-0003": {"vendor": "Other", "product": "Thing", "name": "Flaw three", "desc": "d", "added": "2026-12-03", "due": None, "ransomware": "unknown"}}


class Slug(unittest.TestCase):
    def test_rule(self):
        self.assertEqual(feed.slug("Palo Alto Networks"), "palo-alto-networks")
        self.assertEqual(feed.slug("  ACME & co. "), "acme-co")
        self.assertEqual(feed.slug("!!!"), "unknown")
        self.assertEqual(feed.slug("../etc/passwd"), "etc-passwd")


class Feeds(unittest.TestCase):
    def test_vendor_feeds_group_by_slug_and_escape_text(self):
        out = feed.build_vendor_feeds("https://s.example", KEV, {}, None, NOW)
        self.assertEqual(sorted(out), ["feeds/vendor/acme-co.xml", "feeds/vendor/other.xml"])
        root = ET.fromstring(out["feeds/vendor/acme-co.xml"])
        ids = [e.find("a:id", NS).text for e in root.findall("a:entry", NS)]
        self.assertEqual(ids, ["https://s.example/cve/CVE-2026-0002", "https://s.example/cve/CVE-2026-0001"])  # newest first
        raw = out["feeds/vendor/acme-co.xml"].decode()
        self.assertIn("Flaw &lt;b&gt;one&lt;/b&gt;", raw)  # escaped in the file, so it can only ever be text
        self.assertNotIn("<b>", raw)
        titles = [e.find("a:title", NS).text for e in root.findall("a:entry", NS)]
        self.assertIn("CVE-2026-0001: Flaw <b>one</b>", titles)
        self.assertEqual(root.find("a:id", NS).text, "https://s.example/data/v1/feeds/vendor/acme-co.xml")

    def test_unscored_feed_lists_only_unscored_newest_first(self):
        fresh = {"CVE-2026-1": {"state": "none", "published": "2026-12-16T10:00:00.000", "desc": "first"},
                 "CVE-2026-2": {"state": "cna", "published": "2026-12-17T10:00:00.000", "desc": "scored"},
                 "CVE-2026-3": {"state": "none", "published": "2026-12-17T11:00:00.000", "desc": "second"}}
        root = ET.fromstring(feed.build_unscored_feed("https://s.example", fresh, NOW))
        titles = [e.find("a:title", NS).text for e in root.findall("a:entry", NS)]
        self.assertEqual(titles, ["CVE-2026-3: no severity score yet", "CVE-2026-1: no severity score yet"])
        link = root.find("a:entry/a:link", NS).get("href")
        self.assertEqual(link, "https://s.example/recent/CVE-2026-3")

    def test_published_with_a_site_url_only(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            args = ["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"), "--epss-file", str(FIX / "epss_sample.csv.gz"), "--skip-nvd", "--min-kev", "1", "--min-epss", "1",
                    "--fresh-file", str(FIX / "nvd_fresh_sample.json"), "--min-fresh", "1"]
            self.assertEqual(cli.main(args), 0)
            self.assertFalse((out / "feeds").exists())
            self.assertEqual(cli.main(args + ["--site-url", "https://s.example"]), 0)
            m = json.loads((out / "manifest.json").read_text())
            self.assertIn("feeds/unscored.xml", m["files"])
            self.assertTrue(any(n.startswith("feeds/vendor/") for n in m["files"]))
            ET.parse(out / "feeds" / "unscored.xml")


if __name__ == "__main__":
    unittest.main()
