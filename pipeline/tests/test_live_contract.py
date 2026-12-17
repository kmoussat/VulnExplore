"""Opt-in contract test against the real upstream feeds: VE_LIVE=1 python -m unittest tests.test_live_contract"""
import os
import pathlib
import tempfile
import unittest

from vulnexplore_pipeline.http import fetch_cached
from vulnexplore_pipeline.sources import epss, kev, nvd


@unittest.skipUnless(os.environ.get("VE_LIVE") == "1", "set VE_LIVE=1 to hit the real sources")
class Live(unittest.TestCase):
    def test_kev_live(self):
        with tempfile.TemporaryDirectory() as t:
            raw, _ = fetch_cached("kev.json", kev.KEV_URL, pathlib.Path(t), offline=False)
        meta, items, warnings = kev.parse_kev(raw)
        self.assertGreater(len(items), 1000)
        for w in warnings:
            print("KEV drift warning:", w)

    def test_epss_live(self):
        with tempfile.TemporaryDirectory() as t:
            raw, _ = fetch_cached("epss.csv.gz", epss.EPSS_URL, pathlib.Path(t), offline=False)
        meta, scores, _ = epss.parse_epss(raw)
        self.assertGreater(len(scores), 200_000)

    def test_nvd_live_small_page(self):
        # one tiny request (2 records); the full pull is exercised by the real pipeline run
        import json
        with tempfile.TemporaryDirectory() as t:
            raw, _ = fetch_cached("nvd_small.json", nvd.NVD_URL + "?hasKev&resultsPerPage=2", pathlib.Path(t), offline=False, retry_delays=nvd.RETRY_DELAYS)
        doc = nvd._page_header(raw)
        self.assertEqual(len(doc["vulnerabilities"]), 2)
        for item in doc["vulnerabilities"]:
            rec = nvd.normalize(item["cve"])
            self.assertTrue(rec["desc"])
            self.assertIsNotNone(rec["best"])


if __name__ == "__main__":
    unittest.main()
