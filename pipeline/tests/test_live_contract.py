"""Opt-in contract test against the real upstream feeds: VE_LIVE=1 python -m unittest tests.test_live_contract"""
import os
import pathlib
import tempfile
import unittest

from vulnexplore_pipeline.http import fetch_cached
from vulnexplore_pipeline.sources import epss, kev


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


if __name__ == "__main__":
    unittest.main()
