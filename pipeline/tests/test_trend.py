import gzip
import json
import pathlib
import tempfile
import unittest

from vulnexplore_pipeline import cli
from vulnexplore_pipeline.errors import ContractError, FetchError
from vulnexplore_pipeline.sources import trend

FIX = pathlib.Path(__file__).parent / "fixtures"
EPSS = (FIX / "epss_sample.csv.gz").read_bytes()


class Pure(unittest.TestCase):
    def test_snapshot_dates_are_oldest_first_and_exact(self):
        self.assertEqual(trend.snapshot_dates("2026-12-17T12:00:21Z"), ["2026-11-17", "2026-12-03", "2026-12-10"])
        with self.assertRaises(ContractError):
            trend.snapshot_dates("not a date")

    def test_build_trend_keeps_only_wanted_ids_and_marks_gaps(self):
        snaps = [("2026-11-17", {"CVE-2020-1": (0.1, 0.5), "CVE-2020-2": (0.2, 0.6)}), ("2026-12-03", {"CVE-2020-1": (0.3, 0.7)}), ("2026-12-10", {"CVE-2020-1": (0.9, 0.99), "CVE-2020-9": (0.5, 0.5)})]
        t = trend.build_trend(snaps, {"CVE-2020-1", "CVE-2020-2", "CVE-2020-3"})
        self.assertEqual(t["dates"], ["2026-11-17", "2026-12-03", "2026-12-10"])
        self.assertEqual(t["items"], {"CVE-2020-1": [0.1, 0.3, 0.9], "CVE-2020-2": [0.2, None, None]})

    def test_a_missing_archive_is_skipped_with_a_warning_but_a_broken_one_fails(self):
        def fetch(d):
            if d == "2026-12-03":
                raise FetchError("404")
            return EPSS
        snaps, warns = trend.load_snapshots("2026-12-17T12:00:21Z", fetch, min_rows=1)
        self.assertEqual([d for d, _ in snaps], ["2026-11-17", "2026-12-10"])
        self.assertEqual(len(warns), 1)
        with self.assertRaises(ContractError):
            trend.load_snapshots("2026-12-17T12:00:21Z", lambda d: b"not gzip", min_rows=1)


class Publish(unittest.TestCase):
    def run_cli(self, out, *extra):
        return cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"), "--epss-file", str(FIX / "epss_sample.csv.gz"), "--skip-nvd", "--min-kev", "1", "--min-epss", "1", *extra])

    def test_off_by_default(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            self.assertEqual(self.run_cli(out), 0)
            self.assertFalse((out / "epss_trend.json").exists())

    def test_published_from_files(self):
        def day_file(d, a, b):
            path = pathlib.Path(d) / f"day_{a}.csv.gz"
            path.write_bytes(gzip.compress(f"#model_version:v1,score_date:2026-12-10T12:00:00Z\ncve,epss,percentile\nCVE-2022-32793,{a},0.5\nCVE-2022-26771,{b},0.6\nCVE-1999-0001,0.5,0.5\n".encode()))
            return str(path)
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            old, new = day_file(t, 0.1, 0.4), day_file(t, 0.2, 0.9)
            self.assertEqual(self.run_cli(out, "--trend-file", f"2026-11-17={old}", "--trend-file", f"2026-12-10={new}"), 0)
            tr = json.loads((out / "epss_trend.json").read_text())
            m = json.loads((out / "manifest.json").read_text())
            self.assertEqual(tr["dates"], ["2026-11-17", "2026-12-10"])
            self.assertEqual(tr["items"], {"CVE-2022-26771": [0.4, 0.9], "CVE-2022-32793": [0.1, 0.2]})  # only the CVEs the site shows
            self.assertEqual(m["sources"]["trend"], {"dates": tr["dates"], "count": 2})
            self.assertIn("epss_trend.json", m["files"])


if __name__ == "__main__":
    unittest.main()
