import copy
import datetime as dt
import json
import pathlib
import tempfile
import unittest

from vulnexplore_pipeline import cli
from vulnexplore_pipeline.errors import ContractError
from vulnexplore_pipeline.sources import fresh

FIX = pathlib.Path(__file__).parent / "fixtures"


def doc():
    return json.loads((FIX / "nvd_fresh_sample.json").read_text())


def b(d):
    return json.dumps(d).encode()


class Parse(unittest.TestCase):
    def test_fixture_parses_with_all_three_states(self):
        meta, recs, _ = fresh.parse_fresh([b(doc())])
        self.assertEqual(meta["count"], 12)
        self.assertEqual(meta["states"], {"nvd": 3, "cna": 4, "none": 5})
        self.assertIn("not endorsed or certified by the NVD", meta["notice"])
        self.assertIn("MITRE", meta["copyright"])
        for r in recs.values():
            self.assertEqual(set(r), {"published", "modified", "status", "desc", "cvss", "best", "state", "cwes", "ssvc", "products", "refs", "refs_total"})
            self.assertLessEqual(len(r["refs"]), fresh.MAX_REFS)
            self.assertLessEqual(len(r["desc"]), fresh.MAX_DESC)
            self.assertEqual(r["state"], fresh.score_state(r["cvss"]))

    def test_score_state_rules(self):
        v3 = {"v": "3.1", "type": "Primary"}
        self.assertEqual(fresh.score_state([v3]), "nvd")
        self.assertEqual(fresh.score_state([{"v": "3.1", "type": "Secondary"}]), "cna")
        self.assertEqual(fresh.score_state([{"v": "4.0", "type": "Secondary"}]), "cna")
        # CVSS v2 alone does not count: it is retired and says little about modern severity
        self.assertEqual(fresh.score_state([{"v": "2.0", "type": "Primary"}]), "none")
        self.assertEqual(fresh.score_state([]), "none")

    def test_min_items_guard(self):
        with self.assertRaisesRegex(ContractError, "at least 50"):
            fresh.parse_fresh([b(doc())], min_items=50)

    def test_contract_failures(self):
        d = doc(); d["vulnerabilities"].append(copy.deepcopy(d["vulnerabilities"][0])); d["totalResults"] += 1
        with self.assertRaisesRegex(ContractError, "duplicate"):
            fresh.parse_fresh([b(d)])
        d = doc(); d["totalResults"] += 3
        with self.assertRaisesRegex(ContractError, "totalResults"):
            fresh.parse_fresh([b(d)])
        d = doc(); d["vulnerabilities"][0]["cve"]["id"] = "bad"
        with self.assertRaisesRegex(ContractError, "invalid CVE"):
            fresh.parse_fresh([b(d)])

    def test_by_day_groups_on_publication_date(self):
        _, recs, _ = fresh.parse_fresh([b(doc())])
        days = fresh.by_day(recs)
        self.assertEqual(sum(len(v) for v in days.values()), 12)
        for date, group in days.items():
            self.assertTrue(all(r["published"].startswith(date) for r in group.values()))

    def test_window(self):
        now = dt.datetime(2026, 12, 17, 22, 30, 5, tzinfo=dt.timezone.utc)
        self.assertEqual(fresh.window(7, now), ("2026-12-10T00:00:00.000", "2026-12-17T22:30:05.000"))
        for bad in (0, 91, -1):
            with self.assertRaises(ValueError):
                fresh.window(bad, now)
        url = fresh.page_url("2026-12-10T00:00:00.000", "2026-12-17T22:30:05.000", 2000)
        self.assertIn("pubStartDate=2026-12-10", url)
        self.assertIn("startIndex=2000", url)


class Publish(unittest.TestCase):
    def run_cli(self, out, *extra):
        return cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"), "--epss-file", str(FIX / "epss_sample.csv.gz"),
                         "--skip-nvd", "--min-kev", "1", "--min-epss", "1", *extra])

    def test_fresh_files_index_and_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            self.assertEqual(self.run_cli(out, "--fresh-file", str(FIX / "nvd_fresh_sample.json"), "--min-fresh", "1"), 0)
            m = json.loads((out / "manifest.json").read_text())
            idx = json.loads((out / "fresh" / "index.json").read_text())
            self.assertEqual(sum(d["count"] for d in idx["days"]), 12)
            self.assertEqual(sum(d["unscored"] for d in idx["days"]), 5)
            self.assertEqual([d["date"] for d in idx["days"]], sorted((d["date"] for d in idx["days"]), reverse=True))
            self.assertEqual(m["fresh_days"], sorted(d["date"] for d in idx["days"]))
            self.assertEqual(m["sources"]["fresh"]["count"], 12)
            for d in idx["days"]:
                name = f"fresh/{d['date']}.json"
                self.assertIn(name, m["files"])
                self.assertEqual(m["files"][name]["bytes"], d["bytes"])

    def test_fresh_off_by_default(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            self.assertEqual(self.run_cli(out), 0)
            m = json.loads((out / "manifest.json").read_text())
            self.assertNotIn("fresh", m["sources"])
            self.assertNotIn("fresh_days", m)
            self.assertFalse((out / "fresh").exists())

    def test_too_small_window_publishes_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            self.assertEqual(self.run_cli(out, "--fresh-file", str(FIX / "nvd_fresh_sample.json"), "--min-fresh", "500"), 2)
            self.assertFalse(out.exists())

    def test_deterministic(self):
        with tempfile.TemporaryDirectory() as t:
            a, c = pathlib.Path(t) / "a", pathlib.Path(t) / "c"
            for o in (a, c):
                self.run_cli(o, "--fresh-file", str(FIX / "nvd_fresh_sample.json"), "--min-fresh", "1")
            for f in a.rglob("*.json"):
                if f.name != "manifest.json":
                    self.assertEqual(f.read_bytes(), (c / f.relative_to(a)).read_bytes())


if __name__ == "__main__":
    unittest.main()
