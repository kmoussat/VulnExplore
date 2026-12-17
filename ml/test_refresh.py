import datetime as dt
import json
import pathlib
import tempfile
import unittest

import prepare
import refresh

FIX = pathlib.Path(__file__).parent.parent / "pipeline" / "tests" / "fixtures" / "nvd_fresh_sample.json"


def cves():
    return [v["cve"] for v in json.loads(FIX.read_text())["vulnerabilities"]]


class Refresh(unittest.TestCase):
    def test_windows_cover_the_range_without_gaps_and_stay_short(self):
        a, b = dt.datetime(2026, 1, 1), dt.datetime(2026, 12, 17)
        w = refresh.windows(a, b)
        self.assertEqual(w[0][0], a)
        self.assertEqual(w[-1][1], b)
        for (s1, e1), (s2, _) in zip(w, w[1:]):
            self.assertEqual(e1, s2)
        self.assertTrue(all(e - s <= dt.timedelta(days=120) for s, e in w))
        self.assertEqual(refresh.windows(b, b), [])

    def test_merge_adds_then_replaces_by_id(self):
        store = {}
        added, replaced = refresh.merge(store, cves())
        self.assertEqual((added, replaced), (12, 0))
        # a CVE that gets scored later replaces its unscored record
        c = cves()[0]
        before = store[c["id"]]["label"]
        c = json.loads(json.dumps(c))
        c.setdefault("metrics", {})["cvssMetricV31"] = [{"type": "Primary", "source": "nvd@nist.gov", "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8}}]
        added, replaced = refresh.merge(store, [c])
        self.assertEqual((added, replaced), (0, 1))
        self.assertEqual(len(store), 12)
        self.assertEqual(store[c["id"]]["label"]["vec"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertNotEqual(before, store[c["id"]]["label"])

    def test_records_without_a_description_are_skipped(self):
        c = json.loads(json.dumps(cves()[0]))
        c["descriptions"] = []
        self.assertEqual(refresh.merge({}, [c]), (0, 0))

    def test_jsonl_round_trip_is_sorted_and_atomic(self):
        store = {}
        refresh.merge(store, cves())
        with tempfile.TemporaryDirectory() as t:
            p = pathlib.Path(t) / "x.jsonl"
            refresh.write_jsonl(p, store)
            self.assertEqual(refresh.read_jsonl(p), store)
            ids = [json.loads(line)["id"] for line in p.read_text().splitlines()]
            self.assertEqual(ids, sorted(ids))
            self.assertEqual([f.name for f in pathlib.Path(t).iterdir()], ["x.jsonl"])

    def test_v4_score_is_kept_for_grading_by_band(self):
        recs = {}
        refresh.merge(recs, cves())
        with_v4 = [r for r in recs.values() if r["v4"]]
        self.assertTrue(all(isinstance(r["v4"]["score"], (int, float)) for r in with_v4))
        self.assertTrue(prepare.best_v4({}) is None)


if __name__ == "__main__":
    unittest.main()
