import unittest

import grade

ENTRY = {"cve": "CVE-2026-1", "model": "m1", "at": "2026-12-16T00:00:00Z", "band": "high", "conf": 0.77, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "score": 8.8, "expected": 7.9}
V3 = {"label": {"vec": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "type": "Primary"}, "v4": None}


class Grade(unittest.TestCase):
    def test_v3_grade_compares_band_and_each_metric(self):
        g = grade.grade_entry(ENTRY, V3, "2026-12-20T00:00:00Z")
        self.assertEqual(g["official_band"], "critical")
        self.assertFalse(g["band_correct"])
        self.assertTrue(g["within_one"])
        self.assertEqual(g["official"], "v3")
        self.assertEqual(g["official_score"], 9.8)
        self.assertEqual(g["score_err"], 1.9)
        self.assertEqual({k for k, ok in g["metrics_correct"].items() if not ok}, {"PR"})

    def test_correct_band(self):
        rec = {"label": {"vec": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "type": "Secondary"}}
        g = grade.grade_entry(ENTRY, rec, "t")
        self.assertTrue(g["band_correct"])
        self.assertEqual(g["official_source"], "Secondary")
        self.assertTrue(all(g["metrics_correct"].values()))

    def test_v4_only_is_graded_by_band_without_metrics(self):
        g = grade.grade_entry(ENTRY, {"label": None, "v4": {"score": 8.5, "type": "Primary"}}, "t")
        self.assertEqual(g["official"], "v4")
        self.assertTrue(g["band_correct"])
        self.assertNotIn("metrics_correct", g)

    def test_unscored_cve_is_not_graded_yet(self):
        self.assertIsNone(grade.grade_entry(ENTRY, {"label": None, "v4": None}, "t"))

    def test_ledger_grading_is_idempotent_and_skips_pending(self):
        ledger = [ENTRY, {**ENTRY, "cve": "CVE-2026-2"}, {**ENTRY, "cve": "CVE-2026-3"}]
        records = {"CVE-2026-1": V3, "CVE-2026-2": {"label": None, "v4": None}}
        done = set()
        first = grade.grade_ledger(ledger, done, records, "t")
        self.assertEqual([g["cve"] for g in first], ["CVE-2026-1"])
        self.assertEqual(grade.grade_ledger(ledger, done, records, "t"), [])
        # the same CVE under a new model version is a separate estimate and is graded separately
        self.assertEqual(len(grade.grade_ledger([{**ENTRY, "model": "m2"}], done, records, "t")), 1)

    def test_summary_waits_for_enough_grades_and_is_arithmetic(self):
        grades = [grade.grade_entry({**ENTRY, "cve": f"CVE-2026-{i}", "conf": 0.65 + (i % 3) * 0.1}, V3 if i % 4 else {"label": {"vec": ENTRY["vector"], "type": "Primary"}}, f"2026-12-{10 + i % 5:02d}T00:00:00Z") for i in range(40)]
        self.assertIsNone(grade.summarize(grades[:10]))
        s = grade.summarize(grades, pending=7)
        self.assertEqual(s["graded"], 40)
        self.assertEqual(s["pending"], 7)
        self.assertEqual(s["band_correct"], round(sum(g["band_correct"] for g in grades) / 40, 3))
        self.assertEqual(s["models"], ["m1"])
        self.assertTrue(all(b["n"] >= 5 for b in s["by_confidence"]))


if __name__ == "__main__":
    unittest.main()
