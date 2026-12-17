import unittest

from cvss import base_score, parse_vector, severity

# Scores published by NVD/FIRST for well-known vectors.
KNOWN = {
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 8.8,
    "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
    "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.6,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N": 9.1,
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N": 6.4,
}


class Cvss(unittest.TestCase):
    def test_known_scores(self):
        for vec, want in KNOWN.items():
            self.assertEqual(base_score(parse_vector(vec)), want, vec)

    def test_parse_rejects_incomplete_or_other_versions(self):
        self.assertIsNone(parse_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))
        self.assertIsNone(parse_vector("AV:N/AC:L/Au:N/C:P/I:N/A:N"))  # CVSS v2
        self.assertIsNone(parse_vector("CVSS:3.1/AV:N/AC:L"))
        self.assertIsNone(parse_vector(""))
        self.assertIsNone(parse_vector(None))
        self.assertEqual(parse_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["AV"], "N")

    def test_severity_bands(self):
        self.assertEqual([severity(s) for s in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10)], ["none", "low", "low", "medium", "medium", "high", "high", "critical", "critical"])

    def test_scores_stay_in_range_for_every_vector(self):
        import itertools
        from cvss import METRICS, VALUES
        for combo in itertools.product(*(VALUES[m] for m in METRICS)):
            s = base_score(dict(zip(METRICS, combo)))
            self.assertTrue(0.0 <= s <= 10.0)
            self.assertEqual(round(s, 1), s)


if __name__ == "__main__":
    unittest.main()
