import unittest

import retrain

BASE = {"n": 1000, "band_accuracy": 0.60, "coverage": 0.55, "published_accuracy": 0.73, "calibration_gap": 0.03}


class Gate(unittest.TestCase):
    def test_an_equal_or_better_challenger_passes(self):
        self.assertEqual(retrain.gate(BASE, {**BASE, "band_accuracy": 0.62}), (True, []))
        self.assertTrue(retrain.gate(BASE, dict(BASE))[0])

    def test_small_noise_is_tolerated_but_real_regressions_are_not(self):
        self.assertTrue(retrain.gate(BASE, {**BASE, "band_accuracy": 0.595, "published_accuracy": 0.725})[0])
        ok, why = retrain.gate(BASE, {**BASE, "band_accuracy": 0.57})
        self.assertFalse(ok)
        self.assertIn("band accuracy", why[0])
        ok, why = retrain.gate(BASE, {**BASE, "published_accuracy": 0.70})
        self.assertFalse(ok)
        self.assertIn("published estimates", why[0])

    def test_worse_calibration_or_collapsed_coverage_blocks(self):
        self.assertFalse(retrain.gate(BASE, {**BASE, "calibration_gap": 0.06})[0])
        self.assertFalse(retrain.gate(BASE, {**BASE, "coverage": 0.2})[0])

    def test_a_challenger_that_publishes_nothing_is_rejected(self):
        ok, why = retrain.gate(BASE, {**BASE, "published_accuracy": None, "coverage": 0.0})
        self.assertFalse(ok)
        self.assertTrue(why)

    def test_every_failed_reason_is_reported(self):
        ok, why = retrain.gate(BASE, {"n": 1, "band_accuracy": 0.5, "coverage": 0.1, "published_accuracy": 0.5, "calibration_gap": 0.2})
        self.assertFalse(ok)
        self.assertEqual(len(why), 4)


if __name__ == "__main__":
    unittest.main()
