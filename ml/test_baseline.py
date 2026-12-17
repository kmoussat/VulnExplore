import unittest

import numpy as np

from baseline import decode, evaluate
from cvss import METRICS, VALUES, base_score, parse_vector

VEC_A = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8 critical
VEC_B = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"  # 7.8 high
VEC_C = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"  # 6.1 medium


def rows(vecs):
    return [{"y": parse_vector(v), "label": {"type": "Primary"}} for v in vecs]


def probs_for(vecs, wrong=()):
    """Probability matrices that put 0.9 on the true class (or on a wrong one for the listed row indexes)."""
    out = {}
    for k in METRICS:
        classes = np.array(VALUES[k])
        p = np.full((len(vecs), len(classes)), 0.1 / (len(classes) - 1))
        for i, v in enumerate(vecs):
            true = parse_vector(v)[k]
            idx = list(classes).index(true)
            if i in wrong:
                idx = (idx + 1) % len(classes)
            p[i] = 0.1 / (len(classes) - 1)
            p[i][idx] = 0.9
        out[k] = (classes, p)
    return out


class Evaluate(unittest.TestCase):
    majority = parse_vector(VEC_A)

    def test_perfect_predictions(self):
        vecs = [VEC_A, VEC_B, VEC_C, VEC_A]
        ev = evaluate(rows(vecs), probs_for(vecs), self.majority)
        self.assertEqual(ev["vector_exact_match"], 1.0)
        self.assertEqual(ev["severity_band_accuracy"], 1.0)
        self.assertEqual(ev["score_mae"], 0.0)
        for k in METRICS:
            self.assertEqual(ev["metrics"][k]["accuracy"], 1.0)

    def test_majority_baseline_is_scored_independently(self):
        vecs = [VEC_A, VEC_B, VEC_C, VEC_A]
        ev = evaluate(rows(vecs), probs_for(vecs), self.majority)
        self.assertEqual(ev["majority_vector_score"], 9.8)
        self.assertAlmostEqual(ev["majority_score_mae"], (0 + 2.0 + 3.7 + 0) / 4)
        self.assertEqual(ev["majority_band_accuracy"], 0.5)  # only the two 9.8 rows are critical

    def test_wrong_predictions_lower_every_number(self):
        vecs = [VEC_A, VEC_B, VEC_C, VEC_A]
        ev = evaluate(rows(vecs), probs_for(vecs, wrong={1, 2}), self.majority)
        self.assertEqual(ev["vector_exact_match"], 0.5)
        self.assertLess(ev["severity_band_accuracy"], 1.0)
        self.assertGreater(ev["score_mae"], 0.0)

    def test_decode_confidence_is_product_of_max_probabilities(self):
        vecs = [VEC_A]
        vec, conf = decode(probs_for(vecs), 0)
        self.assertEqual(vec, parse_vector(VEC_A))
        self.assertAlmostEqual(conf, 0.9 ** 8)

    def test_confidence_curve_orders_by_confidence(self):
        vecs = [VEC_A, VEC_B, VEC_C, VEC_A, VEC_B]
        p = probs_for(vecs, wrong={0})
        for k in METRICS:  # make row 0 (the wrong one) the least confident
            p[k][1][0][:] = 1.0 / len(p[k][0])
            p[k][1][0][(list(p[k][0]).index(parse_vector(vecs[0])[k]) + 1) % len(p[k][0])] += 0.01
        ev = evaluate(rows(vecs), p, self.majority)
        top = ev["confidence_curve"][-1]  # most confident 20%
        self.assertEqual(top["band_accuracy"], 1.0)
        self.assertLess(ev["confidence_curve"][0]["band_accuracy"], 1.0)


if __name__ == "__main__":
    unittest.main()
