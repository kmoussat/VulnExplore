import unittest

import numpy as np

from cvss import BANDS, METRICS, base_score, severity
import estimator

NET = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
LOC = {"AV": "L", "AC": "L", "PR": "L", "UI": "R", "S": "U", "C": "L", "I": "L", "A": "N"}


def corpus(n=200):
    rows = []
    for i in range(n):
        if i % 10 == 9:  # a few rows with the rarer values so that every metric has at least two classes
            rows.append({"desc": f"The scope changes when a high privilege user triggers complex handling in module{i}", "cwes": ["CWE-20"], "hosts": ["other.example"], "y": {**LOC, "AC": "H", "S": "C"}, "pub": "2024-03-01"})
        elif i % 2 == 0:
            rows.append({"desc": f"A remote unauthenticated attacker can execute arbitrary code over the network in product{i % 7}", "cwes": ["CWE-94"], "hosts": ["vendor.example"], "y": NET, "pub": f"2024-01-{1 + i % 28:02d}"})
        else:
            rows.append({"desc": f"A local user with low privileges who is tricked into opening a file can read limited data in tool{i % 5}", "cwes": ["CWE-22"], "hosts": ["github.com"], "y": LOC, "pub": f"2024-02-{1 + i % 28:02d}"})
    return rows


class Estimator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = estimator.fit(corpus(), version="test", n_jobs=1, min_df=1)
        cls.combos = estimator.Combos(cls.model.classes)

    def test_combos_cover_every_value_combination(self):
        self.assertEqual(len(self.combos.scores), int(np.prod([len(self.model.classes[k]) for k in METRICS])))
        self.assertTrue(np.allclose(self.combos.band_matrix.sum(axis=1), 1))

    def test_distribution_sums_to_one_and_matches_the_formula(self):
        X = estimator.featurize(self.model, corpus(6))
        probs = estimator.metric_probs(self.model, X)
        bands, expected = self.combos.distribution(probs)
        self.assertTrue(np.allclose(bands.sum(axis=1), 1, atol=1e-6))
        self.assertTrue(np.all((expected >= 0) & (expected <= 10)))
        # a point-mass distribution must reproduce the official score
        point = {k: (self.model.classes[k], np.array([[1.0 if c == NET[k] else 0.0 for c in self.model.classes[k]]])) for k in METRICS}
        b, e = self.combos.distribution(point)
        self.assertEqual(round(float(e[0]), 1), base_score(NET))
        self.assertEqual(BANDS[int(np.argmax(b[0]))], severity(base_score(NET)))

    def test_learns_the_two_obvious_groups_and_explains_them(self):
        ests = estimator.estimate_rows(self.model, [
            {"desc": "A remote unauthenticated attacker can execute arbitrary code over the network", "cwes": ["CWE-94"], "hosts": ["vendor.example"]},
            {"desc": "A local user with low privileges who is tricked into opening a file can read limited data", "cwes": ["CWE-22"], "hosts": ["github.com"]},
        ], self.combos)
        self.assertEqual(ests[0]["metrics"]["AV"]["v"], "N")
        self.assertEqual(ests[1]["metrics"]["AV"]["v"], "L")
        self.assertEqual(ests[0]["band"], "critical")
        why = ests[0]["metrics"]["AV"]["why"]
        self.assertTrue(why and all(isinstance(t, str) for t in why))
        self.assertTrue(any(t in ("remote", "network", "unauthenticated", "remote unauthenticated") or "remote" in t or "network" in t for t in why), why)
        self.assertEqual(ests[1]["vector_score"], base_score(LOC))
        self.assertIn("CVSS:3.1/AV:L", ests[1]["vector"])
        for e in ests:
            self.assertAlmostEqual(sum(e["bands"].values()), 1.0, delta=0.03)

    def test_explanations_skip_hosts_and_filler_words_but_keep_the_weakness_type(self):
        e = estimator.estimate_rows(self.model, [{"desc": "A remote unauthenticated attacker can execute arbitrary code over the network", "cwes": ["CWE-94"], "hosts": ["vendor.example"]}], self.combos)[0]
        every = [t for m in e["metrics"].values() for t in m["why"]]
        self.assertFalse(any("host_" in t or t.startswith("meta:") for t in every), every)
        self.assertFalse(any(t in ("the", "can be", "a") for t in every), every)
        self.assertTrue(any(t.startswith("weakness type CWE-") for t in every), every)

    def test_unknown_text_still_gives_a_valid_estimate(self):
        e = estimator.estimate_rows(self.model, [{"desc": "zzz qqq xxx"}], self.combos)[0]
        self.assertIn(e["band"], BANDS)
        self.assertTrue(0 <= e["band_p"] <= 1)

    def test_threshold_calibration(self):
        rng = np.random.default_rng(0)
        p = rng.uniform(0.3, 1, 2000)
        hit = rng.uniform(size=2000) < p  # a well-calibrated model: accuracy equals confidence
        t, cov, acc = estimator.calibrate_threshold(p, hit, target=0.8)
        self.assertIsNotNone(t)
        self.assertGreaterEqual(acc, 0.8)
        self.assertGreater(t, 0.5)
        self.assertLess(cov, 1.0)
        # an unreachable target gives no threshold instead of a made-up one
        self.assertIsNone(estimator.calibrate_threshold(p, np.zeros(2000, bool), target=0.8)[0])

    def test_no_explanation_terms_repeat_each_other(self):
        e = estimator.estimate_rows(self.model, [{"desc": "A remote unauthenticated attacker can execute arbitrary code over the network", "cwes": ["CWE-94"], "hosts": []}], self.combos)[0]
        for k in METRICS:
            why = e["metrics"][k]["why"]
            for a in why:
                for b in why:
                    if a is not b:
                        self.assertFalse(a in b, (k, why))


if __name__ == "__main__":
    unittest.main()


class BuildEstimates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import estimate
        cls.estimate = estimate
        cls.model = estimator.fit(corpus(), version="test", n_jobs=1, min_df=1)
        cls.model.min_conf = 0.0

    def rec(self, desc, state="none", **kw):
        return {"state": state, "desc": desc, "cwes": ["CWE-94"], "refs": ["https://vendor.example/a"], "published": "2026-12-16T10:00:00.000", **kw}

    def test_only_unscored_cves_get_an_estimate(self):
        fresh = {
            "CVE-2026-0001": self.rec("A remote unauthenticated attacker can execute arbitrary code over the network"),
            "CVE-2026-0002": self.rec("A remote unauthenticated attacker can execute arbitrary code over the network", state="cna"),
            "CVE-2026-0003": self.rec("A remote unauthenticated attacker can execute arbitrary code over the network", state="nvd"),
            "CVE-2026-0004": self.rec("", state="none"),
        }
        out, stats = self.estimate.build_estimates(self.model, fresh)
        self.assertEqual(list(out), ["CVE-2026-0001"])
        self.assertEqual(stats, {"candidates": 1, "published": 1})
        e = out["CVE-2026-0001"]
        self.assertEqual(set(e), {"band", "conf", "expected", "bands", "vector", "score", "metrics"})
        self.assertEqual(set(e["metrics"]), set(METRICS))
        self.assertLessEqual(max(len(m["why"]) for m in e["metrics"].values()), self.estimate.KEEP_WHY)

    def test_low_confidence_estimates_are_withheld(self):
        self.model.min_conf = 1.01
        try:
            out, stats = self.estimate.build_estimates(self.model, {"CVE-2026-0001": self.rec("A remote unauthenticated attacker can execute arbitrary code")})
        finally:
            self.model.min_conf = 0.0
        self.assertEqual(out, {})
        self.assertEqual(stats, {"candidates": 1, "published": 0})

    def test_reference_hosts_are_extracted_safely(self):
        self.assertEqual(self.estimate._hosts(["https://A.example/x", "https://a.example/y", "not a url", "javascript:alert(1)", "http://[bad"]), ["a.example"])


class BuildInferred(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import cwe_model
        import estimate
        cls.cm, cls.estimate = cwe_model, estimate
        cwe_model.MIN_CLASS = 3
        rows = []
        for i in range(60):
            if i % 2:
                rows.append({"desc": f"Cross-site scripting allows script injection in the web page of product{i % 5}", "cwes": ["CWE-79"], "hosts": ["a.example"], "pub": "2024-01-01"})
            else:
                rows.append({"desc": f"SQL injection in the query parameter lets an attacker run database commands in tool{i % 5}", "cwes": ["CWE-89"], "hosts": ["b.example"], "pub": "2024-01-01"})
        cls.model = cwe_model.fit(rows, "t", C=10, max_iter=50)
        cls.model.min_conf = 0.0
        cls.dictionary = {"chrome": {"vendor": "google", "product": "chrome", "precision": 0.95}, "access": {"vendor": "ms", "product": "access", "precision": 0.2}}

    def rec(self, desc, **kw):
        return {"state": "none", "desc": desc, "cwes": [], "products": [], "refs": ["https://a.example/x"], "published": "2026-12-16T00:00:00.000", **kw}

    def test_cwe_only_for_cves_that_list_none(self):
        fresh = {"CVE-2026-1": self.rec("Cross-site scripting allows script injection in the web page"),
                 "CVE-2026-2": self.rec("Cross-site scripting allows script injection in the web page", cwes=["CWE-20"]),
                 "CVE-2026-3": self.rec("Cross-site scripting allows script injection in the web page", cwes=["NVD-CWE-noinfo"])}
        out, stats = self.estimate.build_inferred(self.model, None, fresh)
        self.assertEqual(sorted(out), ["CVE-2026-1", "CVE-2026-3"])  # a placeholder is not a real CWE
        self.assertEqual(out["CVE-2026-1"]["cwe"]["top"][0]["id"], "CWE-79")
        self.assertEqual(stats, {"cwe": 2, "affected": 0})

    def test_low_confidence_cwe_is_withheld(self):
        self.model.min_conf = 1.01
        try:
            out, _ = self.estimate.build_inferred(self.model, None, {"CVE-2026-1": self.rec("Cross-site scripting allows script injection")})
        finally:
            self.model.min_conf = 0.0
        self.assertEqual(out, {})

    def test_affected_only_when_nvd_lists_no_products_and_only_for_precise_names(self):
        fresh = {"CVE-2026-1": self.rec("Google Chrome prior to 157.0.1 allowed a remote attacker"),
                 "CVE-2026-2": self.rec("Google Chrome prior to 157.0.1 allowed a remote attacker", products=["google:chrome"]),
                 "CVE-2026-3": self.rec("Remote access before 3.0 is possible")}
        out, stats = self.estimate.build_inferred(None, self.dictionary, fresh)
        self.assertEqual(list(out), ["CVE-2026-1"])
        self.assertEqual(out["CVE-2026-1"]["affected"], [{"vendor": "google", "product": "chrome", "op": "lt", "version": "157.0.1"}])
        self.assertEqual(stats, {"cwe": 0, "affected": 1})
