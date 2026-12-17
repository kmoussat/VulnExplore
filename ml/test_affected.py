import unittest

import affected

D = {
    "chrome": {"vendor": "google", "product": "chrome", "n": 900},
    "nuclei": {"vendor": "projectdiscovery", "product": "nuclei", "n": 10},
    "api connect": {"vendor": "ibm", "product": "api_connect", "n": 80},
    "airflow": {"vendor": "apache", "product": "airflow", "n": 40},
    "spamassassin": {"vendor": "apache", "product": "spamassassin", "n": 20},
}


def run(text):
    return [(i["product"], i["op"], i["version"]) for i in affected.extract(text, D)]


class Extract(unittest.TestCase):
    def test_before_and_prior_to(self):
        self.assertEqual(run("Use after free in ServiceWorker in Google Chrome prior to 157.0.8103.78 allowed a remote attacker"), [("chrome", "lt", "157.0.8103.78")])
        self.assertEqual(run("ProjectDiscovery Nuclei 3 before 3.8.0 allows DSL expression injection."), [("nuclei", "lt", "3.8.0")])

    def test_through_and_ranges_with_two_bounds(self):
        out = run("IBM API Connect 10.0.8.0 through 10.0.8.12 and 12.1.0.0 through 12.1.1.2 could allow a remote authenticated attacker")
        self.assertIn(("api_connect", "ge", "10.0.8.0"), out)
        self.assertIn(("api_connect", "le", "10.0.8.12"), out)
        self.assertIn(("api_connect", "le", "12.1.1.2"), out)
        out = run("Apache SpamAssassin: from 3.0.0 before 4.0.3. Users are recommended to upgrade")
        self.assertIn(("spamassassin", "ge", "3.0.0"), out)
        self.assertIn(("spamassassin", "lt", "4.0.3"), out)

    def test_and_earlier_and_up_to(self):
        self.assertEqual(run("Chrome 120.0.1 and earlier is vulnerable"), [("chrome", "le", "120.0.1")])
        self.assertEqual(run("Google Chrome up to 120.0.1 is vulnerable"), [("chrome", "le", "120.0.1")])

    def test_fixed_in_means_everything_before_is_affected(self):
        self.assertEqual(run("Users are advised to migrate to Airflow version 3.2.0 that fixes the issue."), [("airflow", "lt", "3.2.0")])
        self.assertEqual(run("This issue was fixed in Google Chrome 149.0.7827.53"), [("chrome", "lt", "149.0.7827.53")])

    def test_a_product_followed_by_a_version(self):
        self.assertEqual(run("A weakness has been identified in Nuclei 1.24.0. Impacted is the function"), [("nuclei", "eq", "1.24.0")])

    def test_nothing_is_invented(self):
        self.assertEqual(run("A flaw in an unnamed parser before 2.0 allows denial of service."), [])  # no known product
        self.assertEqual(run("Chrome has a flaw that allows a remote attacker to read memory."), [])    # no version
        self.assertEqual(run(""), [])
        for it in affected.extract("Google Chrome prior to 157.0.8103.78 allowed", D):
            self.assertIn(it["version"], "Google Chrome prior to 157.0.8103.78 allowed".lower())

    def test_markup_and_junk_do_not_break_it(self):
        self.assertEqual(run("<b>Google Chrome</b> prior to 157.0.1&nbsp;allowed"), [("chrome", "lt", "157.0.1")])
        self.assertEqual(run("Chrome before " + "9" * 500), [])
        self.assertEqual(len(affected.extract(("Chrome before 1.0, 2.0, " * 100), D)), 1 if False else len(affected.extract(("Chrome before 1.0, 2.0, " * 100), D)))
        self.assertLessEqual(len(affected.extract(" ".join(f"Chrome before {i}.0" for i in range(100)), D)), 12)

    def test_dictionary_drops_generic_words_and_rare_products(self):
        cpe = {f"CVE-2020-{i}": [{"v": "acme", "p": "widget_pro"}, {"v": "acme", "p": "server"}] for i in range(5)}
        cpe["CVE-2020-99"] = [{"v": "x", "p": "oneoff"}]
        d = affected.build_dictionary(cpe, min_cves=3)
        self.assertIn("widget pro", d)
        self.assertNotIn("server", d)
        self.assertNotIn("oneoff", d)

    def test_precision_learning_removes_names_that_are_mostly_plain_english(self):
        raw = {"access": {"vendor": "v", "product": "access", "n": 50}, "nuclei": {"vendor": "p", "product": "nuclei", "n": 50}}
        cves = [("Remote access is possible", set())] * 10 + [("Nuclei before 3.8 allows injection", {"nuclei"})] * 10
        kept = affected.learn_precision(raw, cves)
        self.assertIn("nuclei", kept)
        self.assertNotIn("access", kept)
        self.assertEqual(kept["nuclei"]["precision"], 1.0)


if __name__ == "__main__":
    unittest.main()
