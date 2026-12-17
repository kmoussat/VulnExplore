import copy
import json
import pathlib
import unittest

from vulnexplore_pipeline.errors import ContractError
from vulnexplore_pipeline.sources import nvd

FIX = pathlib.Path(__file__).parent / "fixtures"


def doc():
    return json.loads((FIX / "nvd_sample.json").read_text())


def b(d):
    return json.dumps(d).encode()


KEV_IDS = {v["cve"]["id"] for v in doc()["vulnerabilities"]}


class Parse(unittest.TestCase):
    def test_fixture_parses_and_matches_kev(self):
        meta, recs, warns = nvd.parse_nvd([b(doc())], kev_ids=KEV_IDS)
        self.assertEqual(set(recs), KEV_IDS)
        self.assertEqual(warns, [])
        self.assertIn("not endorsed or certified by the NVD", meta["notice"])
        r = next(iter(recs.values()))
        for key in ("published", "modified", "status", "desc", "cvss", "best", "cwes", "ssvc", "cpes", "cpes_total", "refs", "tags"):
            self.assertIn(key, r)
        self.assertTrue(r["desc"])

    def test_missing_top_level_key(self):
        d = doc(); del d["totalResults"]
        with self.assertRaisesRegex(ContractError, "totalResults"):
            nvd.parse_nvd([b(d)])

    def test_unexpected_format_or_version(self):
        d = doc(); d["version"] = "3.0"
        with self.assertRaisesRegex(ContractError, "format/version"):
            nvd.parse_nvd([b(d)])

    def test_count_mismatch(self):
        d = doc(); d["totalResults"] += 5
        with self.assertRaisesRegex(ContractError, "totalResults"):
            nvd.parse_nvd([b(d)])

    def test_duplicate_and_bad_id(self):
        d = doc(); d["vulnerabilities"].append(copy.deepcopy(d["vulnerabilities"][0])); d["totalResults"] += 1
        with self.assertRaisesRegex(ContractError, "duplicate"):
            nvd.parse_nvd([b(d)])
        d = doc(); d["vulnerabilities"][0]["cve"]["id"] = "NOT-A-CVE"
        with self.assertRaisesRegex(ContractError, "invalid CVE"):
            nvd.parse_nvd([b(d)])

    def test_missing_record_field(self):
        d = doc(); del d["vulnerabilities"][0]["cve"]["lastModified"]
        with self.assertRaisesRegex(ContractError, "lastModified"):
            nvd.parse_nvd([b(d)])

    def test_html_error_page(self):
        with self.assertRaisesRegex(ContractError, "not valid JSON"):
            nvd.parse_nvd([b"<html>rate limited</html>"])

    def test_kev_cross_check_warns_for_few_missing(self):
        ids = set(KEV_IDS) | {f"CVE-2020-{n:04d}" for n in range(1000, 1060)}
        # 3 present, 60 absent: far over the 5% limit
        with self.assertRaisesRegex(ContractError, "missing from NVD"):
            nvd.parse_nvd([b(doc())], kev_ids=ids)
        _, _, warns = nvd.parse_nvd([b(doc())], kev_ids=ids, max_missing=1.0)
        self.assertTrue(any("not returned" in w for w in warns))

    def test_records_not_in_kev_warn(self):
        _, _, warns = nvd.parse_nvd([b(doc())], kev_ids=set(list(KEV_IDS)[:2]), max_missing=1.0)
        self.assertTrue(any("not in the KEV" in w for w in warns))

    def test_unknown_new_fields_are_ignored(self):
        d = doc(); d["vulnerabilities"][0]["cve"]["somethingNew"] = {"x": 1}
        nvd.parse_nvd([b(d)])


class Normalize(unittest.TestCase):
    def cvss(self, items):
        return nvd._best_index(items)

    def m(self, v, t):
        return {"v": v, "type": t}

    def test_prefers_primary_then_newest_common_version(self):
        items = [self.m("3.1", "Secondary"), self.m("3.1", "Primary"), self.m("2.0", "Primary")]
        self.assertEqual(self.cvss(items), 1)
        self.assertEqual(self.cvss([self.m("2.0", "Primary"), self.m("3.0", "Primary")]), 1)
        self.assertEqual(self.cvss([self.m("4.0", "Secondary"), self.m("3.0", "Secondary")]), 1)
        self.assertIsNone(self.cvss([]))

    def test_v2_severity_comes_from_metric_level(self):
        out = nvd._cvss({"cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "baseSeverity": "HIGH", "cvssData": {"version": "2.0", "baseScore": 7.2, "vectorString": "AV:L"}}]})
        self.assertEqual(out[0]["sev"], "high")
        self.assertEqual(out[0]["score"], 7.2)

    def test_metric_without_score_is_skipped(self):
        self.assertEqual(nvd._cvss({"cvssMetricV31": [{"cvssData": {"version": "3.1"}}]}), [])

    def test_ssvc_merge(self):
        m = {"ssvcV203": [{"ssvcData": {"role": "CISA Coordinator", "options": [{"exploitation": "active"}, {"automatable": "yes"}, {"technicalImpact": "total"}]}}]}
        self.assertEqual(nvd._ssvc(m), {"exploitation": "active", "automatable": "yes", "technical_impact": "total"})
        self.assertIsNone(nvd._ssvc({}))

    def test_cpe_dedupe_cap_and_total(self):
        matches = [{"vulnerable": True, "criteria": f"cpe:2.3:a:v:p:{i}:*:*:*:*:*:*:*"} for i in range(200)]
        matches += [{"vulnerable": True, "criteria": "cpe:2.3:a:v:p:0:*:*:*:*:*:*:*"}, {"vulnerable": False, "criteria": "cpe:2.3:o:x:y:*:*:*:*:*:*:*:*"}]
        out, total = nvd._cpes([{"nodes": [{"cpeMatch": matches}]}])
        self.assertEqual(total, 200)
        self.assertEqual(len(out), nvd.MAX_CPES)

    def test_version_ranges_kept(self):
        out, _ = nvd._cpes([{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "c", "versionStartIncluding": "1.0", "versionEndExcluding": "2.0"}]}]}])
        self.assertEqual(out, [{"c": "c", "si": "1.0", "ee": "2.0"}])

    def test_references_deduplicated_with_merged_tags(self):
        refs = [
            {"url": "https://a/", "source": "x", "tags": ["Vendor Advisory"]},
            {"url": "https://b/", "source": "x"},
            {"url": "https://a/", "source": "y", "tags": ["Patch", "Vendor Advisory"]},
            {"source": "z"},
        ]
        self.assertEqual(nvd._refs(refs), [{"u": "https://a/", "t": ["Vendor Advisory", "Patch"]}, {"u": "https://b/"}])

    def test_english_description_preferred(self):
        c = copy.deepcopy(doc()["vulnerabilities"][0]["cve"])
        c["descriptions"] = [{"lang": "es", "value": "hola"}, {"lang": "en", "value": "hello"}]
        self.assertEqual(nvd.normalize(c)["desc"], "hello")


class Pagination(unittest.TestCase):
    def page(self, start, per, total):
        d = doc()
        d.update({"startIndex": start, "resultsPerPage": per, "totalResults": total})
        d["vulnerabilities"] = d["vulnerabilities"][:1]
        return b(d)

    def test_fetches_all_pages_with_pauses(self):
        calls, sleeps = [], []
        def fetch(start):
            calls.append(start)
            return self.page(start, 1, 3)
        pages = nvd.fetch_all(fetch, sleep=sleeps.append, pause=6)
        self.assertEqual(calls, [0, 1, 2])
        self.assertEqual(len(pages), 3)
        self.assertEqual(sleeps, [6, 6])  # a pause between requests, none after the last

    def test_single_page_has_no_pause(self):
        sleeps = []
        nvd.fetch_all(lambda s: self.page(s, 1, 1), sleep=sleeps.append)
        self.assertEqual(sleeps, [])

    def test_empty_page_stops_instead_of_looping(self):
        d = doc(); d["vulnerabilities"] = []; d["totalResults"] = 10
        with self.assertRaisesRegex(ContractError, "no results"):
            nvd.fetch_all(lambda s: b(d), sleep=lambda x: None)


if __name__ == "__main__":
    unittest.main()
