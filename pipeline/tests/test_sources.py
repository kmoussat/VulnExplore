import copy
import gzip
import json
import pathlib
import unittest

from vulnexplore_pipeline.errors import ContractError
from vulnexplore_pipeline.sources import epss, kev

FIX = pathlib.Path(__file__).parent / "fixtures"


def kev_doc():
    return json.loads((FIX / "kev_sample.json").read_text())


def kev_bytes(doc):
    return json.dumps(doc).encode()


def epss_gz(text):
    return gzip.compress(text.encode())


EPSS_OK = "#model_version:v1,score_date:2026-12-17T12:00:21Z\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\nCVE-2025-0002,0.01,0.2\n"


class KevContract(unittest.TestCase):
    def test_fixture_parses(self):
        meta, items, warnings = kev.parse_kev((FIX / "kev_sample.json").read_bytes(), min_items=1)
        self.assertEqual(meta["count"], 3)
        self.assertEqual(meta["license"], "CC0-1.0")
        self.assertEqual(warnings, [])
        item = next(iter(items.values()))
        for key in ("vendor", "product", "name", "desc", "action", "added", "due", "ransomware", "cwes", "refs"):
            self.assertIn(key, item)
        self.assertIn(item["ransomware"], ("known", "unknown"))

    def test_refs_are_only_http_urls(self):
        _, items, _ = kev.parse_kev((FIX / "kev_sample.json").read_bytes(), min_items=1)
        for it in items.values():
            for r in it["refs"]:
                self.assertTrue(r.startswith(("http://", "https://")))
                self.assertFalse(r.endswith((")", ".")))

    def test_count_mismatch(self):
        d = kev_doc(); d["count"] += 1
        with self.assertRaisesRegex(ContractError, "count"):
            kev.parse_kev(kev_bytes(d), min_items=1)

    def test_missing_required_key(self):
        d = kev_doc(); del d["vulnerabilities"][0]["vendorProject"]
        with self.assertRaisesRegex(ContractError, "missing keys"):
            kev.parse_kev(kev_bytes(d), min_items=1)

    def test_bad_cve_id(self):
        d = kev_doc(); d["vulnerabilities"][0]["cveID"] = "CVE-24-1"
        with self.assertRaisesRegex(ContractError, "invalid cveID"):
            kev.parse_kev(kev_bytes(d), min_items=1)

    def test_duplicate(self):
        d = kev_doc(); d["vulnerabilities"].append(copy.deepcopy(d["vulnerabilities"][0])); d["count"] += 1
        with self.assertRaisesRegex(ContractError, "duplicate"):
            kev.parse_kev(kev_bytes(d), min_items=1)

    def test_bad_date(self):
        d = kev_doc(); d["vulnerabilities"][0]["dateAdded"] = "16/12/2026"
        with self.assertRaisesRegex(ContractError, "ISO date"):
            kev.parse_kev(kev_bytes(d), min_items=1)

    def test_too_few_records_is_rejected(self):
        with self.assertRaisesRegex(ContractError, "at least"):
            kev.parse_kev((FIX / "kev_sample.json").read_bytes(), min_items=500)

    def test_unknown_new_key_warns_but_passes(self):
        d = kev_doc(); d["vulnerabilities"][0]["brandNewField"] = "x"
        _, _, warnings = kev.parse_kev(kev_bytes(d), min_items=1)
        self.assertTrue(any("brandNewField" in w for w in warnings))

    def test_not_json(self):
        with self.assertRaisesRegex(ContractError, "not valid JSON"):
            kev.parse_kev(b"<html>maintenance</html>", min_items=1)


class EpssContract(unittest.TestCase):
    def test_fixture_parses(self):
        meta, scores, _ = epss.parse_epss((FIX / "epss_sample.csv.gz").read_bytes(), min_rows=1)
        self.assertEqual(meta["model_version"][0], "v")
        self.assertGreaterEqual(meta["count"], 5)
        for e, p in scores.values():
            self.assertTrue(0 <= e <= 1 and 0 <= p <= 1)
        self.assertIn("Empirical Security", meta["attribution"])

    def test_ok_inline(self):
        meta, scores, _ = epss.parse_epss(epss_gz(EPSS_OK), min_rows=1)
        self.assertEqual(scores["CVE-2024-0001"], (0.5, 0.9))
        self.assertEqual(meta["score_date"], "2026-12-17T12:00:21Z")

    def test_missing_metadata_comment(self):
        with self.assertRaisesRegex(ContractError, "metadata comment"):
            epss.parse_epss(epss_gz("cve,epss,percentile\nCVE-2024-0001,0.5,0.9\n"), min_rows=1)

    def test_changed_columns(self):
        bad = EPSS_OK.replace("cve,epss,percentile", "id,score,pct")
        with self.assertRaisesRegex(ContractError, "columns"):
            epss.parse_epss(epss_gz(bad), min_rows=1)

    def test_score_out_of_range(self):
        bad = EPSS_OK.replace("0.5,0.9", "1.5,0.9")
        with self.assertRaisesRegex(ContractError, "out of"):
            epss.parse_epss(epss_gz(bad), min_rows=1)

    def test_non_numeric(self):
        bad = EPSS_OK.replace("0.5,0.9", "abc,0.9")
        with self.assertRaisesRegex(ContractError, "non-numeric"):
            epss.parse_epss(epss_gz(bad), min_rows=1)

    def test_duplicate_row(self):
        bad = EPSS_OK + "CVE-2024-0001,0.1,0.1\n"
        with self.assertRaisesRegex(ContractError, "duplicate"):
            epss.parse_epss(epss_gz(bad), min_rows=1)

    def test_bad_cve(self):
        bad = EPSS_OK.replace("CVE-2024-0001", "GHSA-xxxx")
        with self.assertRaisesRegex(ContractError, "invalid CVE"):
            epss.parse_epss(epss_gz(bad), min_rows=1)

    def test_too_few_rows(self):
        with self.assertRaisesRegex(ContractError, "at least"):
            epss.parse_epss(epss_gz(EPSS_OK), min_rows=100_000)

    def test_not_gzip(self):
        with self.assertRaisesRegex(ContractError, "gzip"):
            epss.parse_epss(b"plain text", min_rows=1)


if __name__ == "__main__":
    unittest.main()
