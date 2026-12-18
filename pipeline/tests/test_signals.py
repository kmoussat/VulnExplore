import json
import pathlib
import tempfile
import unittest

from vulnexplore_pipeline import cli
from vulnexplore_pipeline.errors import ContractError
from vulnexplore_pipeline.sources import signals

FIX = pathlib.Path(__file__).parent / "fixtures"
EDB = (FIX / "edb_sample.csv").read_bytes()
MSF = (FIX / "msf_sample.json").read_bytes()


class Parse(unittest.TestCase):
    def test_exploit_db_maps_cves_to_entries_newest_first(self):
        d = signals.parse_edb(EDB, min_rows=1)
        e = d["CVE-2021-44228"]
        self.assertTrue(all(set(x) == {"id", "title", "type", "date", "verified"} for x in e))
        self.assertEqual([x["date"] for x in e], sorted([x["date"] for x in e], reverse=True))
        self.assertEqual(e[0]["id"], 999001)  # the 2026 entry that lists several CVEs
        self.assertIn(999001, [x["id"] for x in d["CVE-2018-13379"]])
        self.assertNotIn(999002, [x["id"] for v in d.values() for x in v])  # lists no CVE
        self.assertTrue(e[0]["title"].startswith("<script>"), "stored as text; the page escapes it")

    def test_exploit_db_contract(self):
        with self.assertRaisesRegex(ContractError, "missing columns"):
            signals.parse_edb(b"id,description\n1,x\n", min_rows=1)
        with self.assertRaisesRegex(ContractError, "only 16 rows"):
            signals.parse_edb(EDB)

    def test_metasploit_keeps_exploit_modules_only(self):
        d = signals.parse_msf(MSF, min_modules=1)
        mods = [m for v in d.values() for m in v]
        self.assertTrue(mods)
        for m in mods:
            self.assertRegex(m["path"], r"^/modules/exploits/[A-Za-z0-9_./-]+\.rb$")
        raw = json.loads(MSF)
        aux_cves = {r for v in raw.values() if v["type"] != "exploit" for r in v["references"] if r.startswith("CVE-")}
        exploit_cves = {r for v in raw.values() if v["type"] == "exploit" for r in v["references"] if r.startswith("CVE-")}
        self.assertEqual(set(d), exploit_cves)
        self.assertTrue(aux_cves - exploit_cves, "the fixture has a CVE only an auxiliary module lists, which must be left out")

    def test_metasploit_rejects_odd_paths_and_bad_shapes(self):
        doc = json.loads(MSF)
        k = next(k for k, v in doc.items() if v["type"] == "exploit")
        doc[k]["path"] = "/modules/exploits/../../etc/passwd"
        out = signals.parse_msf(json.dumps(doc).encode(), min_modules=1)
        self.assertFalse(any(".." in m["path"] for v in out.values() for m in v))
        with self.assertRaisesRegex(ContractError, "not valid JSON"):
            signals.parse_msf(b"{", min_modules=1)
        with self.assertRaisesRegex(ContractError, "at least"):
            signals.parse_msf(MSF)
        bad = json.loads(MSF)
        del bad[k]["references"]
        with self.assertRaisesRegex(ContractError, "lacks references"):
            signals.parse_msf(json.dumps(bad).encode(), min_modules=1)

    def test_build_signals_covers_only_wanted_ids_and_caps_entries(self):
        edb = {"CVE-2021-0001": [{"id": i, "title": "t", "type": "x", "date": "2020-01-0%d" % (i % 9 + 1), "verified": False} for i in range(9)]}
        out = signals.build_signals(edb, {"CVE-2021-0002": [{"path": "/modules/exploits/a.rb", "name": "n", "fullname": "exploit/a", "rank": 600, "date": ""}]}, {"CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"})
        self.assertEqual(set(out), {"CVE-2021-0001", "CVE-2021-0002"})
        self.assertEqual(len(out["CVE-2021-0001"]["edb"]), signals.PER_SOURCE)
        self.assertEqual(out["CVE-2021-0001"]["edb_total"], 9)
        self.assertNotIn("msf", out["CVE-2021-0001"])


class Publish(unittest.TestCase):
    def run_cli(self, out, *extra):
        return cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"), "--epss-file", str(FIX / "epss_sample.csv.gz"), "--skip-nvd", "--min-kev", "1", "--min-epss", "1", *extra])

    def test_off_by_default(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            self.assertEqual(self.run_cli(out), 0)
            self.assertFalse((out / "signals.json").exists())
            self.assertNotIn("signals", json.loads((out / "manifest.json").read_text())["sources"])

    def test_published_with_counts_and_notices(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            kev_ids = set(json.loads((FIX / "kev_sample.json").read_text())["vulnerabilities"][i]["cveID"] for i in range(3))
            self.assertEqual(self.run_cli(out, "--edb-file", str(FIX / "edb_sample.csv"), "--msf-file", str(FIX / "msf_sample.json"), "--min-edb", "1", "--min-msf", "1"), 0)
            m = json.loads((out / "manifest.json").read_text())
            s = json.loads((out / "signals.json").read_text())["items"]
            self.assertEqual(m["sources"]["signals"]["count"], len(s))
            self.assertEqual(len(m["sources"]["signals"]["notices"]), 2)
            self.assertTrue(set(s) <= kev_ids, "only CVEs the site shows get a signal")
            self.assertIn("signals.json", m["files"])

    def test_a_broken_source_publishes_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            self.assertEqual(self.run_cli(out, "--edb-file", str(FIX / "edb_sample.csv"), "--msf-file", str(FIX / "msf_sample.json")), 2)  # default minimums are not met by the tiny fixtures
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
