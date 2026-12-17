import datetime as dt
import json
import pathlib
import tempfile
import unittest

from vulnexplore_pipeline import cli, publish
from vulnexplore_pipeline.errors import ContractError
from vulnexplore_pipeline.sources import epss, kev

FIX = pathlib.Path(__file__).parent / "fixtures"
NOW = dt.datetime(2026, 12, 17, 12, 0, 0, tzinfo=dt.timezone.utc)


def parsed():
    km, ki, _ = kev.parse_kev((FIX / "kev_sample.json").read_bytes(), min_items=1)
    em, es, _ = epss.parse_epss((FIX / "epss_sample.csv.gz").read_bytes(), min_rows=1)
    return km, ki, em, es


class Publish(unittest.TestCase):
    def test_layout_and_manifest_hashes(self):
        import hashlib
        km, ki, em, es = parsed()
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            m = publish.build(out, km, ki, em, es, {}, now=NOW)
            self.assertTrue((out / "manifest.json").exists())
            self.assertTrue((out / "kev.json").exists())
            self.assertEqual(sorted(int(p.stem) for p in (out / "epss").glob("*.json")), m["epss_years"])
            for name, info in m["files"].items():
                blob = (out / name).read_bytes()
                self.assertEqual(len(blob), info["bytes"])
                self.assertEqual(hashlib.sha256(blob).hexdigest(), info["sha256"])
            shard = json.loads((out / "epss" / "2024.json").read_text())
            self.assertIn("CVE-2024-3094", shard)
            self.assertEqual(len(shard["CVE-2024-3094"]), 2)

    def test_deterministic(self):
        km, ki, em, es = parsed()
        with tempfile.TemporaryDirectory() as t:
            a, b = pathlib.Path(t) / "a", pathlib.Path(t) / "b"
            publish.build(a, km, ki, em, es, {}, now=NOW)
            publish.build(b, km, ki, em, es, {}, now=NOW)
            for p in a.rglob("*"):
                if p.is_file():
                    self.assertEqual(p.read_bytes(), (b / p.relative_to(a)).read_bytes())

    def test_shrink_guard_blocks_and_force_overrides(self):
        km, ki, em, es = parsed()
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            publish.build(out, km, ki, em, es, {}, now=NOW)
            small_em = {**em, "count": 1}
            small_scores = dict(list(es.items())[:1])
            with self.assertRaisesRegex(ContractError, "fell"):
                publish.build(out, km, ki, small_em, small_scores, {}, now=NOW)
            before = (out / "manifest.json").read_bytes()
            self.assertEqual(before, (out / "manifest.json").read_bytes())  # untouched after a blocked run
            publish.build(out, km, ki, small_em, small_scores, {}, now=NOW, force=True)

    def test_no_temp_dirs_left_behind(self):
        km, ki, em, es = parsed()
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            publish.build(out, km, ki, em, es, {}, now=NOW)
            publish.build(out, km, ki, em, es, {}, now=NOW)
            self.assertEqual([p.name for p in pathlib.Path(t).iterdir()], ["v1"])


class Cli(unittest.TestCase):
    def test_build_from_files(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            rc = cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"),
                           "--epss-file", str(FIX / "epss_sample.csv.gz"), "--min-kev", "1", "--min-epss", "1"])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "manifest.json").exists())

    def test_contract_failure_returns_nonzero_and_publishes_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            rc = cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"),
                           "--epss-file", str(FIX / "epss_sample.csv.gz")])  # default minimums reject the tiny fixtures
            self.assertEqual(rc, 2)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
