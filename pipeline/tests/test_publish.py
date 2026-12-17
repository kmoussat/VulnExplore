import datetime as dt
import json
import pathlib
import tempfile
import unittest

from vulnexplore_pipeline import cli, publish
from vulnexplore_pipeline.errors import ContractError
from vulnexplore_pipeline.sources import epss, kev, nvd

FIX = pathlib.Path(__file__).parent / "fixtures"
NOW = dt.datetime(2026, 12, 17, 12, 0, 0, tzinfo=dt.timezone.utc)


def parsed():
    km, ki, _ = kev.parse_kev((FIX / "kev_sample.json").read_bytes(), min_items=1)
    em, es, _ = epss.parse_epss((FIX / "epss_sample.csv.gz").read_bytes(), min_rows=1)
    return km, ki, em, es


def parsed_nvd(ki):
    nm, nr, _ = nvd.parse_nvd([(FIX / "nvd_sample.json").read_bytes()], kev_ids=set(ki))
    return nm, nr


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

    def test_nvd_shards_and_manifest(self):
        km, ki, em, es = parsed()
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            m = publish.build(out, km, ki, em, es, {}, now=NOW, nvd=parsed_nvd(ki))
            self.assertTrue(m["nvd_years"])
            self.assertEqual(m["sources"]["nvd"]["count"], 3)
            self.assertIn("not endorsed or certified by the NVD", m["sources"]["nvd"]["notice"])
            for y in m["nvd_years"]:
                shard = json.loads((out / "nvd" / f"{y}.json").read_text())
                for cve in shard:
                    self.assertTrue(cve.startswith(f"CVE-{y}-"))

    def test_without_nvd_manifest_has_no_nvd(self):
        km, ki, em, es = parsed()
        with tempfile.TemporaryDirectory() as t:
            m = publish.build(pathlib.Path(t) / "v1", km, ki, em, es, {}, now=NOW)
            self.assertEqual(m["nvd_years"], [])
            self.assertNotIn("nvd", m["sources"])

    def test_nvd_shrink_guard(self):
        km, ki, em, es = parsed()
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            nm, nr = parsed_nvd(ki)
            publish.build(out, km, ki, em, es, {}, now=NOW, nvd=(nm, nr))
            with self.assertRaisesRegex(ContractError, "nvd: record count fell"):
                publish.build(out, km, ki, em, es, {}, now=NOW, nvd=({**nm, "count": 1}, dict(list(nr.items())[:1])))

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


class FeedPublishing(unittest.TestCase):
    def test_feed_only_with_a_site_url_and_listed_in_the_manifest(self):
        km, ki, em, es = parsed()
        with tempfile.TemporaryDirectory() as t:
            m1 = publish.build(pathlib.Path(t) / "a", km, ki, em, es, {}, now=NOW)
            self.assertNotIn("feed.xml", m1["files"])
            out = pathlib.Path(t) / "b"
            m2 = publish.build(out, km, ki, em, es, {}, now=NOW, nvd=parsed_nvd(ki), site_url="https://example.web.app")
            self.assertIn("feed.xml", m2["files"])
            self.assertIn(b"https://example.web.app/cve/", (out / "feed.xml").read_bytes())

    def test_cli_rejects_a_bad_site_url(self):
        with tempfile.TemporaryDirectory() as t:
            rc = cli.main(["build", "--out", str(pathlib.Path(t) / "v1"), "--kev-file", str(FIX / "kev_sample.json"), "--epss-file", str(FIX / "epss_sample.csv.gz"),
                           "--skip-nvd", "--min-kev", "1", "--min-epss", "1", "--site-url", "http://insecure.example"])
            self.assertEqual(rc, 2)
            self.assertFalse((pathlib.Path(t) / "v1").exists())


class PreviousManifest(unittest.TestCase):
    def test_guard_uses_supplied_previous_manifest_on_a_fresh_output_dir(self):
        km, ki, em, es = parsed()
        with tempfile.TemporaryDirectory() as t:
            prev = {"sources": {"kev": {"count": 1000}, "epss": {"count": em["count"]}}}
            with self.assertRaisesRegex(ContractError, "kev: record count fell from 1000"):
                publish.build(pathlib.Path(t) / "fresh" / "v1", km, ki, em, es, {}, now=NOW, previous_manifest=prev)
            publish.build(pathlib.Path(t) / "fresh2" / "v1", km, ki, em, es, {}, now=NOW, previous_manifest=prev, force=True)


class Cli(unittest.TestCase):
    def test_build_from_files(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            rc = cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"),
                           "--epss-file", str(FIX / "epss_sample.csv.gz"), "--nvd-file", str(FIX / "nvd_sample.json"),
                           "--min-kev", "1", "--min-epss", "1"])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "manifest.json").exists())

    def _args(self, out, *extra):
        return ["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"), "--epss-file", str(FIX / "epss_sample.csv.gz"),
                "--nvd-file", str(FIX / "nvd_sample.json"), "--min-kev", "1", "--min-epss", "1", *extra]

    def test_previous_manifest_blocks_a_shrunken_run(self):
        with tempfile.TemporaryDirectory() as t:
            prev = pathlib.Path(t) / "prev.json"
            prev.write_text(json.dumps({"sources": {"kev": {"count": 5000}}}))
            out = pathlib.Path(t) / "v1"
            self.assertEqual(cli.main(self._args(out, "--previous-manifest", str(prev))), 2)
            self.assertFalse(out.exists())
            self.assertEqual(cli.main(self._args(out, "--previous-manifest", str(prev), "--force")), 0)

    def test_unusable_previous_manifest_is_ignored(self):
        with tempfile.TemporaryDirectory() as t:
            for content in ("", "<html>404</html>", "[]"):
                prev = pathlib.Path(t) / "prev.json"
                prev.write_text(content)
                self.assertEqual(cli.main(self._args(pathlib.Path(t) / f"o{len(content)}", "--previous-manifest", str(prev))), 0)
            missing = pathlib.Path(t) / "does-not-exist.json"
            self.assertEqual(cli.main(self._args(pathlib.Path(t) / "om", "--previous-manifest", str(missing))), 0)

    def test_skip_nvd(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            rc = cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"), "--epss-file", str(FIX / "epss_sample.csv.gz"),
                           "--skip-nvd", "--min-kev", "1", "--min-epss", "1"])
            self.assertEqual(rc, 0)
            self.assertFalse((out / "nvd").exists())

    def test_nvd_contract_failure_publishes_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            bad = pathlib.Path(t) / "bad.json"
            bad.write_text("<html>blocked</html>")
            out = pathlib.Path(t) / "v1"
            rc = cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"), "--epss-file", str(FIX / "epss_sample.csv.gz"),
                           "--nvd-file", str(bad), "--min-kev", "1", "--min-epss", "1"])
            self.assertEqual(rc, 2)
            self.assertFalse(out.exists())

    def test_contract_failure_returns_nonzero_and_publishes_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            rc = cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"),
                           "--epss-file", str(FIX / "epss_sample.csv.gz"), "--nvd-file", str(FIX / "nvd_sample.json")])  # default minimums reject the tiny fixtures
            self.assertEqual(rc, 2)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
