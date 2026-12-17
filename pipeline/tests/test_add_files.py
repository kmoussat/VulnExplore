import json
import pathlib
import tempfile
import unittest

from vulnexplore_pipeline import cli, publish
from vulnexplore_pipeline.errors import ContractError

FIX = pathlib.Path(__file__).parent / "fixtures"


def build(out):
    rc = cli.main(["build", "--out", str(out), "--kev-file", str(FIX / "kev_sample.json"), "--epss-file", str(FIX / "epss_sample.csv.gz"), "--skip-nvd", "--min-kev", "1", "--min-epss", "1"])
    assert rc == 0


class AddFiles(unittest.TestCase):
    def test_adds_files_updates_manifest_and_replaces_a_prefix(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            build(out)
            m = publish.add_files(out, {"estimates/index.json": b'{"days":[]}', "estimates/2026-12-16.json": b"{}"}, sources={"estimates": {"count": 0}}, extra={"estimate_days": ["2026-12-16"]}, replace_prefix="estimates/")
            self.assertIn("estimates/2026-12-16.json", m["files"])
            self.assertEqual(json.loads((out / "manifest.json").read_text())["sources"]["estimates"], {"count": 0})
            self.assertEqual(m["files"]["estimates/index.json"]["bytes"], len(b'{"days":[]}'))
            # a second run with fewer days drops the stale file from disk and manifest
            m2 = publish.add_files(out, {"estimates/index.json": b'{"days":[]}'}, replace_prefix="estimates/")
            self.assertNotIn("estimates/2026-12-16.json", m2["files"])
            self.assertFalse((out / "estimates" / "2026-12-16.json").exists())
            # original files untouched and still listed
            self.assertIn("kev.json", m2["files"])
            self.assertEqual(list(m2["files"]), sorted(m2["files"]))
            self.assertEqual([p.name for p in out.rglob("*.tmp-*")], [])

    def test_refuses_paths_that_escape_or_replace_the_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            out = pathlib.Path(t) / "v1"
            build(out)
            for bad in ("../x.json", "/etc/x", "manifest.json", "a/../../x"):
                with self.assertRaises(ContractError):
                    publish.add_files(out, {bad: b"x"})
            self.assertFalse((pathlib.Path(t) / "x.json").exists())


if __name__ == "__main__":
    unittest.main()
