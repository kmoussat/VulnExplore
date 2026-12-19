#!/usr/bin/env python3
"""Validate a published data directory against the JSON Schemas in web/public/schema/v1.
Needs `jsonschema` (see requirements-dev.lock). Usage: validate_schemas.py <data/v1 directory>
Exits non-zero on the first contract violation, so CI fails when the data and the documented API drift apart."""
import json
import pathlib
import sys

from jsonschema import Draft202012Validator

SCHEMAS = pathlib.Path(__file__).resolve().parent.parent / "web" / "public" / "schema" / "v1"


def check(name: str, doc, schema_file: str, problems: list[str]) -> None:
    schema = json.loads((SCHEMAS / schema_file).read_text())
    Draft202012Validator.check_schema(schema)
    errors = sorted(Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path))
    for e in errors[:5]:
        problems.append(f"{name}: {'/'.join(map(str, e.path)) or '(root)'}: {e.message[:200]}")
    if len(errors) > 5:
        problems.append(f"{name}: ... and {len(errors) - 5} more")


def main(argv) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    root = pathlib.Path(argv[1])
    problems: list[str] = []
    manifest = json.loads((root / "manifest.json").read_text())
    check("manifest.json", manifest, "manifest.schema.json", problems)
    check("kev.json", json.loads((root / "kev.json").read_text()), "kev.schema.json", problems)
    n = 2
    for kind, schema_file in (("epss", "epss.schema.json"), ("nvd", "nvd.schema.json")):
        for f in sorted((root / kind).glob("*.json")) if (root / kind).exists() else []:
            check(f"{kind}/{f.name}", json.loads(f.read_text()), schema_file, problems)
            n += 1
    if (root / "epss_trend.json").exists():
        check("epss_trend.json", json.loads((root / "epss_trend.json").read_text()), "epss-trend.schema.json", problems)
        n += 1
    if (root / "signals.json").exists():
        check("signals.json", json.loads((root / "signals.json").read_text()), "signals.schema.json", problems)
        n += 1
    fresh_dir = root / "fresh"
    if fresh_dir.exists():
        check("fresh/index.json", json.loads((fresh_dir / "index.json").read_text()), "fresh-index.schema.json", problems)
        n += 1
        for f in sorted(fresh_dir.glob("2*.json")):
            check(f"fresh/{f.name}", json.loads(f.read_text()), "fresh-day.schema.json", problems)
            n += 1
    est_dir = root / "estimates"
    if est_dir.exists():
        check("estimates/index.json", json.loads((est_dir / "index.json").read_text()), "estimates-index.schema.json", problems)
        n += 1
        for f in sorted(est_dir.glob("2*.json")):
            check(f"estimates/{f.name}", json.loads(f.read_text()), "estimates-day.schema.json", problems)
            n += 1
    inf_dir = root / "inferred"
    if inf_dir.exists():
        check("inferred/index.json", json.loads((inf_dir / "index.json").read_text()), "inferred-index.schema.json", problems)
        n += 1
        for f in sorted(inf_dir.glob("2*.json")):
            check(f"inferred/{f.name}", json.loads(f.read_text()), "inferred-day.schema.json", problems)
            n += 1
    # the manifest must describe exactly the files present
    listed = set(manifest["files"])
    present = {str(p.relative_to(root)) for p in root.rglob("*.json") if p.name != "manifest.json"} | {str(p.relative_to(root)) for p in list(root.glob("feed.xml")) + list(root.glob("feeds/**/*.xml"))}
    if listed != present:
        problems.append(f"manifest lists {len(listed)} files but {len(present)} are present: differences {sorted(listed ^ present)[:5]}")
    for p in problems:
        print("FAIL", p)
    print(f"{n} files checked, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
