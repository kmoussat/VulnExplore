"""Public exploit code, as a signal next to a CVE: Exploit-DB entries and Metasploit modules that list the CVE.

Both sources are single files, so there is one download each:
  - Exploit-DB `files_exploits.csv` (gitlab.com/exploit-database/exploitdb; the repository is GPL-2.0). We keep only facts needed to point at an
    entry (id, title, type, date, verified flag) and link to exploit-db.com; no exploit code is copied or served.
  - Metasploit `db/modules_metadata_base.json` (github.com/rapid7/metasploit-framework, BSD-3-Clause). We keep the module path, name, type and rank,
    and link to the module's source in the Metasploit repository.
Read 2026-12-18. Terms of both are checked again whenever this module changes (docs/DATA_SOURCES.md).
"""
import csv
import io
import json
import re

from ..common import CVE_RE
from ..errors import ContractError

EDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
EDB_NOTICE = "Exploit-DB entries are listed as links to exploit-db.com (OffSec). The exploit code itself is not copied here."
MSF_NOTICE = "Metasploit module names and paths come from the Metasploit Framework (BSD-3-Clause, Rapid7); links point to its source repository."
PER_SOURCE = 5
_EDB_COLUMNS = {"id", "description", "date_published", "type", "platform", "verified", "codes"}
_CVE_IN = re.compile(r"CVE-\d{4}-\d{4,}")
MIN_EDB_ROWS = 20_000
MIN_MSF_MODULES = 3_000


def parse_edb(raw: bytes, min_rows: int = MIN_EDB_ROWS) -> dict[str, list[dict]]:
    """CVE -> Exploit-DB entries that list it, newest first."""
    try:
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8", errors="replace")))
        missing = _EDB_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise ContractError(f"Exploit-DB CSV: missing columns {sorted(missing)}")
        out: dict[str, list[dict]] = {}
        n = 0
        for r in reader:
            n += 1
            if not (r.get("id") or "").isdigit():
                continue
            for cve in set(_CVE_IN.findall(r.get("codes") or "")):
                if CVE_RE.match(cve):
                    out.setdefault(cve, []).append({"id": int(r["id"]), "title": (r["description"] or "")[:160], "type": (r["type"] or "")[:20], "date": (r["date_published"] or "")[:10], "verified": r.get("verified") == "1"})
    except csv.Error as exc:
        raise ContractError(f"Exploit-DB CSV: {exc}") from exc
    if n < min_rows:
        raise ContractError(f"Exploit-DB CSV: only {n} rows, expected at least {min_rows}")
    for items in out.values():
        items.sort(key=lambda e: (e["date"], e["id"]), reverse=True)
    return out


def parse_msf(raw: bytes, min_modules: int = MIN_MSF_MODULES) -> dict[str, list[dict]]:
    """CVE -> Metasploit exploit modules that list it (exploit modules only: scanners and post modules are not exploits)."""
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ContractError(f"Metasploit metadata: not valid JSON: {exc}") from exc
    if not isinstance(doc, dict) or len(doc) < min_modules:
        raise ContractError(f"Metasploit metadata: expected an object with at least {min_modules} modules")
    out: dict[str, list[dict]] = {}
    for key, m in doc.items():
        if not isinstance(m, dict) or "references" not in m or "fullname" not in m or "path" not in m:
            raise ContractError(f"Metasploit metadata: module {str(key)[:60]!r} lacks references, fullname or path")
        if m.get("type") != "exploit":
            continue
        path = str(m["path"])
        if not re.fullmatch(r"/modules/exploits/[A-Za-z0-9_./-]+\.rb", path):
            continue  # never build a link from an unexpected path
        refs = m["references"] if isinstance(m["references"], list) else []
        for cve in {r for r in refs if isinstance(r, str) and CVE_RE.match(r)}:
            out.setdefault(cve, []).append({"path": path, "name": str(m.get("name", ""))[:160], "fullname": str(m["fullname"])[:120], "rank": int(m["rank"]) if str(m.get("rank", "")).isdigit() else None, "date": str(m.get("disclosure_date") or "")[:10]})
    for items in out.values():
        items.sort(key=lambda e: (e["rank"] or 0, e["date"]), reverse=True)
    return out


def build_signals(edb: dict[str, list[dict]], msf: dict[str, list[dict]], ids: set[str]) -> dict[str, dict]:
    """Signals for the CVEs the site shows, each source capped at PER_SOURCE entries, with the full counts."""
    out = {}
    for cve in sorted(ids):
        e, m = edb.get(cve, []), msf.get(cve, [])
        if not e and not m:
            continue
        rec: dict = {}
        if e:
            rec["edb"] = e[:PER_SOURCE]
            rec["edb_total"] = len(e)
        if m:
            rec["msf"] = m[:PER_SOURCE]
            rec["msf_total"] = len(m)
        out[cve] = rec
    return out
