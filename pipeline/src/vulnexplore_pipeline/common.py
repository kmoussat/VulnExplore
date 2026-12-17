import datetime as dt
import re

CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")


def parse_iso_date(value: str, field: str) -> str:
    """Return the value if it is a valid YYYY-MM-DD date, else raise ValueError."""
    try:
        dt.date.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field}: not an ISO date: {value!r}") from exc
    return value


def cve_year(cve_id: str) -> int:
    m = CVE_RE.match(cve_id)
    if not m:
        raise ValueError(f"not a CVE id: {cve_id!r}")
    return int(m.group(1))
