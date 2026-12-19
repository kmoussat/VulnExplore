"""EPSS trend for the known exploited CVEs: the score a few weeks ago, read from FIRST's daily archive files.

The daily files (https://epss.empiricalsecurity.com/epss_scores-YYYY-MM-DD.csv.gz, about 3 MB each) are the bulk source FIRST asks consumers to use.
We read three of them (30, 14 and 7 days before the current score date) and publish only the values for the CVEs the site shows, so the table
can draw a small trend line without any request to FIRST's API from the visitor's browser.
An archive file that is missing (404) is skipped with a warning: a trend with fewer points is still true. A file that is present but malformed fails the build.
"""
import datetime as dt

from ..errors import ContractError, FetchError
from . import epss

ARCHIVE_URL = "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz"
OFFSETS = (30, 14, 7)


def snapshot_dates(score_date: str, offsets=OFFSETS) -> list[str]:
    """Dates (YYYY-MM-DD) `offsets` days before the day of `score_date`, oldest first."""
    try:
        day = dt.date.fromisoformat(score_date[:10])
    except ValueError as exc:
        raise ContractError(f"trend: bad score date {score_date!r}") from exc
    return [(day - dt.timedelta(days=o)).isoformat() for o in sorted(offsets, reverse=True)]


def build_trend(snapshots: list[tuple[str, dict]], ids: set[str]) -> dict:
    """snapshots: [(date, {cve: (epss, percentile)})] oldest first. Returns {"dates": [...], "items": {CVE: [value or None per date]}}."""
    dates = [d for d, _ in snapshots]
    items = {}
    for cve in sorted(ids):
        vals = [round(scores[cve][0], 5) if cve in scores else None for _, scores in snapshots]
        if any(v is not None for v in vals):
            items[cve] = vals
    return {"dates": dates, "items": items}


def load_snapshots(score_date: str, fetch, min_rows: int, offsets=OFFSETS) -> tuple[list[tuple[str, dict]], list[str]]:
    """fetch(date) -> bytes or raises FetchError (missing archive). Returns (snapshots oldest first, warnings)."""
    out, warnings = [], []
    for d in snapshot_dates(score_date, offsets):
        try:
            raw = fetch(d)
        except FetchError as exc:
            warnings.append(f"trend: no EPSS archive for {d} ({exc})")
            continue
        meta, scores, _ = epss.parse_epss(raw, min_rows=min_rows)
        out.append((d, scores))
    return out, warnings
