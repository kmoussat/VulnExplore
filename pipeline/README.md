# pipeline
Python (3.12+, standard library only) ingestion for VulnExplore. Covers CISA KEV, FIRST EPSS and NIST NVD (KEV CVEs only); OSV and full NVD come next.

## Run
```
cd pipeline
PYTHONPATH=src python3 -m vulnexplore_pipeline build --out ../web/public/data/v1
# reuse the last download without touching the network:
PYTHONPATH=src python3 -m vulnexplore_pipeline build --out ../web/public/data/v1 --offline
# from local files (e.g. fixtures); --skip-nvd leaves NVD out, --nvd-file F.json supplies a page:
PYTHONPATH=src python3 -m vulnexplore_pipeline build --out /tmp/v1 --kev-file F.json --epss-file F.csv.gz --nvd-file N.json --min-kev 1 --min-epss 1
```
The NVD step makes one request for the KEV set (20 MB; allow a few minutes, NVD latency varies), pausing 6 s between pages and backing off 35 s if rate-limited. Raw downloads are cached in `pipeline/.cache/` (git-ignored). Output is written to a temp directory and swapped in atomically, so a failed run never leaves a half-written data set.

## Test
```
PYTHONPATH=src python3 -m unittest discover -s tests -t .
VE_LIVE=1 PYTHONPATH=src python3 -m unittest tests.test_live_contract   # hits the real sources
```
Fixtures in `tests/fixtures/` are trimmed real records (KEV is CC0; EPSS rows kept with attribution in the manifest).

## Safety rails
- Every field is validated (shape, ids, dates, score ranges, duplicates, minimum record counts). A source that changes shape fails the run (exit code 2) and publishes nothing; unknown new KEV keys only warn.
- Shrink guard: refuses to publish if a source loses more than 10% of its records versus the previous output (`--force` to override).
- HTTPS only, size-capped downloads and decompression, retries with backoff, generic user agent.
- Output is deterministic (sorted, compact JSON) and the manifest records sha256 and size of every file.

## Output (v1)
See ../docs/DATA_LAYOUT.md.
