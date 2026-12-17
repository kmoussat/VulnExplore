# Architecture

## Principle
No live server. A scheduled pipeline publishes static data; the browser does the searching and ranking. User inventory never leaves the device.

```
public sources --> pipeline (Python, GitHub Actions, daily)
                      | normalize, validate, score inputs
                      v
                 static data files (index + per-CVE JSON + manifest)
                      |  deployed together with the app
                      v
              Firebase Hosting (CDN) --> Angular PWA (Clarity) --> IndexedDB (user inventory)
```

## Components
- **pipeline/**: ingestors per source (CVE.org/NVD, CISA KEV, FIRST EPSS, OSV), schema validation, contract tests against upstream shapes, writer for the static data layout. Every field carries source and fetch time. A build fails loudly when an upstream changes shape.
- **web/**: Angular 21, Clarity 18 (NgModule), PWA service worker. Slim search index downloaded and cached; full per-CVE record fetched on demand.
- **Data layout (planned, version prefix lets us evolve it):** `/data/v1/manifest.json`, `/data/v1/index/*.json` (sharded), `/data/v1/cve/<year>/<id>.json`.
- **Inventory:** manual entry and SBOM/manifest upload (CycloneDX, SPDX, package-lock, requirements.txt), stored in IndexedDB, matched client-side against OSV/CPE data.

## Out of scope for now
Accounts, a runtime backend, emailed alerts, native Android (Trusted Web Activity wrapper comes after the PWA is solid).

## Decisions
See [adr/](adr/).
