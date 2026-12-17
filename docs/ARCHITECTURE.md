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

## Routes
- `/` known exploited vulnerabilities table (search, filters, sort, inline details).
- `/my-stack` the user's product list and the known exploited vulnerabilities that affect it (ADR 0007). Lazy-loaded; the list lives in localStorage.
- `/cve/:id` detail page for one CVE. Lazy-loaded. Ids that are not CVE-shaped are rejected before any lookup; a well-formed CVE outside the data set gets a clear "not in the data set" page with links to NVD and CVE.org. Unknown paths redirect to `/`.
- Deep links work on hosting because `firebase.json` rewrites every non-file path to `index.html`; `ng serve` does the same locally.
- Only http(s) links from upstream data are ever rendered as links (`shared/format.ts: isSafeUrl`), and all external links use `rel="noopener noreferrer"`.

## Out of scope for now
Accounts, a runtime backend, emailed alerts, native Android (Trusted Web Activity wrapper comes after the PWA is solid).

## Decisions
See [adr/](adr/).
