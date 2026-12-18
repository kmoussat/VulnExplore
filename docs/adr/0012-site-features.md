# ADR 0012: Command palette, saved views, alerts, signals and other site features

Status: accepted, 2026-12-18 (owner request: build the list of interface and feature ideas).

## Decisions
- **No backend, so no push.** "Alerts" are browser notifications raised when the site is opened and the stack has new matches since the last check (opt-in, stated plainly). Alerts while the site is closed are only possible with an Atom feed in a reader, which exist per vendor and for unscored CVEs.
- **Exploit signals are links, from two single-file sources** (Exploit-DB CSV, Metasploit metadata). No exploit code is copied, there are no per-CVE requests, and the whole feature is optional in the pipeline (`--signals`) and in the app (a missing file changes nothing). PoC-in-GitHub was rejected for needing one request per CVE.
- **EPSS history is the one request to a third party from the browser**, and it happens only when the visitor clicks, with `referrerPolicy: no-referrer` and no credentials; the CSP lists only that host. Everything else the site fetches comes from its own origin.
- **Saved views and the stack snapshot live in localStorage** (capped: 20 views, 5,000 ids), read through strict validators; a hostile or damaged value is dropped.
- **Saved views reach the table through a service, not the URL**: an earlier attempt that followed the address bar made typing in the search box race against the router and overwrite itself.
- **Mobile**: below 640 px the two big tables show cards instead of a horizontally scrolling grid (same rows, same filters).
- **Drawer, palette and tour are dialogs with focus handling** (focus moves in, Escape closes, focus returns); the skip link is a button-like anchor handled in code because a bare `#main` link would reload the start page under the app's base URL.
- **Badges** are static SVG written at build time; **vendor pages, a vendor index, the weekly digest and weakness explainers** are computed in the browser from the data files already published.

## Consequences
New strings from these features are in English until translated (the catalogs fall back).

## A bug the browser checks found (2026-12-18)
With `SITE_URL` set (as it will be when deployed), the build step that writes canonical URLs, preview tags and the dataset description into `index.html` ran after Angular had recorded index.html's hash in `ngsw.json`. The service worker then saw a hash mismatch, dropped into a degraded mode and the site stopped working offline. CI caught it because its build sets `SITE_URL`; local runs had not. `scripts/prerender.mjs` now updates the recorded hash whenever it rewrites index.html (`updateServiceWorkerHash`), with tests, and the offline check prints the service worker state when it fails.
