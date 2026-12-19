# ADR 0013: Urgency reading, stack dashboard, watchlist, trend data

Date: 2026-12-19. Status: accepted.

## Context
The site showed many separate signals (known exploited, ransomware, EPSS, CVSS, public exploit code, deadline) with no single view of "what first". Visitors with a stack list had a flat result table. We also wanted a few more ways to explore: product pages, a quick version check, a watchlist, an EPSS trend, and more import formats.

## Decisions
1. **Urgency is a reading aid, not a score.** `web/src/app/risk/risk.ts` adds fixed points for the signals we hold: listed as exploited 40, ransomware use 20, public exploit code 10, EPSS at or above 0.9 / 0.5 / 0.1 = 15 / 10 / 5, CVSS 9.0 or more 5, federal deadline within 14 days 5, added to the catalog within 30 days 5. Levels: act now from 80, high from 65, elevated from 50, otherwise standard. Every point is listed with its reason, the widget says it is not a CVSS score and not a prediction for the visitor's systems, and the "How we know" note gives the weights. The weights are a judgement call, not fitted to data; they are in one place so they can be revised with a changelog entry. Nothing is hidden: the same signals are shown next to the meter.
2. **Stack dashboard.** My stack gets counts, an exposure-by-product chart, a per-year chart, a comparison of the share of ransomware-linked CVEs against the whole catalog, and a "what to look at first" table (exact version matches first, then urgency). All of it is computed in the browser from the visitor's list; nothing is uploaded.
3. **Watchlist.** Starred CVEs and the state we saw when starred (in the catalog, scored by NVD or CNA, public exploit code, weakness listed) are kept in `localStorage` (`ve-watch-v1`, at most 200, strictly validated on read). The page lists what changed since. Missing data is never reported as a change.
4. **EPSS trend.** The pipeline (`--trend`) reads three daily EPSS archives (30, 14 and 7 days back) and publishes `epss_trend.json` for the CVEs in the catalog, so the table and CVE page can show a sparkline without any request from the browser. A missing archive is skipped with a warning; a malformed one fails the build. Archive files come from `epss.empiricalsecurity.com` (about 3 MB each).
5. **Product pages and quick check.** `/product/<vendor>/<product>` lists the known exploited CVEs and the version ranges NVD gives, counting each CVE once per range. `/check` answers for one product and version, with the same matching and the same caveat as My stack (no match is not proof of safety).
6. **More import formats** in My stack: `npm ls`, `apt list --installed`, `brew list --versions` and a plain list of CPE names. Detection happens before the older requirements-file fallback.
7. **Charts without a chart library.** Area chart and treemap are small SVG components. The treemap picture is for pointer users; screen-reader and keyboard users get the same links in the list under it (tile names are clipped to fit, which axe rightly reports as a label mismatch if the tiles are also announced).
8. **Changelog and accessibility pages.** `web/scripts/changelog.mjs` turns the git history into `changelog.json` at build time (generated, git-ignored). The accessibility statement lists what is automatically checked and what is not.

## Consequences
- More data in each daily build (about 90 kB for the trend file) and three more archive downloads.
- The urgency weights are visible and arguable. If they are changed, the About text, the "How we know" note and the tests change in the same commit.
- Header layout changed: About and the "Theme:" prefix hide below 1280 px, search and calculator collapse into the Search button below 1100 px, and links after the third hide below 760 px. Everything stays reachable from the footer, the command palette and the Settings page.

## Not done
Pushing alerts while the site is closed (needs a server), a per-visit list for "newly scored since your last visit".
