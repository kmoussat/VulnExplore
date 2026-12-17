# Local-first development
Rule (Ken, 2026-12-17): build and verify the bulk of the product locally. Firebase is the last step (Phase 0b), not a dependency of development.

## Loop
1. `pipeline/` (Python) writes the static data files into `web/public/data/v1/` (git-ignored, see below). Until Phase 1 exists, use a small hand-made fixture in the same layout.
2. `cd web && npm start` serves the app at http://localhost:4200 and reads `/data/v1/...` from `public/`. Same URLs as production, so no code changes at deploy time.
3. `npm test` for unit tests, `npm run build` for the production build.
4. PWA/service-worker behaviour only exists in production builds: serve the build locally with `npx http-server web/dist/web/browser -p 8080 -c-1` (or the Firebase Hosting emulator, which also exercises `firebase.json` rewrites and headers, without a Firebase project: `npx firebase-tools emulators:start --only hosting`, UNVERIFIED that it runs without login).
5. Real data pulls are small and polite: cache raw upstream responses under `pipeline/.cache/` (git-ignored) and re-run offline.

## What waits for Firebase
Only: the live URL, preview channels, CDN caching behaviour, real-device PWA install tests over HTTPS, and the GitHub-to-Google deploy auth.

## Definition of "ready to deploy"
Phases 1 and 2 pass locally: pipeline output validated by contract tests, app search and CVE pages working offline from the production build, accessibility check done, security headers verified in the emulator.

## Seeing the app with data
```
cd pipeline && PYTHONPATH=src python3 -m vulnexplore_pipeline build --out ../web/public/data/v1   # or add --offline after a first run
cd ../web && npm start   # http://localhost:4200
```
Without `web/public/data/v1/` the page shows a load error that tells you to run the pipeline.

## Production-like checks
`tools/audit/` serves the production build with Firebase-style rewrites and headers and runs an offline/CSP smoke test and an axe accessibility audit. See tools/audit/README.md. Run these before every deploy.

## Daily data build (CI)
`.github/workflows/data-refresh.yml` runs every day at 14:17 UTC (and on demand: Actions tab, "data-refresh", Run workflow). It runs the pipeline tests, builds the data, writes a summary and uploads the result as the `vulnexplore-data` artifact (kept 7 days). It does not deploy yet. Notes:
- To activate the shrink guard in CI, set the repository variable `DATA_BASE_URL` to the site's origin once hosting exists; the job then downloads the live `manifest.json` and refuses to publish if a source loses more than 10% of its records.
- A failed scheduled run emails the repository owner (GitHub's default notification).
- GitHub disables scheduled workflows in a public repository after 60 days without repository activity; re-enable it in the Actions tab if that happens.
- NVD can take several minutes to answer; the job allows 30 minutes in total.

## Build output and static CVE pages
`npm run build` (in `web/`) runs the Angular build and then `scripts/prerender.mjs`, which writes a static page per known-exploited CVE from `dist/.../data/v1` (skipped with a notice when no data is present). Set `SITE_URL=https://...` to also get canonical URLs and `sitemap.xml`. `npm run test:scripts` tests that script. CI's `browser-checks` job builds from the test fixtures and runs the three audits in `tools/audit` against the result.
