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
