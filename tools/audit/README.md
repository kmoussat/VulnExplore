# Local production checks
These run against the production build served with the same rewrites and security headers as `firebase.json` (including the strict Content-Security-Policy), so problems that only appear in production show up before any deploy.

```
cd web && npm run build
cd ../tools/audit && npm install
npm run serve            # terminal 1: http://localhost:4300 (needs web/public/data/v1 from the pipeline)
npm run check            # terminal 2: CSP/console errors, service worker, offline list + detail page
npm run a11y             # terminal 2: axe-core audit, light and dark
npm run colours          # terminal 2: fails if any rendered colour is blue-ish (palette is warm)
```
Set `CHROME_PATH` if Chrome is not at the macOS default location. `BASE` changes the URL under test (for example a Firebase preview channel).

`serve-fb.mjs` approximates Hosting (static files, SPA rewrite, 404 for `/data/**`, the `**` headers). It does not reproduce compression or the per-path cache headers, so it complements, not replaces, a preview-channel check.
