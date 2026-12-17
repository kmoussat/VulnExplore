# Firebase Hosting plan

Status: plan and config only; deployment is deferred until the product works locally (docs/LOCAL_DEVELOPMENT.md). No Firebase project exists yet and nothing has been deployed.
Items marked UNVERIFIED must be checked against current Firebase documentation before we rely on them.

## Why Firebase Hosting
Global CDN, automatic HTTPS, one-command rollbacks, free preview channels per pull request, a `*.web.app` URL with custom-domain support, and an upgrade path (Cloud Functions, Firestore, Cloud Messaging for push) if a backend is ever justified (ADR 0001).

## Target setup
1. **Project:** a dedicated Google Cloud / Firebase project (suggested id `vulnexplore`, or a variant if taken), owned by Ken's personal Google account, not a corporate one.
2. **Site:** default site `<project>.web.app`; custom domain later.
3. **Serving:** `firebase.json` (repo root) serves `web/dist/web/browser`, rewrites unknown routes to `index.html` (SPA), returns a real 404 for missing `/data/**` files, and sets security headers (CSP, nosniff, frame deny, referrer, permissions policy).
4. **Caching:**
   - hashed `js/css/woff2`: 1 year, immutable;
   - `index.html`, `ngsw.json`, `ngsw-worker.js`, `manifest.webmanifest`: `no-cache` (so the PWA updates reliably);
   - `/data/v1/manifest.json`: 5 minutes; other `/data/v1/**`: 1 hour.
5. **Data publishing:** the daily pipeline writes data files into the build input and triggers a Hosting deploy, so app and data ship together and a bad data run can be rolled back with Firebase's release history.
6. **CI/CD:** `ci.yml` builds and tests every PR. `deploy-firebase.yml` is manual (`workflow_dispatch`) until the project exists; later: preview channel on PRs, live on merge to `main`.
7. **Auth from GitHub to Google:** Workload Identity Federation with a deploy-only service account scoped to Hosting. No long-lived JSON key in GitHub secrets.

## Owner steps (need Ken, in his own terminal and browser)
1. Create the Firebase project in the console (or `firebase projects:create`), enable Hosting. No billing needed to start (see limits below).
2. `npm i -g firebase-tools` (or use `npx`), `firebase login` (interactive, Ken signs in), `firebase use --add`.
3. Create the Workload Identity pool/provider and the deploy service account; add repo variables `FIREBASE_PROJECT_ID`, `GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_DEPLOY_SERVICE_ACCOUNT` (these are identifiers, not secrets).
4. First deploy to a preview channel, review, then `live`.
5. Set a budget alert on the Google Cloud project even on the free plan.

## Limits and risks (UNVERIFIED, check before launch)
- Free-tier storage and daily transfer caps vs. the size of the data set. The plan is a slim search index plus per-CVE files; we must measure the real size. Many small files may hit file-count or per-deploy limits; sharding/bundling is the mitigation.
- Deploying thousands of changed files daily: incremental deploy behaviour and any file-count limits.
- Whether free plan allows everything we want later (Functions generally need a paid plan: UNVERIFIED).
- Cost exposure if traffic spikes: set alerts; the CDN absorbs most load, and static serving has no per-request compute.
- Vendor lock-in is low (static files); GitHub Pages or Cloudflare Pages are drop-in fallbacks.
- CSP uses `style-src 'unsafe-inline'` because Angular/Clarity inject styles, and `font-src 'self' data:` because Clarity's stylesheet embeds its fonts as data URIs. Both were found by running the production build behind this CSP locally (2026-12-17); revisit if Clarity allows nonces or file-based fonts. The Angular production build must keep `inlineCritical: false` (angular.json), otherwise it injects an inline `onload` handler that `script-src 'self'` blocks.

## Added since the plan was written
- `trailingSlash: false` so pre-rendered `cve/<id>/index.html` serves at `/cve/<id>` (ADR 0009); about 1,850 extra small files (7 MB) per deploy.
- CORS (`Access-Control-Allow-Origin: *`) on `/data/**` and `/schema/**` for the public data API (docs/API.md).
- The daily data build (`data-refresh`) validates the data against the JSON Schemas; a deploy job should run the production build with `SITE_URL` set and then `tools/audit` against a preview channel (`BASE=<preview url>`).

## Verification checklist for Phase 0b
- [ ] Current Hosting quotas and pricing read from Firebase docs, dated here.
- [ ] `firebase emulators:start --only hosting` serves the build; SPA rewrite and `/data` 404 behave.
- [ ] Lighthouse PWA/accessibility run on a preview channel; service worker update flow tested.
- [ ] Security headers confirmed on the live URL.
- [ ] Rollback rehearsed once.
- [ ] `/cve/<id>` serves the pre-rendered page (view source) and an id outside the data set still opens the app.
- [ ] File count and size of a deploy (about 1,900 pages plus data) are within Hosting limits; read the current limits and note the date here.

## Custom domain: vulnexplore.com (planned by the owner, not yet registered)
Status 2026-12-17: the owner intends to buy `vulnexplore.com` once the app is good enough. A passive lookup that day showed no registry record and no DNS records, i.e. apparently unregistered; only a registrar can confirm availability, and nothing here registers or pays for anything.

When it exists:
1. Firebase console, Hosting, "Add custom domain": enter `vulnexplore.com` (and `www.vulnexplore.com`, redirected to the apex). Firebase shows the DNS records to add at the registrar (an A/AAAA pair or a TXT ownership record, then the final records). HTTPS certificates are issued automatically once DNS validates (can take minutes to hours).
2. Turn on DNSSEC and a registrar lock at the registrar, and use a strong unique login with two-factor authentication: the domain is now part of the supply chain (whoever controls DNS controls the site).
3. Repository variables (GitHub, Settings, Variables): `SITE_URL=https://vulnexplore.com` (enables `feed.xml`, sitemap and canonical links) and `DATA_BASE_URL=https://vulnexplore.com` (activates the shrink guard in the daily build).
4. Replace the placeholder origin in `docs/API.md` and `mcp/README.md`, add the site address to the README, and set the Atom feed and `robots.txt` sitemap via the same variable.
5. Consider also registering obvious variants (`.org`, `.net`, `.io`) only if squatting is a concern; not required.
Until then the site would live at `<project>.web.app`, and everything above works the same with that origin.
