# VulnExplore

Vulnerability intelligence that answers one question: **which CVEs matter to my stack, and what do I do about it?**

VulnExplore combines severity (CVSS), exploit likelihood (EPSS), known exploitation (CISA KEV), public proof-of-concept signals and package advisories (OSV) into one ranked, explained view. Your inventory stays in your browser.

Status: early scaffold. Nothing is deployed yet. See [docs/ROADMAP.md](docs/ROADMAP.md).

## How it works
- `pipeline/`: scheduled Python jobs ingest public vulnerability sources and publish static, versioned data files.
- `web/`: Angular + [Clarity Design System](https://clarity.design) progressive web app that searches and ranks that data in the browser.
- Hosting: Firebase Hosting (static). See [docs/FIREBASE_HOSTING_PLAN.md](docs/FIREBASE_HOSTING_PLAN.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Develop
Local-first: see [docs/LOCAL_DEVELOPMENT.md](docs/LOCAL_DEVELOPMENT.md). Requires Node 20.19+ (or 22.12+/24+) and npm.
```
cd web
npm install
npm start        # dev server
npm test         # unit tests
npm run build    # production build
```

## Predecessors
This project succeeds [vulnexplore-android-legacy](https://github.com/kmoussat/vulnexplore-android-legacy) (2017) and [vulnexplore-gae-legacy](https://github.com/kmoussat/vulnexplore-gae-legacy) (2018), which will be archived.

## License
MIT. Vulnerability data remains subject to each upstream source's terms; see [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md).
