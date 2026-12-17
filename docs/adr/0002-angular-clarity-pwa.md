# ADR 0002: Angular 21 + Clarity 18, PWA first
Status: accepted (2026-12-17)
Decision: Clarity (clarity.design) is Angular-based, so the frontend is Angular. Pinned to Angular 21 (works on Node 20.19+; Clarity 18.5.1 supports Angular 21.1+ and 22). PWA via @angular/service-worker. Native Android later through a Trusted Web Activity.
Consequences: Clarity is NgModule-based; zone.js stays for now. Clarity's full CSS is about 1.1 MB raw (150 kB transferred), so the initial bundle budget is raised to 1.6 MB warn / 2 MB error. Revisit when Clarity v19 (zoneless, standalone) is stable.

Update 2026-12-17: measured the production bundle: 1.81 MB raw, 320 kB gzipped (CSS 150 kB, JS about 170 kB), all cached by the service worker. `@clr/ui` ships Sass sources (`main.scss`) so a selective build is possible and could save roughly 60 kB gzipped, but it risks visual regressions across many components. Deferred; revisit if load time matters on slow connections. The production build sets `optimization.styles.inlineCritical = false` because the default injects an inline `onload` handler that the Content-Security-Policy blocks.
