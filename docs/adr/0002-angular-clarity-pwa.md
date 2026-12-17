# ADR 0002: Angular 21 + Clarity 18, PWA first
Status: accepted (2026-12-17)
Decision: Clarity (clarity.design) is Angular-based, so the frontend is Angular. Pinned to Angular 21 (works on Node 20.19+; Clarity 18.5.1 supports Angular 21.1+ and 22). PWA via @angular/service-worker. Native Android later through a Trusted Web Activity.
Consequences: Clarity is NgModule-based; zone.js stays for now. Clarity's full CSS is about 1.1 MB raw (150 kB transferred), so the initial bundle budget is raised to 1.6 MB warn / 2 MB error. Revisit when Clarity v19 (zoneless, standalone) is stable.
