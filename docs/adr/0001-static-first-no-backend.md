# ADR 0001: Static-first, no runtime backend
Status: accepted (2026-12-17)
Context: public tool, solo maintainer, static hosting, privacy for user inventory.
Decision: a scheduled pipeline publishes static files; the browser searches and ranks locally; inventory stays in IndexedDB.
Consequences: free/cheap hosting and nothing to patch at runtime; data freshness equals pipeline cadence; no accounts or emailed alerts until a backend is justified (Firebase offers a path: Functions, Firestore, FCM).
