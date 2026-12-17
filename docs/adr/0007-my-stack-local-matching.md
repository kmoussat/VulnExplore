# ADR 0007: "My stack" matches in the browser; inventory stays on the device
Status: accepted (2026-12-17)
Decision: the user's product list is stored only in the browser (localStorage, key `ve-inventory-v1`, validated on load, max 200 items) and matched client-side against the CPE data that NVD publishes for each KEV CVE. Nothing is uploaded; there are no accounts.
Matching rules (src/app/inventory/match.ts, src/app/shared/version.ts):
- Names are compared with spaces, hyphens, underscores and punctuation ignored (NVD has `paloaltonetworks` and `pan-os`; people type "Palo Alto Networks PAN OS").
- With a version: a CVE matches when a vulnerable CPE for that product has bounds containing the version, lists exactly that version, or is a wildcard with no bounds. A CPE version of `-` (not applicable) never matches a specific version.
- Without a version: every CVE for the product is a "possible" match.
- Versions are compared with a tolerant tokenizer (numbers numerically, words alphabetically, extra words mean pre-release). It is a heuristic; evidence (the matched version range) is shown next to every match.
- Ranking: ransomware use, then EPSS, then CVSS, then newest KEV addition.
Consequences: no match does not mean safe (the UI says so): coverage is KEV CVEs only, NVD may name a product differently, the CPE list is capped at 150 per CVE (46 CVEs capped), and version ordering can be wrong for unusual schemes.
Deviation from the architecture note: localStorage instead of IndexedDB for now, because hand-entered lists are tiny. SBOM/manifest import (CycloneDX, SPDX, package-lock) can create thousands of entries and must move storage to IndexedDB first.
