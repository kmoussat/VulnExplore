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


Update 2026-12-17 (import): the list now lives in IndexedDB (`ve-` database `vulnexplore`, store `inventory`), up to 20,000 entries; a list saved by the first version in localStorage is migrated once. Files can be imported (CycloneDX JSON, SPDX JSON, npm package-lock v1/v2/v3, pinned requirements.txt): parsed in the browser with `JSON.parse` only, limited to 20 MB and 20,000 products, strings stripped of control characters and capped at 100 characters. A CPE in the SBOM gives an exact vendor and product; otherwise only the package name is known, so imported matches are marked "name only".
Similar names: package names often carry a module word that NVD's product lacks (`log4j-core` vs `log4j`, `struts2-core` vs `struts`). Candidate keys drop trailing generic words (core, api, lib, server, client, common, ...) and a trailing major digit; such matches are marked "similar name only: check it is the same product". Exact names are always tried first. Known limits: no alias table (`jackson-databind` is not found because NVD uses `jackson-databind` only for some CVEs, and many packages map to a different vendor/product name), and an import immediately followed by a hard reload can lose the write if IndexedDB had not committed yet.
