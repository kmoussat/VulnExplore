# Translating the VulnExplore interface

`web/i18n/keys.json` is a JSON array of the English strings the interface shows. A catalog `web/public/i18n/<code>.json` is a JSON object that maps each English string (the exact key) to its translation. A missing key falls back to English, so a catalog may be partial, but aim for all of them. `node tools/i18n/validate.mjs web --only <code>` checks a catalog.

## What VulnExplore is
A website that shows vulnerabilities: CISA's list of vulnerabilities known to be exploited (KEV), FIRST's EPSS exploitation forecast, NVD data and severity scores (CVSS), newly published CVEs (some without a score yet), the visitor's own product list ("My stack"), a CVSS calculator, model-made estimates that are always labelled as such, and settings (language, colours, text size). Readers are security and IT staff, not lawyers: plain, precise, neutral language, no marketing tone.

## Rules
1. Keep every placeholder `{0}`, `{1}`, ... exactly, the same set as the English (you may reorder them for your grammar). Never translate or change what is inside the braces.
2. Some strings are fragments of a sentence that the page assembles around a link or a number, for example `, which scores {0} under the official formula.` or `or`. Translate them so that they still fit in that position, and keep leading and trailing punctuation (a leading comma, a closing full stop) as in the English. When a fragment cannot be translated sensibly on its own, translate it as literally as the grammar allows.
3. Do not translate these names and terms; write them as they are: VulnExplore, CVE, CWE, CVSS, EPSS, KEV, NVD, CISA, SSVC, SBOM, CPE, CNA, FIRST, MITRE, GitHub, Firebase, Atom, JSON, CSV, Markdown, PWA, API, URL, DeepL, Google Translate, Clarity, and identifiers such as `CWE-79` or `CVSS:3.1/AV:N`. "CVSS 3" and "CVSS 4" keep their names.
4. Product vocabulary: "known exploited" = exploited in the wild (actively used by attackers); "stack" in "My stack" = the list of products the visitor runs; "estimate" = a statistical guess, never an official score; "CNA" = the organisation that assigned the CVE; "scored" = has a severity score; "band" = severity category (low, medium, high, critical); "held-out" = tested on data the model never saw.
5. UI text must stay short: buttons, labels and table headings should be about as long as the English, and never longer than about 1.5 times it.
6. No HTML, no Markdown, no emoji, no added explanations. Quotation marks as the language uses them are fine. The value is plain text.
7. Use a neutral, polite register (formal "you" where the language distinguishes). Use the standard terminology of that language's software and security community; if a security term is normally left in English in that language, leave it.
8. Right-to-left languages (Arabic, Hebrew): translate normally; Latin names and numbers stay as they are.
9. Output must be valid JSON (escape double quotes and backslashes). Every key from keys.json must appear exactly as in keys.json, and no other keys.

## Process that works
Work in chunks of about 100 keys: write each chunk to a temporary file, merge into the final catalog with a small script, then run the validator and fix what it reports (changed placeholders, unknown keys, added markup, empty values). Do not edit any file other than your catalog(s).

## Adding translations for new strings only
When the interface gains strings, `node tools/i18n/extract.mjs web` updates `keys.json`. `web/i18n/new-keys.json` (made by hand or script) lists the keys a catalog does not have yet. Add those keys to the existing `web/public/i18n/<code>.json` without changing or removing any existing entry, follow the same rules as above, and run `node tools/i18n/validate.mjs web --only <code>`; the check also fails for unknown keys, so every key you add must be in `keys.json`.
