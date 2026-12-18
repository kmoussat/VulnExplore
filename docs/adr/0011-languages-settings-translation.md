# ADR 0011: Languages, settings, on-device translation, per-CVE preview images

Status: accepted, 2026-12-18 (owner request).

## Interface languages
- Runtime catalogs, not per-language builds. One bundle serves every language; a catalog (`web/public/i18n/<code>.json`, about 25 kB) is fetched when the language is chosen. Per-language Angular builds would have multiplied the 1.9 MB app and the 30 MB of data paths by 20 and complicated the service worker for no benefit on a static site.
- The key of a message is its English source text (`{{ 'Search' | t }}`, `tr('Search')` in TypeScript). Placeholders are `{0}`, `{1}`. A missing key shows English, so a catalog may be partial and the app never shows a blank.
- Templates were wrapped by a repeatable codemod (`tools/i18n/wrap-templates.mjs`, 617 strings); `tools/i18n/extract.mjs` lists every string in the code (`web/i18n/keys.json`, 730), and `tools/i18n/validate.mjs` checks catalogs: no unknown keys, identical placeholders, no markup that is not in the source, sane length. Catalog values are inserted as text, never as HTML, and the service rejects a catalog that is not a plain object of short strings.
- Languages shipped (20): French, Spanish, German, Portuguese, Italian, Dutch, Polish, Swedish, Turkish, Russian, Ukrainian, Arabic, Hebrew, Hindi, Japanese, Korean, Simplified and Traditional Chinese, Vietnamese, Indonesian. The language is chosen from the saved choice, then the browser's language list (Chinese script variants are told apart). Arabic and Hebrew set `dir=rtl`; layout uses logical CSS properties.
- Translation quality: the catalogs were produced by model translation under written rules (`web/i18n/TRANSLATING.md`) and checked mechanically (placeholders, technical terms kept, alignment spot-checks). They have not been read by native speakers. Fragments (a sentence the page assembles around a link) and a few CVSS 4 terms (for example "Safety") are the weakest parts. Owners of a language should review `web/public/i18n/<code>.json`; the file format is plain JSON.
- Not translated on purpose: CVE text from NVD (see below), CSV/Markdown export headers and ticket summaries (they are for pasting into other systems), page titles in the browser tab, CWE ids.
- "Every language we can find" is not a promise anyone can keep with quality; the structure makes adding one a single JSON file plus one line in `web/i18n/languages.json`.

## Translating CVE text
The descriptions come from NVD and CISA in English. They are translated, if the visitor asks, with the browser's built-in Translator API (Chrome 138 or later), which runs on the device: the text is not sent to any server, and no key or account is involved. The original always stays visible, the translation is labelled as machine translation, and nothing is translated until the visitor clicks (the model download needs a user gesture anyway). Without the API the page offers links to Google Translate and DeepL; opening one sends the text to that service, so they are plain links, not automatic. Pre-translating every CVE at build time was rejected: it needs a translation service (cost, keys, sending third-party data out), thousands of texts per language, and gives worse results than the on-device model for no gain.

## Settings and palettes
Light/dark mode, four palettes (warm, earth, ruby, high contrast), text size (100 to 150%), table density, and language, saved in the browser only. Every palette is blue-free and passes WCAG AA: smallest text-pair contrast 5.7:1 (warm), 6.2 (earth), 6.6 (ruby), 9.7 (high contrast), light and dark (computed 2026-12-18). The audit tools run under each palette (`PALETTE=earth npm run a11y`).

## Per-CVE preview images
`web/scripts/og.mjs` draws an 800x420 PNG for each known exploited CVE (id, product, name, ransomware, CVSS, EPSS bar) as SVG with bundled Roboto fonts (Apache-2.0) and rasterises it with resvg, so the output does not depend on the machine's fonts. Text is reduced to Latin characters and escaped. 1,853 images, about 57 MB, about 2 minutes, only when `SITE_URL` is set (`OG_IMAGES=off` skips them). Images are deterministic, so unchanged ones are not re-uploaded by Firebase's content-hash deploy.

## Consequences
- A new visible string needs `| t` (or `tr()`), then `node tools/i18n/extract.mjs web`, then translations; until then the string is shown in English.
- The language catalogs add about 0.5 MB to the deploy (20 x 25 kB), loaded one at a time.
