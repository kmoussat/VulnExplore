# Changelog

What changed on the site and in its data, newest first. This file is turned into the Changelog page at build time (`web/scripts/changelog.mjs`). One `## YYYY-MM-DD` heading per day, one bullet per change.

## 2026-12-19
- Urgency meter on every known exploited CVE, with each reason and its points (a reading aid, not a score).
- Stack overview: totals, where your exposure is, when matches were added, and "what to look at first".
- Quick version check and product pages with the affected version ranges NVD lists.
- Watchlist: follow a CVE and see what changed (scored, added to the catalog, new exploit code).
- Trends: area chart with ransomware, vendor treemap, most common weaknesses.
- EPSS trend line per CVE in the table (30 days, from FIRST's daily files).
- Sticky section links, an "In short" summary and "How we know" notes on the CVE page; icons.
- Stack import now reads npm ls, apt list, brew list --versions and CPE lists.
- Changelog and accessibility statement pages.

## 2026-12-18
- Command palette, saved views, preview drawer, mobile card view, first-visit tips, skip link.
- Public exploit code signals (Exploit-DB, Metasploit), EPSS history chart, CVE timeline, share button.
- Vendors index, weekly digest, weakness explainers, SVG badges.
- Opt-in browser notifications and "since your last visit" for the stack check.
- 20 interface languages, settings page with four palettes, text size and density, on-device translation of CVE text, per-CVE preview images.
- Fix: the service worker no longer drops out of offline mode when the site is built with its public address.
- Recent CVEs (scored or not), estimated severity with labelled confidence, weakness-type and affected-product inference, CVSS 3 and 4 calculator, welcome page, header search, sitemap and feeds.

## 2026-12-17
- First version: CISA known exploited catalog with EPSS and NVD data, CVE pages, My stack, Trends, About.
