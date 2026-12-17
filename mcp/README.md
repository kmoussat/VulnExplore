# VulnExplore MCP server
A local, read-only [Model Context Protocol](https://modelcontextprotocol.io) server that lets an AI assistant query the same data as the web app: the CISA Known Exploited Vulnerabilities catalog joined with EPSS and NVD. It reuses the web app's own matching code (`web/src/app/inventory`), so answers agree with the "My stack" page.

## Tools
| Tool | Purpose |
|---|---|
| `get_cve` | Full record for one CVE: exploitation facts, EPSS, every CVSS score, SSVC, weaknesses, affected products, references. A CVE outside the catalog returns `known_exploited: false`, never "safe". |
| `search_known_exploited` | Filter and rank the catalog: text, ransomware use, minimum EPSS, added since a date, federal deadline within N days; sort by EPSS, CVSS or date. |
| `check_stack` | Give products (and optionally versions) in use; get the known exploited vulnerabilities that affect them, most urgent first, with the match evidence and how strong it is (vendor+product, product name only, or similar name). |
| `data_status` | Data versions, record counts, age, and the attribution text that must accompany reuse. |

All tools are annotated read-only and have closed input schemas (unknown arguments are rejected).

## Run
```
cd mcp
npm install
npm test            # type-check, build, 22 tests (unit + a black-box test that spawns the server over stdio)
npm run build       # writes dist/server.mjs (a single file; Node 20+, no runtime dependencies)
```
The data comes from a directory (the `data/v1` folder the pipeline writes) or an https origin that serves `/data/v1` (once the site is deployed):
```
node dist/server.mjs --data ../web/public/data/v1
node dist/server.mjs --data https://YOUR-SITE.example/data/v1      # or set VULNEXPLORE_DATA
```
Add it to Claude Code:
```
claude mcp add vulnexplore -- node /absolute/path/to/VulnExplore/mcp/dist/server.mjs --data /absolute/path/to/VulnExplore/web/public/data/v1
```
or to any client that takes an `mcpServers` JSON block:
```json
{ "mcpServers": { "vulnexplore": { "command": "node", "args": ["/absolute/path/to/mcp/dist/server.mjs", "--data", "/absolute/path/to/web/public/data/v1"] } } }
```

## Security model
- **Read-only and offline-capable.** The server never writes, runs commands or follows links. With a directory it makes no network requests at all; with an https URL it fetches only `<base>/{manifest,kev}.json`, `epss/<year>.json` and `nvd/<year>.json`, https only, no redirects, 30 s timeout, 100 MB cap.
- **Path safety.** Data paths are built from a fixed allow-list pattern; `..`, absolute paths and odd characters are refused.
- **Untrusted text.** Vulnerability names, descriptions and references are written by third parties. Every result carries a `notice` saying to treat them as data, the tool descriptions say the same, long fields are truncated and control characters stripped. This reduces, but cannot remove, prompt-injection risk from text an assistant reads: do not give an assistant that reads this data tools that can act on your systems without confirmation.
- **Input validation.** Every argument is type- and range-checked; bad input comes back as a tool error (`isError: true`), not a crash. stdout carries protocol messages only (a test asserts every line is valid JSON); diagnostics go to stderr.
- **No secrets and no personal data** are involved or logged.

## Verified
- 22 tests (`npm test`), including a spawned-process test over real stdio.
- Handshake, tool listing and tool calls checked with the official MCP Inspector (CLI mode) against the full real data set on 2026-12-17.
- Not verified: behaviour inside specific assistant apps beyond that; protocol versions newer than 2025-06-18 (the server answers with a version it supports and the client decides).

## Limits
Only known exploited vulnerabilities are covered (ADR 0006). Product matching is name-based and best-effort (ADR 0007): no match does not mean safe.
