# Accessibility
Target: WCAG 2.2 AA. Checked on the production build with axe-core (`tools/audit`, rules wcag2a, wcag2aa, wcag21a, wcag21aa, wcag22aa and best-practice) on 2026-12-17.

## Result
| Page / state | Light | Dark |
|---|---|---|
| List | 0 violations | 0 |
| List with an expanded row | 1 (upstream, below) | 1 (upstream) |
| CVE detail | 0 | 0 |
| CVE not in the data set | 0 | 0 |
| My stack: empty, with results, with a form error | 0 | 0 |

## Fixed during the audit
- Header brand link used Clarity's global link colour (blue on dark brown, failed contrast); now cream.
- Links in lists were under 24 px (WCAG 2.2 target size); list items now have padding.
- Colour is never the only signal: severity and ransomware use text labels next to colour; EPSS shows the number next to its bar; the bar is `aria-hidden`.
- Dark theme text and accents use theme tokens with measured contrast (ADR 0003).
- Theme toggle is a real button with a descriptive `aria-label`, reachable by keyboard.

## Known issue (upstream, not fixed here)
`aria-required-children` (critical in axe) on an expanded datagrid row: Clarity renders `role="row"` containing plain `div` wrappers around its cells, and the violation appears only while a row is expanded. It is inside `clr-datagrid`, so we cannot fix it without replacing the component. The full CVE page offers the same content without it. If this matters more than inline expansion, remove `clr-dg-row-detail` from the table (the row already links to the detail page). Track Clarity releases for a fix. The audit script tolerates exactly this rule for expanded rows and fails on anything else.

## Not covered by automation (needs a human)
- Screen-reader walkthrough (VoiceOver) of the table, filters and detail page.
- Keyboard-only walkthrough beyond reaching the theme button (datagrid sorting, expansion, pagination controls are Clarity's).
- Zoom to 200% and 400%, reduced-motion preference, Windows high-contrast mode.
