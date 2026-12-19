# Accessibility
Target: WCAG 2.2 AA. Checked on the production build with axe-core (`tools/audit`, rules wcag2a, wcag2aa, wcag21a, wcag21aa, wcag22aa and best-practice) on 2026-12-17.

## Result
| Page / state | Light | Dark |
|---|---|---|
| List | 0 violations | 0 |
| List with the column chooser open | 0 | 0 |
| Trends | 0 | 0 |
| CVE detail | 0 | 0 |
| CVE not in the data set | 0 | 0 |
| My stack: empty, with results, with a form error | 0 | 0 |

## Fixed during the audit
- Header brand link used Clarity's global link colour (blue on dark brown, failed contrast); now cream.
- Links in lists were under 24 px (WCAG 2.2 target size); list items now have padding.
- Colour is never the only signal: severity and ransomware use text labels next to colour; EPSS shows the number next to its bar; the bar is `aria-hidden`.
- Dark theme text and accents use theme tokens with measured contrast (ADR 0003).
- Theme toggle is a real button with a descriptive `aria-label`, reachable by keyboard.

## Resolved: expandable table rows
Earlier audits reported one critical `aria-required-children` error that appeared only while a table row was expanded: Clarity's datagrid renders `role="row"` containing plain `div` wrappers. It is inside the component, so it could not be fixed here. The inline expansion was removed instead (2026-12-17): every row now links to the full CVE page, which holds the same information, and the audit fails on any violation with no exceptions.

## Not covered by automation (needs a human)
- Screen-reader walkthrough (VoiceOver) of the table, filters and detail page.
- Keyboard-only walkthrough beyond reaching the theme button (datagrid sorting, expansion, pagination controls are Clarity's).
- Zoom to 200% and 400%, reduced-motion preference, Windows high-contrast mode.


## CVSS calculator dialog (added 2026-12-17)
The calculator opens in Clarity's modal. Audited in both themes and both modes (`calculator-v4`, `calculator-v3`): 0 violations, with one exclusion. Clarity's modal template puts one screen-reader-only live node (`.modal > .clr-sr-only`) outside any landmark, which axe reports as `region` (moderate). It is inside the component and cannot be fixed here; only that node is excluded, only in the modal audits (`MODAL_UPSTREAM` in `tools/audit/a11y.mjs`). The audit waits one second after opening: measured during the fade-in animation, axe sees a half-transparent dialog and reports false contrast failures. Every metric is a `fieldset` with a `legend` and labelled radio buttons; errors are announced with `role="alert"`; the score is a polite live region.

## Treemap (2026-12-19)
The treemap tiles are decorative for assistive technology (`aria-hidden`, not focusable): tile labels are clipped to fit, so an `aria-label` could not match the visible text (axe `label-content-name-mismatch`). The same links are in the "Table of values" list under the picture, which is what keyboard and screen-reader users use.
