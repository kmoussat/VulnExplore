# ADR 0003: Yellow/orange/brown theme with contrast rules
Status: accepted (2026-12-17)
Decision: theme through Clarity tokens in `web/src/theme.scss`. Deep orange (#A84300) and brown carry text and actions; yellow (#F2B705) is a fill behind dark brown text only (yellow on white is 1.82:1, fails AA). Dark theme uses orange-300 and yellow-300 on #1E1612.
Consequences: severity must never rely on colour alone (icon + label), because red/orange/yellow severity colours collide with the brand palette. Every new colour pair is checked against WCAG AA (4.5:1 text, 3:1 UI).

Update 2026-12-17: components use semantic tokens (`--ve-accent`, `--ve-text-muted`, `--ve-accent-fill`) that each theme sets, never the raw palette values. Using raw light-theme colours in dark mode made body text nearly invisible; found by screenshot, fixed with tokens. Dark pairs: muted #D9C7BB on #1E1612 is 10.89:1, accent #FFA352 on #1E1612 is 9.00:1.

Update 2026-12-17 (no blue): Clarity's neutral "construction" scale (text, borders, table headers, row backgrounds) is blue-grey (hue 198), its links and focus rings are blue, and the browser focus ring is the system accent. `theme.scss` re-hues the whole neutral scale to brown at the same lightness steps and re-points link, hover, focus and info tokens. A computed-style scan (`tools/audit/colours.mjs`) went from 76 blue-ish uses to 0 across the list, detail and my-stack pages in both themes; the accessibility audit result did not change.
