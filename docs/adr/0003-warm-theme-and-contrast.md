# ADR 0003: Yellow/orange/brown theme with contrast rules
Status: accepted (2026-12-17)
Decision: theme through Clarity tokens in `web/src/theme.scss`. Deep orange (#A84300) and brown carry text and actions; yellow (#F2B705) is a fill behind dark brown text only (yellow on white is 1.82:1, fails AA). Dark theme uses orange-300 and yellow-300 on #1E1612.
Consequences: severity must never rely on colour alone (icon + label), because red/orange/yellow severity colours collide with the brand palette. Every new colour pair is checked against WCAG AA (4.5:1 text, 3:1 UI).
