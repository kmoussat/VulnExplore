# ADR 0005: Validate upstream data hard, publish atomically
Status: accepted (2026-12-17)
Decision: every source parser enforces the shape we depend on and fails the run (publishing nothing) on drift; new unknown fields only warn. Output is deterministic, written to a temp directory and swapped in atomically, with a per-file sha256 manifest and a shrink guard (more than 10% fewer records than the previous run is refused unless `--force`). Standard library only, to keep the supply chain empty.
Why: a wrong vulnerability-priority tool is worse than a stale one. Failing loudly beats publishing partial or malformed data. The EPSS host move found during Phase 1 (cyentia.com to empiricalsecurity.com) and the KEV schema additions (cwes, forensicTriage) show that upstream drift is real.
