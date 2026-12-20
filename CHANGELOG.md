# Changelog

## M1.5 · 19 December 2026 · release candidate

- A stale source remains the primary verdict when the report also names a
  different rule, group or comparison. The audit and Markdown verdict now
  show the conflicting values alongside the stale-source finding.
- Without an independent rules digest, the verdict warns at the top and
  next to every PASS. A matching preregistered digest removes those warnings.
- Identical source bytes reuse parsed rows within a run. Each claim still
  receives its own digest check.
- The README explains how to compare candidate rules files against a
  preregistration and trace a result to individual CSV records.

The candidate includes 49 tests and a small synthetic example. The separately
distributed pilot is described in [PILOT.md](PILOT.md).

## M1.4 · 19 December 2026

Added optional rules verification, version selection, group-label collision
checks, malformed-history warnings and handling for empty check arms.
Improved Markdown parsing and rejected non-ASCII numeric signs per claim.

## M1.0–M1.3 · 19 December 2026

Introduced the offline checker for rates and percentage-point differences,
deterministic audit files, exact rounding, row citations, source fingerprints
and comparison against archived data.
