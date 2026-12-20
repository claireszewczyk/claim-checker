# Claim-Checker · M1.5

Check a structured report against binary source rows and a method fixed in
advance. PASS means the number agrees with the supplied method. It does
not establish that the method was preregistered or scientifically appropriate.

## Try the included example

Run from the extracted directory with Python 3.10+ and its standard library.
No installation, network, or account required.

    python3 claim_checker.py toy/report.md toy/sources toy/rules.json --out run1
    python3 claim_checker.py toy/report.md toy/sources toy/rules.json --out run2 --rules-sha256 f8e4bec937ff73c706e3cadd6d9b918f577e984e52cab77e733cb77976e8be94
    python3 -B -m unittest -v
    shasum -a 256 -c SHA256SUMS

Choose a fresh output directory outside the source folder each time. Exit 0 means
the reports were written. Inspect every status in audit.json or verdict.md.
The example directory holds the expected outputs. The toy's eligible A rate
passes at 2/3, its gap has the wrong sign, and both B methods give 1/2.

## Which result does a preregistration support?

1. Find the rules SHA-256 in the independent preregistration. Copy only the
   hexadecimal digest. The archive checksum verifies the package, not the method.
2. Run each candidate against the same report and source directory. Use the
   same preregistered digest each time. In the example commands below, replace
   DIGEST with that value, and substitute your actual paths and file names.

       python3 claim_checker.py report.md sources first.json --rules-sha256 DIGEST --out first-run
       python3 claim_checker.py report.md sources second.json --rules-sha256 DIGEST --out second-run

3. Open each verdict.md. At the top, MATCH identifies a rules file consistent
   with the digest. MISMATCH means its calculations cannot establish the
   preregistered result. If neither matches, request the original rules file.
   Never choose a method by counting PASS verdicts.
4. In the matching run, compare Reported and Expected for each claim. Even
   when the rules match, the reported number can be wrong. Cite the claim ID,
   method, file, numerator, denominator and row numbers. For exact hit rows
   see `evidence` in audit.json. Row 1 is the CSV header. For a difference,
   check both groups in order and subtract before rounding.

The unpinned example above shows what happens without a preregistration.
**UNPINNED — rules not independently verified** appears at the top of the
verdict and beside each PASS. Treat that PASS as conditional.

## M1.5 structured report format

Use simple pipe tables as in toy/report.md, CSV with the same headers, or a JSON
array of objects with the same eight string fields. Use empty strings for absent
comparison and source SHA-256. IDs must be unique. No prose parsing, escaped
pipes, or multiline Markdown cells. Use trusted local files and plain labels.
Malformed tables fail the run. Missing fixed rules yield UNVERIFIED.

The independent JSON rules map each ID to file, group, comparison, rule and
places (0–9). The optional check names the other method. Source CSV records
have group, eligible and hit fields, with 0/1 indicators. Record 1 is the
header. 'eligible' restricts both counts to eligible rows and 'all' keeps all.
Use % for 100 × hits/count, or pp for the first rate minus the comparison
rate in percentage points. Report denominators in that order, separated by /.
Compute exactly and round once, ties away from zero. Keep trailing zeros.

## Verify the rules before relying on PASS

Supply an independent preregistration digest with
`--rules-sha256 <digest>`. Use the full SHA-256 if possible. The checker
also accepts hexadecimal prefixes of 8 to 63 characters. Both outputs record the actual digest.
MATCH means the exact input bytes match that digest. MISMATCH on the rules
turns otherwise passing claims into UNVERIFIED. Other findings stay visible.
UNPINNED means the supplied rules were trusted. A report author could change
the rules to agree with a false claim, so store the preregistered digest separately.

## Source selection and version history

Use regular files and explicit relative paths such as `region/events.csv`.
For a numbered series alone, use `events.csv` to select the newest version.
A tie such as v2 and v02 is AMBIGUOUS. If events.csv and events.v0.csv
coexist, select the latter by its full name or use
`"file": "events.csv", "exact_file": true` for the former. Without that choice
the result is AMBIGUOUS. Exact selection has no fallback. Other live siblings
appear as alternatives. Put old versions in a directly adjacent directory
named `_history`, `history`, `_versions` or `archive`.

An optional source digest accepts 8–64 hex characters. Shorter prefixes give
UNVERIFIED. Unknown digests give MISMATCH. A known older digest, or a value
matching only historical data when the digest is absent or current, gives
STALE_SOURCE. See matched_versions in audit.json. Invalid historical rows can
cause a history_incomplete warning. Source hashing uses sourcehash v0.6.

## Reading the findings

Each claim has one primary status. PASS confirms agreement, MISMATCH identifies
a discrepancy, and STALE_SOURCE points to older data. A rule, group or comparison
disagreement can coexist with STALE_SOURCE. Read the additional reasons directly
below that status or inspect `secondary_triggers` in audit.json. UNVERIFIED
means a required check could not be established. AMBIGUOUS flags an unclear
binding or value. REVIEW calls for a human check even if the number agrees.

- Matching rounded group rates or agreement with a declared alternate method
  give REVIEW. An empty alternate arm also gives REVIEW when the primary
  calculation passes. The primary numerator and denominator remain visible.
- Case, whitespace and invisible formatting can make labels look equivalent.
  The checker flags such collisions and never merges groups automatically.
- Use an ASCII minus for negative numbers. A Unicode minus in the value
  produces AMBIGUOUS with NON_ASCII_MINUS. Markdown separators accept either.
  Fully commented rows and stray prose pipes outside claim tables are ignored.
- The checker handles binary rates and their differences. It does not infer
  rules from prose or validate the scientific appropriateness of a method.

## Regression coverage

`test_attacks.py` reconstructs the scenarios described in the three M3 attack
logs with synthetic fixtures. A1–A8 refer to Claude, G0–G8 to Grok and
Gemini_G1–G6 to Gemini. F10 checks group and comparison disagreements.
Independent replay of the original attack archives is a separate check.
