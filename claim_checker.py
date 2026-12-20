"""Offline structured claim checker. See README.md for the v1.3 contract."""
import argparse
import tempfile
import hashlib
import unicodedata
import csv
import sourcehash as sh
import io
import json
import re
from collections import Counter
from fractions import Fraction
from pathlib import Path

def label_key(text):
    """Used only for warnings, never to select or combine source records."""
    return "".join(c for c in text.casefold()
                   if unicodedata.category(c) != "Cf").strip()


def resolve_source(inv, file, exact):
    """Return a claim-specific inventory and any unresolved alternatives."""
    name = Path(file)
    numbered = sh.VER.fullmatch(name.name)
    logical = name.with_name(numbered["stem"] + numbered["ext"]).as_posix() if numbered else file
    if logical not in inv["current"]:
        if exact or numbered:
            raise ValueError("exact source missing")
        candidates = sorted(k for k in inv["current"] if k.endswith("/" + logical))
        if "/" not in logical and len(candidates) > 1:
            return inv, candidates
        raise ValueError("no live source")
    entries = [inv["current"][logical], *inv["versions"].get(logical, [])]
    live = [e for e in entries if Path(e["path"]).parent == Path(logical).parent]
    if exact or numbered:
        chosen = next((e for e in live if e["path"] == file), None)
        if chosen is None:
            raise ValueError("exact source missing")
        history = [e for e in entries if e not in live]
        alternatives = [e for e in live if e != chosen]
        return {"current": {file: chosen}, "versions": {file: history},
                "alternatives": alternatives}, []
    if len(live) > 1 and any(e["path"] == logical for e in live):
        return inv, sorted(e["path"] for e in live)
    return inv, inv.get("ambiguous_current", {}).get(logical, [])


FIELDS = "id value unit group comparison denominator rule sha256".split()


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate JSON field")
    return dict(pairs)


def table(rows):
    header, *data = rows
    if len(header) != len(set(header)) or any(len(row) != len(header) for row in data):
        raise ValueError("duplicate column or ragged table")
    return [dict(zip(header, row)) for row in data]


def extract(path):
    raw = path.read_text(encoding="utf-8-sig")
    if path.suffix == ".json":
        claims = json.loads(raw, object_pairs_hook=unique)
    elif path.suffix == ".csv":
        claims = table(csv.reader(io.StringIO(raw), strict=True))
    elif path.suffix == ".md":
        claims = []
        def cells(line):
            return [v.strip(" \t") for v in line.strip().removeprefix("|").removesuffix("|").split("|")]

        # Only whole comment lines can disappear. Never hide visible row fragments.
        clean = re.sub(r"(?ms)^[ \t]*<!--(?:(?!-->).)*-->[ \t]*(?:\n|$)", "", raw)
        lines = iter(clean.splitlines())
        for line in lines:
            if "|" not in line:
                continue
            header = cells(line)
            if len(set(header).intersection(FIELDS)) < 3 and not (len(header) == 8 and "id" in header):
                continue
            separator = cells(next(lines, ""))
            if set(header) != set(FIELDS) or len(separator) != len(header) or not all(
                    re.fullmatch(r":?[-−]{3,}:?", x) for x in separator):
                raise ValueError("invalid Markdown claim table")
            rows = [header]
            for line in lines:
                if "|" not in line:
                    break
                rows.append(cells(line))
            if len(rows) < 2:
                raise ValueError("empty Markdown claim table")
            claims.extend(table(rows))
    else:
        raise ValueError("expected .md, .csv or .json")
    if not isinstance(claims, list) or not claims or any(
            not isinstance(c, dict) or set(c) != set(FIELDS)
            or not all(isinstance(x, str) for x in c.values()) for c in claims):
        raise ValueError("expected nonempty claims with string fields " + str(FIELDS))
    return claims


def input_snapshot(root):
    try:
        return sh.snapshot(root)
    except OSError:
        # Preserve checks on readable files even if an archive cannot be opened.
        snapshot = {}
        for rel in sh._files(root):
            path = root / rel
            try:
                snapshot[rel] = (sh.sha256_file(path), path.stat().st_size)
            except OSError:
                snapshot[rel] = ("", None)
        return snapshot


def source_inventory(root, snapshot):
    if all(h for h, _ in snapshot.values()):
        return sh.inventory(root)
    # Resolve logical names using only an ephemeral directory of empty files.
    # Replace every placeholder digest with its actual snapshot value.
    with tempfile.TemporaryDirectory() as tmp:
        for rel in snapshot:
            path = Path(tmp) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        inv = sh.inventory(tmp)
    for entry in [*inv["current"].values(), *(e for group in inv["versions"].values() for e in group)]:
        entry["sha256"], entry["bytes"] = snapshot[entry["path"]]
    return inv


def validate_tree(root):
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("unsupported source entry")


def parse_source(data):
    rows = table(csv.reader(io.StringIO(data.decode("utf-8-sig")), strict=True))
    if any(not row["group"] or row["hit"] not in ("0","1") or
           row["eligible"] not in ("0","1") for row in rows):
        raise ValueError("invalid source row")
    return rows


def rounded(x, places):
    scale = 10 ** places
    n = (2 * abs(x) * scale + 1) // 2
    sign = "-" if x < 0 and n else ""
    return sign + str(n // scale) + (f".{n % scale:0{places}d}" if places else "")


def compute(rows, group, method):
    chosen = [(i, r) for i, r in enumerate(rows, 2)
              if r["group"] == group and (method == "all" or r["eligible"] == "1")]
    if not chosen:
        raise ValueError("empty denominator")
    hits = [i for i, r in chosen if r["hit"] == "1"]
    return Fraction(len(hits), len(chosen)), dict(group=group, rows=[i for i, _ in chosen],
                hit_rows=hits, numerator=len(hits), denominator=len(chosen))


def check(c, rules, root, duplicate, inv=None, parsed=None):
    a = dict(claim=c)

    def finish(status, reason):
        secondary = []
        if status == "STALE_SOURCE":
            for field in ("rule", "group", "comparison"):
                if c[field] != r[field]:
                    secondary.append({
                        "code": field.upper() + "_MISMATCH",
                        "reason": f"Reported {field} differs from the fixed rule",
                        "evidence": {f"claim_{field}": c[field], f"fixed_{field}": r[field]},
                    })
        if a.get("skipped_history"):
            secondary.append({
                "code": "HISTORY_INCOMPLETE",
                "reason": "Some historical sources could not be evaluated",
                "evidence": {"skipped_history": a["skipped_history"]},
            })
        return dict(a, status=status, reason=reason, secondary_triggers=secondary)

    if c["id"] not in rules:
        return finish("UNVERIFIED", "no fixed rule")
    try:
        r = rules[c["id"]]
        a["fixed"] = r
        if not isinstance(r, dict) or set(r) - set("file group comparison rule places check exact_file".split()):
            raise ValueError("unsupported rule fields")
        file, g, other, method, p = (r[k] for k in ("file","group","comparison","rule","places"))
        if (not re.fullmatch(r"(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+(?:\.v[0-9]+)?\.csv", file)
                or type(r.get("exact_file", False)) is not bool or not g or g == other
                or not isinstance(g, str) or not isinstance(other, str)
                or type(p) is not int or not 0 <= p <= 9 or method not in ("eligible","all")
                or ("check" in r and r["check"] != {"eligible":"all","all":"eligible"}[method])):
            raise ValueError("invalid fixed rule")
        if inv is None:
            validate_tree(root)
            inv = sh.inventory(root)
        if c["sha256"] and len(c["sha256"]) < sh.MIN_PREFIX:
            return finish("UNVERIFIED", "source digest shorter than 8 characters")
        inv, candidates = resolve_source(inv, file, r.get("exact_file", False))
        if inv.get("alternatives"):
            a["alternatives"] = inv["alternatives"]
        if candidates:
            a["candidates"] = candidates
            return finish("AMBIGUOUS", "multiple current sources")
        current = inv["current"][file]
        older = inv["versions"].get(file, [])
        path = root / current["path"]
        if not current["sha256"]:
            return finish("UNVERIFIED", "unreadable current source")
        data = path.read_bytes()
        result = sh.check_bytes(data, c["sha256"], older)
        if result["sha256"] != current["sha256"]:
            raise ValueError("source changed during check")
        a.update(source=current["path"], sha256=result["sha256"], hash_status=result["status"])
        if result["status"] == "HASH_TOO_SHORT":
            return finish("UNVERIFIED", "source digest shorter than 8 characters")
        # Reuse parsing only for identical bytes in this run. The digest and
        # stated-hash comparison above are still checked for each claim.
        if parsed is None:
            parsed = {}
        key = result["sha256"]
        if key not in parsed:
            rows = parse_source(data)
            parsed[key] = rows, {row["group"] for row in rows}
        rows, labels = parsed[key]
        unit = "pp" if other else "%"
        groups = [g, other] if other else [g]

        collisions = sorted({label for label in labels for target in groups
                             if label != target and label_key(label) == label_key(target)})
        if collisions:
            a.update(warnings=["group_label_collision"], conflicting_groups=collisions)
            if any(not any(row["group"] == target for row in rows) for target in groups):
                return finish("AMBIGUOUS", "only a near-match for a rule group")

        def evaluate(rule, rows=rows):
            parts = [compute(rows, name, rule) for name in groups]
            return 100 * (parts[0][0] - (parts[1][0] if other else 0)), [v for _, v in parts]

        value, evidence = evaluate(method)
        a.update(evidence=evidence, exact=str(value), expected=rounded(value, p), unit=unit)
        if result["status"] == "STALE_SOURCE":
            a["matched_versions"] = [e for e in older if e["path"] == result["matched_version"]]
            return finish("STALE_SOURCE", "digest matches an older source")
        if a["hash_status"] == "HASH_MISMATCH":
            return finish("MISMATCH", "source digest does not match")
        numeric = re.fullmatch(r"[+-]?[0-9]+(?:\.[0-9]+)?", c["value"])
        if older and numeric:
            def historical(version):
                if version == path:
                    return Fraction(a["expected"])
                try:
                    old_value, _ = evaluate(method, parse_source(version.read_bytes()))
                    return Fraction(rounded(old_value, p))
                except (OSError, ValueError, KeyError, csv.Error):
                    if "history_incomplete" not in a.setdefault("warnings", []):
                        a["warnings"].append("history_incomplete")
                    a.setdefault("skipped_history", []).append(version.relative_to(root).as_posix())
                    return None

            match = sh.value_stale(inv, file, Fraction(c["value"]), historical, root)
            if match["status"] == "STALE_SOURCE":
                a["matched_versions"] = [e for e in older if e["path"] in match["matched_versions"]]
                return finish("STALE_SOURCE", "value matches only an older source")
        expected = dict(group=g, comparison=other, unit=unit, rule=method,
                        denominator="/".join(str(e["denominator"]) for e in evidence))
        wrong = [k for k, v in expected.items() if c[k] != v]
        if numeric and Fraction(c["value"]) != Fraction(a["expected"]):
            wrong.append("value")
        if numeric and len(c["value"].partition(".")[2]) != p:
            wrong.append("precision")
        if wrong:
            return finish("MISMATCH", ", ".join(wrong))
        if not numeric:
            if "−" in c["value"]:
                return finish("AMBIGUOUS", "NON_ASCII_MINUS")
            if not c["value"].isascii():
                return finish("AMBIGUOUS", "NON_ASCII_NUMBER")
            return finish("AMBIGUOUS", "invalid numeric value")
        if collisions:
            return finish("AMBIGUOUS", "group labels differ only by whitespace, case or formatting")
        if duplicate or not c["id"]:
            return finish("AMBIGUOUS", "missing or repeated id")
        if other and len({rounded(Fraction(100*e["numerator"], e["denominator"]), p)
                          for e in evidence}) == 1:
            return finish("REVIEW", "group rates coincide at report precision")
        if "check" in r:
            try:
                alt, details = evaluate(r["check"])
            except ValueError as error:
                if str(error) == "empty denominator":
                    return finish("REVIEW", "empty check arm")
                raise
            a.update(check_evidence=details, check_exact=str(alt))
            if rounded(alt, p) == a["expected"]:
                return finish("REVIEW", "two methods agree at report precision")
        return finish("PASS", "matches fixed calculation")
    except (OSError, KeyError, ValueError, TypeError, csv.Error) as exc:
        return finish("UNVERIFIED", str(exc) if isinstance(exc, ValueError) else "invalid source or rule")


UNPINNED = "UNPINNED — rules not independently verified"


def render(a):
    c = a["claim"]
    notice = " (" + UNPINNED + ")" if a.get("unpinned_pass") else ""
    lines = [f'## {c["id"]} — {a["status"]}{notice}']
    for trigger in a["secondary_triggers"]:
        lines.append(f'{trigger["code"]} — {trigger["reason"]} `{json.dumps(trigger["evidence"], sort_keys=True)}`')
    lines.append(a["reason"])
    lines.append(f'Reported {c["value"]} {c["unit"]}')
    if "sha256" in a:
        r = a["fixed"]
        lines.append(f'rules_sha256 {a["rules_sha256"]}')
        lines.append(f'{a["source"]} SHA-256 {a["sha256"]}')
    for warning in a.get("warnings", []):
        if warning != UNPINNED:
            lines.append(f'Warning: {warning}')
    for alternative in a.get("alternatives", []):
        lines.append(f'Alternative {alternative["path"]} SHA-256 {alternative["sha256"]}')
    for version in a.get("matched_versions", []):
        lines.append(f'Older match {version["path"]} SHA-256 {version["sha256"]}')
    if "evidence" in a:
        lines.append(f'Expected {a["expected"]} {a["unit"]} using {r["rule"]}, half up to {r["places"]} places.')
        lines.append(f'Exact {a["exact"]} {a["unit"]}. Fixed rule `{json.dumps(r, sort_keys=True)}`')
        for e in a["evidence"]:
            lines.append(f'- {e["group"]} {e["numerator"]}/{e["denominator"]} from rows {e["rows"]}, hit rows {e["hit_rows"]}')
    return "  \n".join(lines)


def run(report, sources, rules, out, rules_sha256=None):
    report_digest = sh.sha256_file(report)
    claims = extract(report)
    raw_rules = rules.read_bytes()
    digest = hashlib.sha256(raw_rules).hexdigest()
    if rules_sha256 is not None and not re.fullmatch("[a-fA-F0-9]{8,64}", rules_sha256):
        raise ValueError("--rules-sha256 requires 8 to 64 hex digits")
    trust = "UNPINNED" if rules_sha256 is None else (
        "MATCH" if digest.startswith(rules_sha256.lower()) else "MISMATCH")
    fixed = json.loads(raw_rules.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(fixed, dict) or not sources.is_dir():
        raise ValueError("expected rules object and source folder")
    counts = Counter(c["id"] for c in claims)
    validate_tree(sources)
    before = input_snapshot(sources)
    inv = source_inventory(sources, before)
    parsed = {}
    results = [check(c, fixed, sources, counts[c["id"]] > 1, inv, parsed) for c in claims]
    for record in results:
        record.update(rules_sha256=digest, expected_rules_sha256=rules_sha256, rules_hash_status=trust)
        if trust == "UNPINNED":
            record["run_warnings"] = [UNPINNED]
            if record["status"] == "PASS":
                record["unpinned_pass"] = True
                record.setdefault("warnings", []).append(UNPINNED)
        if trust == "MISMATCH" and record["status"] == "PASS":
            record.update(status="UNVERIFIED", reason="rules digest differs from preregistration")
    if sh.diff_snapshots(before, input_snapshot(sources)) or raw_rules != rules.read_bytes():
        raise ValueError("source tree changed during check")
    if report_digest != sh.sha256_file(report):
        raise ValueError("report changed during check")
    if out.resolve().is_relative_to(sources.resolve()):
        raise ValueError("output must be outside sources")
    out.mkdir(parents=True, exist_ok=False)
    (out/"audit.json").write_text(json.dumps(results, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    warning = f"**WARNING — {UNPINNED}. A PASS confirms agreement with the supplied rules file only.**\n\n" if trust == "UNPINNED" else ""
    (out/"verdict.md").write_text(f"# Claim check\n\n{warning}Rules SHA-256 {digest} ({trust})\n\n"+"\n\n".join(map(render, results))+"\n", encoding="utf-8")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("report", "sources", "rules"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--rules-sha256", help="preregistered rules SHA-256 (8 to 64 hex characters)")
    parser.add_argument("--out", type=Path, default=Path("results"))
    try:
        print(dict(Counter(a["status"] for a in run(**vars(parser.parse_args())))))
    except (OSError, ValueError, csv.Error) as error:
        parser.error(str(error))
