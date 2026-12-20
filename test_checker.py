import unittest
import json
import csv
import tempfile
import time
import subprocess
import sys
from pathlib import Path
from claim_checker import extract, check, rounded, Fraction

toy = Path(__file__).resolve().parent / "toy"
rules = json.loads((toy/"rules.json").read_text())
claims = extract(toy/"report.md")


class Smoke(unittest.TestCase):
    def test_statuses(self):
        for edits, status in [({}, "PASS"), (dict(denominator="4"), "MISMATCH"),
                              (dict(rule="all"), "MISMATCH"), (dict(unit="pp"), "MISMATCH"),
                              (dict(value="66.6"), "MISMATCH"), (dict(sha256="f"*64), "MISMATCH"),
                              (dict(sha256="1c35cc9"), "UNVERIFIED"),
                              (dict(sha256="1C35CC95"), "PASS"),
                              (dict(sha256="ffffffff"), "MISMATCH"),
                              (dict(value="?"), "AMBIGUOUS"), (dict(id="unknown"), "UNVERIFIED")]:
            self.assertEqual(check(claims[0] | edits, rules, toy/"sources", False)["status"], status)
        self.assertEqual(rounded(Fraction(-25, 4), 1), "-6.3")
        self.assertEqual(check(claims[0], rules, toy/"sources", True)["status"], "AMBIGUOUS")

    def test_history(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"_history").mkdir()
            data = (toy/"sources/events.csv").read_bytes()
            old = data.replace(b"A,1,0", b"A,1,1")
            (root/"_history/events.v1.csv").write_bytes(old)
            (root/"events.v2.csv").write_bytes(data)
            for value, digest, verdict in [
                ("66.7", "", "PASS"), ("66.7", hashlib.sha256(old).hexdigest()[:8], "STALE_SOURCE"),
                ("100.0", "", "STALE_SOURCE"), ("100.0", "1c35cc95", "STALE_SOURCE"),
                ("100.0", "ffffffff", "MISMATCH"), ("100.0", "fff", "UNVERIFIED"),
                ("10.0", "", "MISMATCH")]:
                record = check(dict(claims[0], value=value, sha256=digest), rules, root, False)
                self.assertEqual(record["status"], verdict)
                if verdict == "STALE_SOURCE":
                    self.assertEqual(record["matched_versions"][0]["sha256"], hashlib.sha256(old).hexdigest())

    def test_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sub in ("one", "two"):
                (root/sub).mkdir()
                (root/sub/"events.v2.csv").write_bytes((toy/"sources/events.csv").read_bytes())
            def status(name):
                fixed = {"yield":dict(rules["yield"], file=name)}
                return check(claims[0], fixed, root, False)["status"]
            self.assertEqual(status("events.csv"), "AMBIGUOUS")
            self.assertEqual(status("../events.csv"), "UNVERIFIED")
            self.assertEqual(status("one/events.csv"), "PASS")
            (root/"one/events.v02.csv").write_bytes((toy/"sources/events.csv").read_bytes())
            self.assertEqual(status("one/events.csv"), "AMBIGUOUS")

    def test_competing_verdicts(self):
        for edits, status in [({"value":"?", "unit":"pp"}, "MISMATCH"),
                              ({"rule":"eligible"}, "MISMATCH"),
                              ({"value":"50.00"}, "MISMATCH"),
                              ({"sha256":"abcdef"}, "UNVERIFIED")]:
            item = check(claims[2] | edits, rules, toy/"sources", True)
            self.assertEqual(item["status"], status)

    def test_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            (src/"events.csv").write_text("group,hit,eligible\nA,2,1\n")
            bad = claims[0] | {"sha256":"0"*64}
            self.assertEqual(check(bad, rules, src, True)["status"], "UNVERIFIED")
            self.assertEqual(check(bad, rules, toy/"sources", True)["status"], "MISMATCH")

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as t:
            base = Path(t)
            report, fixed = base/"table.json", base/"fixed.json"
            rows = [dict(claims[0], id=str(i)) for i in range(50)]
            report.write_text(json.dumps(rows))
            fixed.write_text(json.dumps({c["id"]:rules["yield"] for c in rows}))
            with (base/"table.csv").open("w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=rows[0])
                w.writeheader()
                w.writerows(rows)
            def snapshot():
                return {p:p.read_bytes() for p in [*toy.rglob("*"),report,fixed] if p.is_file()}
            before = snapshot()
            def execute(src, config, dest):
                start = time.perf_counter()
                subprocess.run([sys.executable, str(toy.parent/"claim_checker.py"), src,
                                toy/"sources", config, "--out", dest], check=True)
                elapsed = time.perf_counter()-start
                print(src.name, elapsed)
                self.assertLess(elapsed, 10)
                return [(dest/n).read_bytes() for n in ("audit.json","verdict.md")]
            a = execute(report, fixed, base/"one")
            self.assertEqual(a, execute(report, fixed, base/"two"))
            self.assertEqual(a, execute(base/"table.csv", fixed, base/"three"))
            self.assertEqual([r["status"] for r in json.loads(a[0])], ["PASS"]*50)
            b = execute(toy/"report.md", toy/"rules.json", base/"four")
            self.assertEqual(b,execute(toy/"report.md", toy/"rules.json", base/"five"))
            self.assertEqual([r["status"] for r in json.loads(b[0])], ["PASS","MISMATCH","REVIEW"])
            for detail in (b"Exact 200/3", b"hit rows [2, 3]", b'"places": 1', b"events.csv SHA-256"):
                self.assertIn(detail, b[1].split(b"## gap")[0])
            self.assertEqual(snapshot(), before)
