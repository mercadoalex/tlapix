#!/usr/bin/env python3
"""Tests for scripts/vuln_gate.py. Run: python3 scripts/tests/test_scripts.py"""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPTS, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gate = load("vuln_gate", "vuln_gate.py")

TODAY = "2026-12-09"


def run(fn, argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc = fn(argv)
    return rc, out.getvalue()


def govuln_stream(called, uncalled=()):
    msgs = [{"config": {"scanner_name": "govulncheck"}}, {"osv": {"id": "GO-X"}}]
    for osv in called:
        msgs.append({"finding": {"osv": osv, "trace": [{"module": "golang.org/x/net", "version": "v0.17.0", "function": "F"}]}})
    for osv in uncalled:
        msgs.append({"finding": {"osv": osv, "trace": [{"module": "golang.org/x/net", "version": "v0.17.0"}]}})
    return "\n".join(json.dumps(m, indent=1) for m in msgs)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, text):
        p = os.path.join(self.tmp.name, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def gate(self, exceptions, tool, data, extra=()):
        exc = self.write("exc.yml", exceptions)
        inp = self.write("in.json", data)
        return run(gate.main, ["--exceptions", exc, "--today", TODAY, *extra, "gate", tool, inp])


GOOD = """exceptions:
  - id: GO-2026-0001
    tool: govulncheck
    reason: "needs go 1.26, tracked in #12"  # comment
    owner: "@mercadoalex"
    expires: 2027-01-15
"""


class VulnGate(Base):
    def test_high_finding_without_exception_fails(self):
        rc, out = self.gate("exceptions: []\n", "govulncheck", govuln_stream(["GO-2026-0001"]))
        self.assertEqual(rc, 1)
        self.assertIn("GO-2026-0001", out)

    def test_clean_scan_passes(self):
        rc, _ = self.gate("exceptions: []\n", "govulncheck", govuln_stream([]))
        self.assertEqual(rc, 0)

    def test_uncalled_finding_does_not_block(self):
        rc, _ = self.gate("exceptions: []\n", "govulncheck", govuln_stream([], ["GO-2026-0002"]))
        self.assertEqual(rc, 0)

    def test_valid_exception_passes(self):
        rc, out = self.gate(GOOD, "govulncheck", govuln_stream(["GO-2026-0001"]))
        self.assertEqual(rc, 0, out)
        self.assertIn("excepted: GO-2026-0001", out)

    def test_exception_does_not_cover_other_id(self):
        rc, _ = self.gate(GOOD, "govulncheck", govuln_stream(["GO-2026-0001", "GO-2026-0009"]))
        self.assertEqual(rc, 1)

    def test_exception_is_per_tool(self):
        rc, _ = self.gate(GOOD, "ids", "GO-2026-0001\n")
        self.assertEqual(rc, 1)

    def test_expired_exception_fails_even_when_scan_is_clean(self):
        rc, out = self.gate(GOOD.replace("2027-01-15", "2026-12-08"), "govulncheck", govuln_stream([]))
        self.assertEqual(rc, 1)
        self.assertIn("EXPIRED", out)

    def test_expired_exception_does_not_cover_the_finding(self):
        rc, _ = self.gate(GOOD.replace("2027-01-15", "2026-12-01"), "govulncheck", govuln_stream(["GO-2026-0001"]))
        self.assertEqual(rc, 1)

    def test_expiry_too_far_away_fails(self):
        rc, out = self.gate(GOOD.replace("2027-01-15", "2030-01-01"), "govulncheck", govuln_stream([]))
        self.assertEqual(rc, 1)
        self.assertIn("more than 90 days", out)

    def test_wildcard_and_missing_fields_fail(self):
        rc, _ = self.gate(GOOD.replace("GO-2026-0001", "GO-2026-*"), "govulncheck", govuln_stream([]))
        self.assertEqual(rc, 1)
        rc, _ = self.gate(GOOD.replace("    owner:", "    own:"), "govulncheck", govuln_stream([]))
        self.assertEqual(rc, 1)

    def test_malformed_file_is_a_usage_error(self):
        rc, _ = self.gate("- id: x\n", "govulncheck", govuln_stream([]))
        self.assertEqual(rc, 2)

    def test_check_subcommand(self):
        exc = self.write("e.yml", GOOD)
        rc, _ = run(gate.main, ["--exceptions", exc, "--today", TODAY, "check"])
        self.assertEqual(rc, 0)
        rc, _ = run(gate.main, ["--exceptions", exc, "--today", "2027-02-01", "check"])
        self.assertEqual(rc, 1)

    def test_missing_exceptions_file_means_no_exceptions(self):
        inp = self.write("in.json", govuln_stream(["GO-2026-0001"]))
        rc, _ = run(gate.main, ["--exceptions", os.path.join(self.tmp.name, "none.yml"), "--today", TODAY, "gate", "govulncheck", inp])
        self.assertEqual(rc, 1)

    def test_npm_audit_high_blocks_moderate_does_not(self):
        audit = {"vulnerabilities": {
            "foo": {"via": [{"source": 1, "name": "foo", "severity": "high", "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"}]},
            "bar": {"via": [{"source": 2, "name": "bar", "severity": "moderate", "url": "https://github.com/advisories/GHSA-dddd-eeee-ffff"}, "foo"]},
        }}
        rc, out = self.gate("exceptions: []\n", "npm-audit", json.dumps(audit))
        self.assertEqual(rc, 1)
        self.assertIn("GHSA-aaaa-bbbb-cccc", out)
        self.assertNotIn("GHSA-dddd", out)
        exc = GOOD.replace("GO-2026-0001", "GHSA-aaaa-bbbb-cccc").replace("govulncheck", "npm-audit")
        rc, _ = self.gate(exc, "npm-audit", json.dumps(audit))
        self.assertEqual(rc, 0)

    def test_cargo_audit(self):
        audit = {"vulnerabilities": {"list": [{"advisory": {"id": "RUSTSEC-2099-0001"}, "package": {"name": "x", "version": "1.0.0"}}]}}
        rc, out = self.gate("exceptions: []\n", "cargo-audit", json.dumps(audit))
        self.assertEqual(rc, 1)
        self.assertIn("RUSTSEC-2099-0001", out)

    def test_cargo_audit_real_shape_ignores_warnings_and_reads_several_files(self):
        # Shape of real `cargo audit --json` output: warnings (unsound, yanked) never gate.
        clean = {"database": {}, "lockfile": {"dependency-count": 1}, "settings": {},
                 "vulnerabilities": {"found": False, "count": 0, "list": []},
                 "warnings": {"unsound": [{"kind": "unsound", "package": {"name": "lru", "version": "0.12.5"},
                                           "advisory": {"id": "RUSTSEC-2026-0002"}}]}}
        bad = {"vulnerabilities": {"found": True, "count": 1, "list": [{
            "advisory": {"id": "RUSTSEC-2099-0002"}, "package": {"name": "y", "version": "2.0.0"}}]}}
        a = self.write("a.json", json.dumps(clean))
        b = self.write("b.json", json.dumps(bad))
        exc = self.write("e.yml", "exceptions: []\n")
        rc, out = run(gate.main, ["--exceptions", exc, "--today", TODAY, "gate", "cargo-audit", a, b])
        self.assertEqual(rc, 1)
        self.assertIn("RUSTSEC-2099-0002", out)
        self.assertNotIn("RUSTSEC-2026-0002", out)


if __name__ == "__main__":
    unittest.main()
