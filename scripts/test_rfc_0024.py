#!/usr/bin/env python3
"""Consistency tests for RFC 0024 (drift detection) and specs/drift.md.

The policy validator below is a reference reading of the rules of the drift
policy (specs/drift.md, "The drift policy"). It is not the opentide
implementation.
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RFC = ROOT / "rfcs" / "0024-drift-detection.md"
SPEC = ROOT / "specs" / "drift.md"
FIXTURES = ROOT / "fixtures" / "drift"

DIRECTIONS = {"report", "tenant", "repository"}
KINDS = {
    "rule": {"tenant", "repository"},
    "sysdig_falco_definition": {"tenant", "repository"},
    "sysdig_policy_membership": {"tenant", "repository"},
    "sysdig_policy_name": {"repository"},
}
TOP_KEYS = {"default", "inflight_max_age", "policy"}
POLICY_KEYS = {"kind", "platform", "tenant", "fields", "direction"}
STATES = ["in_sync", "inflight", "drifted", "missing", "lingering", "not_deployed", "unreadable", "not_reached", "unsupported"]
CODES = ["drift_found", "drift_incomplete", "drift_policy_invalid", "drift_unresolved", "drift_fix_failed", "drift_fix_invalid", "planned"]
DIFF_KINDS = {"changed", "missing", "added"}


class PolicyError(Exception):
    code = "drift_policy_invalid"


def _specificity(rule: dict[str, Any]) -> int:
    if "fields" in rule:
        return 4
    if "tenant" in rule:
        return 3
    if "platform" in rule:
        return 2
    return 1


def _may_match_same(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Whether two rules of one specificity can match one difference."""
    if a["kind"] != b["kind"]:
        return False
    for key in ("platform", "tenant"):
        if key in a and key in b and a[key] != b[key]:
            return False
    if "fields" in a and "fields" in b and not set(a["fields"]) & set(b["fields"]):
        return False
    return True


def validate_policy(text: str) -> None:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"unreadable: {exc}") from exc
    unknown = set(doc) - TOP_KEYS
    if unknown:
        raise PolicyError(f"unknown key {sorted(unknown)}")
    if "default" in doc and doc["default"] not in DIRECTIONS:
        raise PolicyError("bad default")
    age = doc.get("inflight_max_age", 14)
    if isinstance(age, bool) or not isinstance(age, int) or age < 1:
        raise PolicyError("bad inflight_max_age")
    rules = doc.get("policy", [])
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise PolicyError("policy must be an array of tables")
    for rule in rules:
        unknown = set(rule) - POLICY_KEYS
        if unknown:
            raise PolicyError(f"unknown key {sorted(unknown)}")
        if "kind" not in rule:
            raise PolicyError("missing kind")
        if rule["kind"] not in KINDS:
            raise PolicyError("unknown kind")
        if rule.get("direction") not in DIRECTIONS:
            raise PolicyError("bad direction")
        for key in ("platform", "tenant"):
            if key in rule and (not isinstance(rule[key], str) or not rule[key]):
                raise PolicyError(f"bad {key}")
        if "fields" in rule and (
            not isinstance(rule["fields"], list) or not rule["fields"] or not all(isinstance(f, str) for f in rule["fields"])
        ):
            raise PolicyError("bad fields")
        if rule["direction"] != "report" and rule["direction"] not in KINDS[rule["kind"]]:
            raise PolicyError("kind does not support the direction")
    for i, a in enumerate(rules):
        for b in rules[i + 1 :]:
            if _specificity(a) == _specificity(b) and _may_match_same(a, b):
                raise PolicyError("same specificity")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class PolicyFixtureTests(unittest.TestCase):
    def test_fixtures_exist(self) -> None:
        valid = sorted((FIXTURES / "policy" / "valid").glob("*.toml"))
        invalid = sorted((FIXTURES / "policy" / "invalid").glob("*.toml"))
        self.assertGreaterEqual(len(valid), 2)
        self.assertGreaterEqual(len(invalid), 5)

    def test_valid_policies_pass(self) -> None:
        for path in sorted((FIXTURES / "policy" / "valid").glob("*.toml")):
            with self.subTest(path.name):
                validate_policy(_read(path))

    def test_invalid_policies_fail_with_their_code(self) -> None:
        for path in sorted((FIXTURES / "policy" / "invalid").glob("*.toml")):
            with self.subTest(path.name):
                text = _read(path)
                match = re.match(r"# expect: (\w+)\n", text)
                self.assertIsNotNone(match, "first line must be '# expect: <code>'")
                with self.assertRaises(PolicyError) as ctx:
                    validate_policy(text)
                self.assertEqual(ctx.exception.code, match.group(1))

    def test_rfc_example_is_the_spec_example(self) -> None:
        example = _read(FIXTURES / "policy" / "valid" / "rfc-example.toml")
        for text in (_read(SPEC), _read(RFC)):
            block = re.search(r"```toml\n(default = \"report\".*?)```", text, re.S)
            self.assertIsNotNone(block)
            self.assertEqual(tomllib.loads(block.group(1)), tomllib.loads(example))

    def test_policy_cases(self) -> None:
        ok = 'default = "tenant"\n[[policy]]\nkind = "rule"\nplatform = "a"\ndirection = "tenant"\n[[policy]]\nkind = "rule"\nplatform = "b"\ndirection = "repository"\n'
        validate_policy(ok)  # same specificity, disjoint platforms
        with self.assertRaises(PolicyError):
            validate_policy('[[policy]]\nkind = "rule"\nfields = ["a"]\ndirection = "tenant"\n[[policy]]\nkind = "rule"\nfields = ["a", "b"]\ndirection = "repository"\n')
        with self.assertRaises(PolicyError):
            validate_policy("not toml [")


class SpecTextTests(unittest.TestCase):
    def test_rfc_is_accepted(self) -> None:
        text = _read(RFC)
        self.assertIn("**Status:** accepted", text)
        self.assertIn("**Accepted:** 2026-12-13", text)

    def test_spec_header(self) -> None:
        text = _read(SPEC)
        for line in ('spec: drift', 'version: "1.0"', "schema_id: drift.policy::1.0", "status: normative"):
            self.assertIn(line, text)

    def test_states_codes_and_exit_rows(self) -> None:
        text = _read(SPEC)
        for word in [*STATES, *CODES, "stale_inflight", "inflight_max_age", "output_not_written"]:
            self.assertIn(f"`{word}`", text, word)
        for status in ("`passed`", "`skipped`", "`issues`", "`failed`", "`planned`"):
            self.assertIn(status, text)
        exit_rows = re.findall(r"^\| ([012]) \| `(\w+)` \| (`[\w*]+`)?", text, re.M)
        self.assertGreaterEqual(len(exit_rows), 12)
        rfc_rows = re.findall(r"^\| ([012]) \| `(\w+)` \| (`[\w*]+`)?", _read(RFC), re.M)
        for row in set(rfc_rows):
            self.assertIn(row, set(exit_rows), row)

    def test_failure_codes_are_in_rfc_tables(self) -> None:
        rfc = _read(RFC)
        for code in CODES:
            self.assertIn(code, rfc)

    def test_object_kinds(self) -> None:
        text = _read(SPEC)
        for kind in KINDS:
            self.assertIn(f"`{kind}`", text)

    def test_fixture_layout_stated(self) -> None:
        text = _read(SPEC)
        for part in ("fixtures/drift/<platform>/", "compiled.json", "held/<case>.json", "expected/<case>.json"):
            self.assertIn(part, text)

    def test_indexes(self) -> None:
        self.assertIn("| Drift detection | 1.0 | `drift.policy::1.0` | normative | [specs/drift.md](specs/drift.md) |", _read(ROOT / "SPECS.md"))
        changelog = _read(ROOT / "CHANGELOG.md")
        for heading in ("drift 1.0", "workspace 1.12", "configuration 1.2", "deployment 1.9", "deployment-state 1.17", "platforms 1.16", "platform-sysdig 1.17"):
            self.assertIn(f"\n## {heading}\n", changelog)
        index = _read(ROOT / "specs" / "platforms" / "index.md")
        self.assertIn("| Drift |", index)
        rows = re.findall(r"^\| `(\w+)` \| .*? \| (no|yes) \| .*$", index, re.M)
        self.assertEqual(len(rows), 14)


class ReadbackFixtureTests(unittest.TestCase):
    def test_readback_fixtures(self) -> None:
        platforms = [p for p in sorted(FIXTURES.iterdir()) if p.is_dir() and p.name != "policy"] if FIXTURES.is_dir() else []
        for platform in platforms:
            with self.subTest(platform.name):
                compiled = json.loads(_read(platform / "compiled.json"))
                self.assertIsInstance(compiled, dict)
                cases = sorted((platform / "held").glob("*.json"))
                self.assertTrue(cases, "no held bodies")
                for held in cases:
                    json.loads(_read(held))
                    expected_path = platform / "expected" / held.name
                    self.assertTrue(expected_path.is_file(), f"no expected/{held.name}")
                    expected = json.loads(_read(expected_path))
                    self.assertEqual(set(expected), {"in_sync", "differences"}, held.name)
                    self.assertIsInstance(expected["in_sync"], bool)
                    diffs = expected["differences"]
                    self.assertIsInstance(diffs, list)
                    self.assertEqual(expected["in_sync"], not diffs, f"{held.name}: in_sync iff no differences")
                    for diff in diffs:
                        self.assertIsInstance(diff, dict)
                        self.assertIn("path", diff)
                        self.assertIn(diff.get("kind"), DIFF_KINDS)
                for expected_path in (platform / "expected").glob("*.json"):
                    self.assertTrue((platform / "held" / expected_path.name).is_file(), f"no held/{expected_path.name}")


if __name__ == "__main__":
    unittest.main()
