#!/usr/bin/env python3
"""Consistency tests for the draft specs/platforms/rapid7-1.0.md, its fixtures, and RFC 0037.

The request goldens under fixtures/platforms/rapid7/ are derived by scripts/rapid7_reference.py from the
rule fixtures and the spec's rules; these tests fail when a golden, an invalid fixture, the spec's field
table or the RFC's blocks drift from it.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

import yaml

from rapid7_reference import GOLDEN, ROOT, VALID, block_codes, build_body, goldens

SPEC = ROOT / "specs" / "platforms" / "rapid7-1.0.md"
LANGUAGE = ROOT / "specs" / "languages" / "leql-1.0.md"
RFC = ROOT / "rfcs" / "0037-rapid7-siem-leql.md"
INVALID = GOLDEN / "invalid"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _yaml_blocks(text: str) -> list[str]:
    return re.findall(r"```yaml\n(.*?)```", text, flags=re.S)


class GoldenTests(unittest.TestCase):
    def test_every_golden_is_what_the_reference_derives(self) -> None:
        for name, value in goldens().items():
            with self.subTest(golden=name):
                self.assertEqual(json.loads(_read(GOLDEN / name)), value)

    def test_no_golden_is_left_that_the_reference_does_not_derive(self) -> None:
        on_disk = {p.name for p in GOLDEN.glob("*.api.json")}
        self.assertEqual(on_disk, set(goldens()))

    def test_the_create_carries_the_marker_line(self) -> None:
        body = json.loads(_read(GOLDEN / "rule-rapid7-complete-1.0.create.api.json"))["body"]
        self.assertTrue(body["description"].endswith("\n\nopentide: 00000000-0000-4000-8003-000000000137"))

    def test_a_preview_deploy_raises_no_alert(self) -> None:
        body = json.loads(_read(GOLDEN / "rule-rapid7-minimal-1.0.preview.api.json"))["body"]
        self.assertEqual(body["rule_action"], "TRACKS_NOTABLE_EVENTS")
        self.assertNotIn("priority_level", body)

    def test_priority_comes_from_the_alert_severity(self) -> None:
        minimal = yaml.safe_load(_read(VALID / "rule-rapid7-minimal-1.0.yaml"))
        self.assertEqual(build_body(minimal)["priority_level"], "HIGH")
        minimal["response"] = {}
        self.assertEqual(build_body(minimal)["priority_level"], "MEDIUM")
        minimal["response"] = {"alert_severity": "Informational"}
        minimal["configurations"]["rapid7"]["action"] = "investigation"
        self.assertEqual(build_body(minimal)["priority_level"], "LOW")

    def test_disablement_sends_off_and_no_priority(self) -> None:
        complete = yaml.safe_load(_read(VALID / "rule-rapid7-complete-1.0.yaml"))
        body = build_body(complete, "DISABLEMENT")
        self.assertEqual(body["rule_action"], "OFF")
        self.assertNotIn("priority_level", body)


class BlockTests(unittest.TestCase):
    def test_the_valid_fixtures_pass(self) -> None:
        for path in sorted(VALID.glob("rule-rapid7-*.yaml")):
            with self.subTest(fixture=path.name):
                self.assertEqual(block_codes(yaml.safe_load(_read(path))["configurations"]["rapid7"]), [])

    def test_each_invalid_fixture_fails_with_the_code_its_first_line_names(self) -> None:
        paths = sorted(INVALID.glob("*.yaml"))
        self.assertGreaterEqual(len(paths), 9)
        for path in paths:
            text = _read(path)
            code = re.match(r"^# ([a-z0-9_]+):", text)
            with self.subTest(fixture=path.name):
                self.assertIsNotNone(code)
                assert code is not None
                self.assertIn(code.group(1), block_codes(yaml.safe_load(text)["configurations"]["rapid7"]))

    def test_every_constraint_has_an_invalid_fixture(self) -> None:
        named = {re.match(r"^# ([a-z0-9_]+):", _read(p)).group(1) for p in INVALID.glob("*.yaml")}  # type: ignore[union-attr]
        for code in ["rapid7_action", "rapid7_priority", "rapid7_threshold", "rapid7_window", "rapid7_group_by", "rapid7_count_by", "leql_rule_needs_from"]:
            self.assertIn(code, named)

    def test_the_spec_and_the_rfc_list_every_code_the_fixtures_use(self) -> None:
        spec, rfc = _read(SPEC), _read(RFC)
        for path in INVALID.glob("*.yaml"):
            code = re.match(r"^# ([a-z0-9_]+):", _read(path)).group(1)  # type: ignore[union-attr]
            self.assertIn(f"`{code}`", rfc, code)
            if code.startswith("rapid7_"):
                self.assertIn(f"`{code}`", spec, code)
            else:
                self.assertIn(f"`{code}`", _read(LANGUAGE), code)


class SpecTests(unittest.TestCase):
    def test_the_spec_has_the_sections_in_order_and_is_a_draft(self) -> None:
        text = _read(SPEC)
        self.assertIn("status: draft", text.split("---", 2)[1])
        found = [h for h in re.findall(r"^## (.+)$", text, flags=re.M)]
        self.assertEqual(found, SECTIONS)
        language = _read(LANGUAGE)
        self.assertIn("status: draft", language.split("---", 2)[1])
        self.assertEqual(re.findall(r"^## (.+)$", language, flags=re.M), SECTIONS)

    def test_the_field_table_names_every_key_of_the_complete_block(self) -> None:
        complete = yaml.safe_load(_read(VALID / "rule-rapid7-complete-1.0.yaml"))["configurations"]["rapid7"]
        spec = _read(SPEC)
        shared = {"enabled", "schema", "status", "name"}
        for key in set(complete) - shared:
            self.assertRegex(spec, rf"\| `{key}` \|", key)
        for key in complete["threshold"]:
            self.assertRegex(spec, rf"\| `{key}` \|", key)

    def test_the_spec_has_a_pull_request_staging_and_an_exclusions_section(self) -> None:
        text = _read(SPEC)
        self.assertIn("### Pull-request staging", text)
        self.assertIn("### Exclusions", text)
        self.assertIn("inflight id record", text.lower())
        self.assertIn("retire-staging", text)


class RfcTests(unittest.TestCase):
    def test_the_rfc_is_a_draft_platform_rfc(self) -> None:
        text = _read(RFC)
        self.assertIn("- **Type:** platform", text)
        self.assertIn("- **Status:** draft", text)
        self.assertRegex(text, r"- \*\*Extends:\*\* question 1")

    def test_the_rfc_blocks_are_the_fixtures(self) -> None:
        text = _read(RFC)
        blocks = [yaml.safe_load(b)["configurations"] for b in _yaml_blocks(text) if b.startswith("configurations:\n")]
        complete = yaml.safe_load(_read(VALID / "rule-rapid7-complete-1.0.yaml"))["configurations"]
        minimal = yaml.safe_load(_read(VALID / "rule-rapid7-minimal-1.0.yaml"))["configurations"]
        self.assertIn(complete, blocks)
        self.assertIn(minimal, blocks)

    def test_the_rfc_shows_the_create_golden(self) -> None:
        text = _read(RFC)
        bodies = [json.loads(b) for b in re.findall(r"```json\n(.*?)```", text, flags=re.S)]
        golden = json.loads(_read(GOLDEN / "rule-rapid7-complete-1.0.create.api.json"))["body"]
        self.assertIn(golden, bodies)


if __name__ == "__main__":
    unittest.main()
