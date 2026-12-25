#!/usr/bin/env python3
"""Consistency tests for specs/platforms/rapid7-1.0.md (beta), its fixtures, and RFC 0037.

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

from rapid7_reference import GOLDEN, ROOT, VALID, block_codes, build_body, goldens, read_remote, same_query, update_events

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
        self.assertEqual(build_body(minimal)["priority_level"], "INFO")
        minimal["configurations"]["rapid7"]["action"] = "investigation"
        self.assertIn("rapid7_priority", block_codes(minimal))
        minimal["configurations"]["rapid7"]["priority"] = "low"
        self.assertEqual(block_codes(minimal), [])
        self.assertEqual(build_body(minimal)["priority_level"], "LOW")

    def test_disablement_sends_off_and_no_priority(self) -> None:
        complete = yaml.safe_load(_read(VALID / "rule-rapid7-complete-1.0.yaml"))
        body = build_body(complete, "DISABLEMENT")
        self.assertEqual(body["rule_action"], "OFF")
        self.assertNotIn("priority_level", body)


class ReadTests(unittest.TestCase):
    def test_a_read_is_a_rule_resource(self) -> None:
        remote = json.loads(_read(GOLDEN / "rule-rapid7-complete-1.0.remote.json"))
        self.assertIn("rule", remote)
        self.assertNotIn("match_value", remote["rule"])
        self.assertEqual(read_remote(remote)["techniques"], ["T1110"])

    def test_a_query_stored_in_another_form_is_not_sent_again(self) -> None:
        complete = yaml.safe_load(_read(VALID / "rule-rapid7-complete-1.0.yaml"))
        remote = json.loads(_read(GOLDEN / "rule-rapid7-complete-1.0.remote.json"))
        fields = [e["field"] for e in update_events(build_body(complete), remote)]
        self.assertNotIn("match_value", fields)
        self.assertTrue(same_query("from(event_type = x) where(a = 1)", 'from(event_type="x")where(a = 1)'))
        self.assertFalse(same_query("from(event_type = x) where(a = 1)", "from(event_type = x) where(a = 2)"))

    def test_a_field_the_block_no_longer_sets_is_cleared(self) -> None:
        complete = yaml.safe_load(_read(VALID / "rule-rapid7-complete-1.0.yaml"))
        del complete["configurations"]["rapid7"]["threshold"]
        del complete["configurations"]["rapid7"]["recommendation"]
        remote = json.loads(_read(GOLDEN / "rule-rapid7-complete-1.0.remote.json"))
        sets = {e["field"]: e["new_value"] for e in update_events(build_body(complete), remote) if e["type"] == "SET"}
        self.assertEqual(sets["recommendation"], "")
        self.assertIsNone(sets["threshold"])

    def test_a_condition_that_is_not_leql_is_unreadable(self) -> None:
        remote = json.loads(_read(GOLDEN / "rule-rapid7-complete-1.0.remote.json"))
        remote["rule"]["condition"] = {"type": "COMPOSITE", "legs": [], "timespan": "5m"}
        with self.assertRaises(ValueError):
            read_remote(remote)

    def test_applying_the_events_to_the_read_gives_the_compiled_body(self) -> None:
        complete = yaml.safe_load(_read(VALID / "rule-rapid7-complete-1.0.yaml"))
        remote = json.loads(_read(GOLDEN / "rule-rapid7-complete-1.0.remote.json"))
        body = build_body(complete)
        state = read_remote(remote)
        for event in update_events(body, remote):
            if event["type"] == "SET":
                state[event["field"]] = event["new_value"]
            elif event["type"] == "REMOVE":
                state["techniques"].remove(event["old_value"])
            else:
                state["techniques"].append(event["new_value"])
        for field in ("name", "description", "rule_action", "priority_level", "recommendation", "threshold"):
            self.assertEqual(state[field], body.get(field), field)
        self.assertTrue(same_query(state["match_value"], body["match_value"]))
        parents = {t.split(".", 1)[0] for t in body["techniques"]}
        self.assertTrue(set(body["techniques"]) <= set(state["techniques"]))
        self.assertTrue(set(state["techniques"]) - set(body["techniques"]) <= parents)
        state_resource = {"rule": {**remote["rule"], "name": state["name"], "description": state["description"],
                                   "rule_action": state["rule_action"], "priority_level": state["priority_level"],
                                   "recommendation": state["recommendation"], "threshold": state["threshold"],
                                   "techniques": [{"code": t, "name": t, "sub_techniques": []} for t in state["techniques"]]}}
        self.assertEqual(update_events(body, state_resource), [])


class BlockTests(unittest.TestCase):
    def test_the_valid_fixtures_pass(self) -> None:
        for path in sorted(VALID.glob("rule-rapid7-*.yaml")):
            with self.subTest(fixture=path.name):
                self.assertEqual(block_codes(yaml.safe_load(_read(path))), [])

    def test_each_invalid_fixture_fails_with_the_code_its_first_line_names(self) -> None:
        paths = sorted(INVALID.glob("*.yaml"))
        self.assertGreaterEqual(len(paths), 9)
        for path in paths:
            text = _read(path)
            code = re.match(r"^# ([a-z0-9_]+):", text)
            with self.subTest(fixture=path.name):
                self.assertIsNotNone(code)
                assert code is not None
                self.assertIn(code.group(1), block_codes(yaml.safe_load(text)))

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
    def test_the_specs_have_the_sections_in_order_and_are_normative_at_beta(self) -> None:
        for path in (SPEC, LANGUAGE):
            text = _read(path)
            self.assertIn("status: normative", text.split("---", 2)[1], path.name)
            self.assertIn('version: "1.0"', text.split("---", 2)[1], path.name)
            self.assertIn("**Maturity: beta.**", text, path.name)
            self.assertIn("### Verification", text, path.name)
            self.assertEqual(re.findall(r"^## (.+)$", text, flags=re.M), SECTIONS, path.name)

    def test_every_unverified_statement_is_in_the_list(self) -> None:
        text = _read(SPEC)
        listed = text.split("### Not verified on a tenant", 1)[1].split("\n## ", 1)[0]
        items = re.findall(r"^\d+\. ", listed, flags=re.M)
        marks = text.split("### Not verified on a tenant", 1)[0].count("**(unverified)**")
        self.assertGreaterEqual(len(items), 1)
        self.assertGreaterEqual(marks, len(items))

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
    def test_the_rfc_is_an_accepted_platform_rfc(self) -> None:
        text = _read(RFC)
        self.assertIn("- **Type:** platform", text)
        self.assertIn("- **Status:** accepted", text)
        self.assertIn("- **Accepted:** 2026-12-25", text)
        self.assertIn("## Revisions before acceptance", text)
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
