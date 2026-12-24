#!/usr/bin/env python3
"""Consistency tests for the draft specs/platforms/wiz-1.0.md, RFC 0038, and their fixtures.

The request bodies under fixtures/platforms/wiz/ are derived from their rule fixtures and the fixture
tenant by scripts/wiz_platform.py, by the spec's rules. The RFC shows the blocks and two of the
requests; these tests keep all of them equal, and hold every constraint code to a failing fixture.
None of it has been sent to a Wiz tenant (RFC 0038, test plan).
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

import yaml

import wiz_platform as wiz

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "platforms" / "wiz-1.0.md"
RFC = ROOT / "rfcs" / "0038-wiz-defend-platform.md"
GOLDEN = wiz.GOLDEN
INVALID = GOLDEN / "invalid"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
# Codes only a tenant's answers or the generated catalogue can raise: no static fixture shows them.
DEPLOY_CODES = {
    "wiz_rule_adopted", "wiz_rule_duplicated", "wiz_rule_lookup_failed", "wiz_rule_recreated",
    "wiz_create_unconfirmed", "wiz_request_failed", "wiz_tenant_unauthorized", "wiz_rule_builtin",
}


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _rules() -> dict[str, dict[str, Any]]:
    return {path.name: yaml.safe_load(_text(path)) for path in sorted(GOLDEN.glob("rule-*.yaml"))}


def _tenant() -> dict[str, Any]:
    return tomllib.loads(_text(GOLDEN / "tenant.toml"))["tenants"][0]


def _section(text: str, words: str) -> str:
    for match in re.finditer(r"^(#{2,4}) (.+)$", text, flags=re.MULTILINE):
        if words in match.group(2).lower():
            rest = text[match.end():]
            stop = re.search(rf"^#{{1,{len(match.group(1))}}} ", rest, flags=re.MULTILINE)
            return rest[: stop.start()] if stop else rest
    return ""


def _blocks(text: str, lang: str) -> list[str]:
    return re.findall(rf"```{lang}\n(.*?)```", text, flags=re.S)


class WizSpecTests(unittest.TestCase):
    def test_spec_is_a_draft_with_the_house_sections(self) -> None:
        text = _text(SPEC)
        self.assertRegex(text, r"(?m)^status: draft$")
        self.assertRegex(text, r"(?m)^schema_id: platform::wiz::1\.0$")
        self.assertEqual(re.findall(r"^## (.+)$", text, flags=re.M), SECTIONS)

    def test_rfc_is_a_draft_platform_rfc(self) -> None:
        text = _text(RFC)
        self.assertIn("- **Type:** platform", text)
        self.assertIn("- **Status:** draft", text)
        self.assertIn("`specs/platforms/wiz-1.0.md`", text)
        self.assertIn("[0038](0038-wiz-defend-platform.md)", _text(ROOT / "rfcs" / "README.md"))
        self.assertIn("specs/platforms/wiz-1.0.md", _text(ROOT / "SPECS.md"))

    def test_the_spec_has_pull_request_staging(self) -> None:
        staging = _section(_text(SPEC), "pull-request staging").lower()
        for words in ("marker", "inflight id record", "retire-staging", "opentide_uuid"):
            self.assertIn(words, staging)


class WizFixtureTests(unittest.TestCase):
    def test_rfc_blocks_equal_the_fixtures(self) -> None:
        text, rules = _text(RFC), _rules()
        for heading, name in (("complete block", "rule-wiz-event-1.0.yaml"), ("minimal block", "rule-wiz-minimal-1.0.yaml"), ("runtime block", "rule-wiz-runtime-1.0.yaml")):
            with self.subTest(heading):
                shown = [yaml.safe_load(block) for block in _blocks(_section(text, heading), "yaml")]
                self.assertIn({"configurations": rules[name]["configurations"]}, shown)

    def test_valid_fixtures_raise_nothing(self) -> None:
        for name, rule in _rules().items():
            with self.subTest(name):
                self.assertEqual(wiz.problems(rule), [])

    def test_goldens_are_what_the_spec_derives(self) -> None:
        expected = wiz.goldens(_rules(), _tenant())
        found = {path.name for path in GOLDEN.glob("*.api.json")}
        self.assertEqual(found, set(expected))
        for name, request in expected.items():
            with self.subTest(name):
                self.assertEqual(json.loads(_text(GOLDEN / name)), request)

    def test_rfc_shows_the_goldens_verbatim(self) -> None:
        shown = [json.loads(block) for block in _blocks(_text(RFC), "json")]
        for name in ("rule-wiz-event-1.0.create.api.json", "rule-wiz-runtime-1.0.create.api.json"):
            with self.subTest(name):
                self.assertIn(json.loads(_text(GOLDEN / name)), shown)

    def test_marker_is_on_every_write_and_the_lookup(self) -> None:
        uuid = _rules()["rule-wiz-event-1.0.yaml"]["metadata"]["uuid"]
        marker = {"key": wiz.MARKER, "value": uuid}
        for name in ("create", "preview", "update"):
            with self.subTest(name):
                body = json.loads(_text(GOLDEN / f"rule-wiz-event-1.0.{name}.api.json"))["body"]["variables"]["input"]
                tags = (body.get("patch") or body)["tags"]
                self.assertEqual(tags[0], marker)
        lookup = json.loads(_text(GOLDEN / "rule-wiz-event-1.0.lookup.api.json"))["body"]["variables"]
        self.assertEqual(lookup["filterBy"], {"tags": {"equals": [marker]}})

    def test_a_preview_raises_no_issue(self) -> None:
        body = json.loads(_text(GOLDEN / "rule-wiz-event-1.0.preview.api.json"))["body"]["variables"]["input"]
        self.assertFalse(body["generateIssues"])
        self.assertIn({"key": "opentide_strategy", "value": "preview"}, body["tags"])


class WizInvalidTests(unittest.TestCase):
    def test_each_invalid_fixture_raises_its_code_at_its_path(self) -> None:
        for path in sorted(INVALID.glob("*.yaml")):
            with self.subTest(path.name):
                first = _text(path).splitlines()[0]
                match = re.fullmatch(r"# (wiz_[a-z_]+): (\S+)", first)
                self.assertIsNotNone(match, first)
                assert match
                self.assertEqual(wiz.problems(yaml.safe_load(_text(path))), [(match.group(1), match.group(2))])

    def test_every_constraint_has_a_fixture_and_a_row(self) -> None:
        spec = re.findall(r"^\| `(wiz_[a-z_]+)` \|", _section(_text(SPEC), "constraints"), flags=re.M)
        fixtures = {re.match(r"# (wiz_[a-z_]+):", _text(path)).group(1) for path in INVALID.glob("*.yaml")}  # type: ignore[union-attr]
        self.assertEqual(sorted(set(spec)), sorted(fixtures))
        rfc = set(re.findall(r"`(wiz_[a-z_]+)`", _section(_text(RFC), "validation")))
        self.assertEqual(sorted(fixtures - rfc), [])
        self.assertEqual(sorted(DEPLOY_CODES - rfc), [])


if __name__ == "__main__":
    unittest.main()
