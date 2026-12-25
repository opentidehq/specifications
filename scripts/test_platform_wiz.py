#!/usr/bin/env python3
"""Consistency tests for specs/platforms/wiz-1.0.md (beta), RFC 0038, and their fixtures.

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
SECTIONS = ["Summary", "Requirements", "Definition", "Verification", "Relationships", "Defaults & overrides", "Examples", "History"]
# Codes only a tenant's answers or the generated catalogue can raise: no static fixture shows them.
DEPLOY_CODES = {
    "wiz_rule_adopted", "wiz_rule_duplicated", "wiz_rule_lookup_failed", "wiz_rule_recreated",
    "wiz_create_unconfirmed", "wiz_request_failed", "wiz_tenant_unauthorized", "wiz_rule_builtin",
    "wiz_field_not_clearable", "wiz_filter_value_open",
}
# The fields Wiz's provider (1.28.19776) fills in each input, read from its code: nothing else is sent.
PROVIDER_CREATE = {
    "name", "description", "severity", "enabled", "generateFindings", "generateIssues", "securitySubCategories",
    "projectId", "cloudProviders", "cloudEventRuleParams", "workloadRuntimeRuleParams", "fileIntegrityMonitoringRuleParams",
}
PROVIDER_PATCH = (PROVIDER_CREATE - {"projectId", "securitySubCategories"}) | {"securitySubCategory", "targetEventNames", "opaMatcher", "filters"}
PROVIDER_PARAMS = {"cloudProviders", "targetEventNames", "opaMatcher", "filters"}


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
    def test_spec_is_normative_with_the_house_sections(self) -> None:
        text = _text(SPEC)
        self.assertRegex(text, r"(?m)^status: normative$")
        self.assertRegex(text, r"(?m)^schema_id: platform::wiz::1\.0$")
        self.assertEqual(re.findall(r"^## (.+)$", text, flags=re.M), SECTIONS)

    def test_rfc_is_an_accepted_platform_rfc(self) -> None:
        text = _text(RFC)
        self.assertIn("- **Type:** platform", text)
        self.assertIn("- **Status:** accepted", text)
        self.assertIn("`specs/platforms/wiz-1.0.md`", text)
        self.assertIn("[0038](0038-wiz-defend-platform.md)", _text(ROOT / "rfcs" / "README.md"))
        self.assertIn("specs/platforms/wiz-1.0.md", _text(ROOT / "SPECS.md"))

    def test_the_spec_has_pull_request_staging(self) -> None:
        staging = _section(_text(SPEC), "pull-request staging").lower()
        for words in ("marker", "inflight id record", "retire-staging", "opentide: <uuid>"):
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

    def test_marker_is_on_every_write(self) -> None:
        uuid = _rules()["rule-wiz-event-1.0.yaml"]["metadata"]["uuid"]
        for name in ("create", "preview", "update"):
            with self.subTest(name):
                body = json.loads(_text(GOLDEN / f"rule-wiz-event-1.0.{name}.api.json"))["body"]["variables"]["input"]
                self.assertTrue(wiz.has_marker((body.get("patch") or body)["description"], f"opentide: {uuid}"))
        lookup = json.loads(_text(GOLDEN / "rule-wiz-event-1.0.lookup.api.json"))["body"]
        self.assertNotIn("filterBy", lookup["variables"])
        for field in ("builtin", "deletedAt", "description", "hasNextPage", "endCursor"):
            self.assertIn(field, lookup["query"])

    def test_a_preview_raises_no_issue(self) -> None:
        body = json.loads(_text(GOLDEN / "rule-wiz-event-1.0.preview.api.json"))["body"]["variables"]["input"]
        self.assertFalse(body["generateIssues"])

    def test_requests_have_only_the_providers_fields(self) -> None:
        for path in sorted(GOLDEN.glob("*.api.json")):
            body = json.loads(_text(path))["body"]
            given = body["variables"].get("input") or {}
            with self.subTest(path.name):
                self.assertIn(body["operationName"], ("createCloudEventRule", "updateCloudEventRule", "deleteCloudEventRule", "CloudEventRule", "CloudEventRulesTable"))
                fields = set(given["patch"]) if "patch" in given else set(given) - {"id"}
                self.assertLessEqual(fields, PROVIDER_PATCH if "patch" in given else PROVIDER_CREATE | {"id"})
                params = (given.get("patch") or given).get("cloudEventRuleParams")
                if params is not None:
                    self.assertLessEqual(set(params), PROVIDER_PARAMS)
                for never in ("tags", "origin", "origins", "releaseStage"):
                    self.assertNotIn(never, json.dumps(given.get("patch") or given).replace('"origin": {', ""))


class WizDecisionTests(unittest.TestCase):
    """The reference functions the Verification section proves (V1 to V3, V4 is the fixtures' check)."""

    UUID = "opentide: 00000000-0000-4000-8003-000000000380"

    def _page(self, nodes: list[dict[str, Any]], more: bool) -> dict[str, Any]:
        return {"nodes": nodes, "pageInfo": {"hasNextPage": more, "endCursor": "c"}}

    def _node(self, i: str, text: str | None = None, builtin: bool = False, deleted: bool = False) -> dict[str, Any]:
        return {"id": i, "builtin": builtin, "deletedAt": "2026-12-01T00:00:00Z" if deleted else None, "description": text}

    def test_has_marker_is_the_last_line_only(self) -> None:
        for text, want in (
            (f"text\n\n{self.UUID}", True), (f"text\n\n{self.UUID}  \n\n", True), (self.UUID, True),
            (f"{self.UUID}\nmore", False), (f"text {self.UUID}", False), (self.UUID.upper(), False),
            (self.UUID + "0", False), ("", False), (None, False),
        ):
            with self.subTest(text):
                self.assertEqual(wiz.has_marker(text, self.UUID), want)

    def test_decide(self) -> None:
        mine, other = self._node("a", f"x\n\n{self.UUID}"), self._node("b", "x")
        cases = (
            ([self._page([other], False)], ("create", [])),
            ([self._page([other], True), self._page([mine], False)], ("adopt", ["a"])),
            ([self._page([mine, self._node("c", self.UUID)], False)], ("duplicate", ["a", "c"])),
            ([self._page([mine], True)], ("failed", [])),
            ([self._page([other], False), self._page([mine], False)], ("failed", [])),
            ([self._page([mine], True), self._page([mine], False)], ("failed", [])),
            ([], ("failed", [])),
            ([self._page([self._node("a", self.UUID, builtin=True)], False)], ("create", [])),
            ([self._page([self._node("a", self.UUID, deleted=True)], False)], ("create", [])),
        )
        for pages, want in cases:
            with self.subTest(want):
                self.assertEqual(wiz.decide(pages, self.UUID), want)

    def test_exclude_guards_an_absent_address(self) -> None:
        out = wiz.exclude({"actor": {"MFA": {"equals": False}}}, [[["10.0.0.0/8"]]])
        self.assertEqual(out["and"][1], {"or": [{"actor": {"IP": {"isSet": False}}}, {"actor": {"IPCIDR": {"isNotInRange": ["10.0.0.0/8"]}}}]})
        self.assertEqual(wiz.filter_problems(out), [])

    def test_exclude_conditions_and_no_entry(self) -> None:
        mfa = {"actor": {"MFA": {"equals": False}}}
        self.assertIs(wiz.exclude(mfa, []), mfa)
        self.assertIsNone(wiz.exclude(None, []))
        out = wiz.exclude(None, [[["10.0.0.0/8"], ["10.1.0.0/16"]]])
        self.assertEqual(out, {"and": [{"or": [{"actor": {"IP": {"isSet": False}}}, {"actor": {"IPCIDR": {"isNotInRange": ["10.0.0.0/8"]}}}, {"actor": {"IPCIDR": {"isNotInRange": ["10.1.0.0/16"]}}}]}]})
        self.assertEqual(wiz.filter_problems(out), [])

    def test_filter_corrections_of_1_1(self) -> None:
        self.assertEqual(wiz.filter_problems({"actor.MFA": {"equals": False}}), [("wiz_filter_key", ".actor.MFA")])
        nested = {"or": [{"and": [{"actor": {"MFA": {"equals": False}}}]}]}
        self.assertEqual(wiz.filter_problems(nested), [])
        self.assertEqual(wiz.filter_problems({"actor": {"and": [{"MFA": {"equals": False}}]}}), [("wiz_filter_key", ".actor.and")])
        deep: dict = {"actor": {"MFA": {"equals": False}}}
        for _ in range(130):
            deep = {"and": [deep]}
        self.assertEqual(wiz.filter_problems(deep), [("wiz_filter", ".")])
        for bad in ("2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z", "2026-01-01T24:00:00Z", "２026-01-01T00:00:00Z", "2026-01-01t00:00:00z"):
            self.assertFalse(wiz.is_rfc3339(bad), bad)
        for good in ("2024-02-29T23:59:60Z", "2026-01-01T00:00:00.5+08:00"):
            self.assertTrue(wiz.is_rfc3339(good), good)
        self.assertTrue(wiz.has_marker("x\n\nopentide: u\x1c", "opentide: u\x1c"))
        self.assertTrue(wiz.has_marker("x\n\nopentide: u\u3000\n", "opentide: u"))

    def test_catalogue_records_its_provider(self) -> None:
        self.assertEqual(wiz.CATALOGUE["provider"], "wizsec/wiz 1.28.19776")
        self.assertEqual(len(wiz.CATALOGUE["keys"]), 373)
        self.assertEqual(len(wiz.CATALOGUE["enums"]["CloudEventOrigin"]), 79)
        self.assertIn("AzureDevOps", wiz.CATALOGUE["enums"]["CloudProvider"])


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
