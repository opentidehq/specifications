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
                self.assertEqual(wiz.warnings(rule), [])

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


def _event(filters: dict[str, Any]) -> dict[str, Any]:
    return {"configurations": {"wiz": {"status": "PRODUCTION", "cloud_providers": ["AWS"], "events": ["X"], "filters": filters}}}


def _codes(filters: dict[str, Any], code: str) -> list[str]:
    """The paths under `filters` a warning is given at; the filter must have no error."""
    rule = _event(filters)
    assert wiz.problems(rule) == [], wiz.problems(rule)
    return [path.removeprefix("configurations.wiz.filters").lstrip(".") for c, path in wiz.warnings(rule) if c == code]


class WizPathTests(unittest.TestCase):
    def test_plain(self) -> None:
        for path in ("$", "$.responseElements.ConsoleLogin", "$['a.b']", '$["a b"]', "$.a[0]", "$[10].b", "$._x1", "$.é", r"$['a\'b']", r'$["a\"b"]', r"$['\u00e9\uD83D\uDE00\/']", "$['a\x7f']", "$['[']"):
            with self.subTest(path):
                self.assertEqual(wiz.read_path(path), ("plain", None))

    def test_broken(self) -> None:
        for path, at in (
            ("", 0), ("  ", 0), ("\t", 0), ("$.", 1), ("$..", 2), ("a.", 1), ("$[", 1), ("$.a]", 3), ("$[]", 1), ("$['x", 1),
            ('$["x]', 1), ("$.a[0", 3), ("$[[0]", 1), ("$.a\n", 3), ("$\x00.a", 1), ("$.a[?(@.b)]]", 11), ("]$[", 0),
            ("$[]", 1), ("$.a[]", 3), ("$[?(@.a)].b.", 11), ("$[?(@.a)][]", 9), ("$[?(@.a == ']')", 1),
        ):
            with self.subTest(path):
                self.assertEqual(wiz.read_path(path), ("broken", at))

    def test_unusual(self) -> None:
        for path, at in (
            ("a.b", 0), ("$.*", 2), ("$..a", 1), ("$[?(@.a)]", 2), ("$.a-b", 3), (" $.a", 0), ("$.a ", 3), ("$. a", 2), ("$[*]", 2),
            ("$[-1]", 2), ("$[01]", 2), ("$[0:2]", 2), ("$['a','b']", 5), (r"$['\x41']", 3), (r"""$['\"']""", 3), ("$['\uD800']", 3),
            (r"$['\uD800']", 3), ("$.a.length()", 10), ("$.1", 2), ("$a", 1), ("$['a\tb']", 4), ("$[?(@.n=='a]')]", 2),
            ("$[?(@.a == [])]", 2), ("$[?(@.a\n)]", 2), ("$[[]]", 2), ("$.a'", 3), ('$.a"b', 3),
        ):
            with self.subTest(path):
                self.assertEqual(wiz.read_path(path), ("unusual", at))

    def test_first_name(self) -> None:
        for path, name in (
            ("$.a.b", "a"), ("$['a.b'].c", "a.b"), (r"$['a\'b']", None), (r"""$['a"b']""", 'a"b'), (r'$["a\"b"]', None),
            (r"$['a\\']", None), (r"""$['a\\"b']""", None), (r"$['a\u0062']", None), ("$.a[*]", "a"), ("$", None), ("$[0]", None), ("$..a", None), ("$.a-b", None), ("a.b", None),
        ):
            with self.subTest(path):
                self.assertEqual(wiz.first_name(path), name)

    def test_the_findings_are_at_the_path(self) -> None:
        leaf = {"origin": {"equals": ["AWS_CLOUDTRAIL"]}, "rawAuditLogRecordPath": {"path": "$.resources[*].ARN", "isSet": True}}
        self.assertEqual(_codes(leaf, "wiz_filter_path_unusual"), ["rawAuditLogRecordPath.path"])
        leaf["rawAuditLogRecordPath"]["path"] = "$."
        self.assertEqual(wiz.problems(_event(leaf)), [("wiz_filter_path", "configurations.wiz.filters.rawAuditLogRecordPath.path")])


class WizRegexTests(unittest.TestCase):
    def _check(self, cls: str, cases: tuple[Any, ...]) -> None:
        for pattern, at in cases:
            with self.subTest(pattern):
                self.assertEqual(wiz.read_regex(pattern), (cls, at))

    def test_plain(self) -> None:
        patterns = (
            "(?i)abc", "[]a]", "[^]a]", "[[:alpha:]]", "[[:^digit:]x]", r"\Q(\E", r"\Q(", "(?#(x)", "a|b", r"a\|*b", r"\*+", "a+?", "a{2}",
            r"[\]]", r"[\1]", "(?:a)", "(?<n>a)", "(?P<n>a)", "[(]", "(?-x)a", "(*UTF8)a", r"[\Q]\E]", "a]", "}",
            "[]", "[^]", "a[]b", "[]a", "[[:alpha:]",
        )
        self._check("plain", tuple((p, None) for p in patterns))

    def test_broken(self) -> None:
        self._check("broken", (
            ("(a", 0), ("a)", 1), ("[a", 0), ("a\\", 1), ("*a", 0), ("+", 0), ("?a", 0), ("a|*b", 2), ("(a|+)", 3), (r"[a\]", 0), (r"[^\]", 0), ("[", 0),
            ("(?#x", 0), (r"(\Q)\E", 0), ("((a)", 0), ("(?-x)(", 5), ("x([", 1),
        ))

    def test_unusual(self) -> None:
        self._check("unusual", (
            ("", 0), ("(?=a)", 0), ("x(?!a)", 1), ("(?<=a)", 0), ("(?<!a)", 0), (r"(a)\1", 3), (r"(?<n>a)\k<n>", 7), ("(?>a)", 0),
            ("a*+", 1), ("a++", 1), ("a?+", 1), ("(?x)a # (", 8), ("(?ix) )", 6),
        ))

    def test_filters_and_runtime_conditions(self) -> None:
        self.assertEqual(_codes({"actor": {"name": {"matchesRegex": ["ok", "(?=a)"]}}}, "wiz_filter_regex_unusual"), ["actor.name.matchesRegex.1"])
        rule = yaml.safe_load(_text(GOLDEN / "rule-wiz-runtime-1.0.yaml"))
        runtime = rule["configurations"]["wiz"]["runtime"]
        runtime["exec"] = [{"process_command_lines": [{"operator": "REGEXP", "value": "(a"}, {"operator": "NOT_REGEXP", "value": "a*+"}, {"operator": "CONTAINS", "value": "("}]}]
        base = "configurations.wiz.runtime.exec.0.process_command_lines"
        self.assertEqual(wiz.problems(rule), [("wiz_filter_regex", f"{base}.0.value")])
        self.assertEqual(wiz.warnings(rule), [("wiz_filter_regex_unusual", f"{base}.1.value")])


class WizOriginTests(unittest.TestCase):
    AWS = {"equals": ["AWS_CLOUDTRAIL"]}

    def _leaf(self, path: str) -> dict[str, Any]:
        return {"rawAuditLogRecordPath": {"path": path, "isSet": True}}

    def _given(self, filters: dict[str, Any]) -> bool:
        return bool(_codes(filters, "wiz_filter_path_origin"))

    def test_path_origin(self) -> None:
        here, other = self._leaf("$.userIdentity.type"), self._leaf("$.protoPayload")
        gcp, azure = {"equals": ["GCP_AUDIT_LOGS"]}, {"equals": ["AZURE_ACTIVITY_LOGS"]}
        for name, filters, want in (
            ("same group", {"origin": self.AWS, **here}, False),
            ("no origin", here, True),
            ("only notEquals", {"origin": {"notEquals": ["AWS_CLOUDTRAIL"]}, **here}, True),
            ("not a field", {"origin": self.AWS, **other}, True),
            ("above", {"origin": self.AWS, "or": [other, here]}, True),
            ("and list", {"and": [{"origin": self.AWS}, here]}, False),
            ("nested and list", {"and": [{"and": [{"origin": self.AWS}]}], "or": [here]}, False),
            ("or sibling", {"or": [{"origin": self.AWS}, here]}, True),
            ("origin in every or branch only", {"and": [{"or": [{"origin": self.AWS}]}, here]}, True),
            ("a field of one of two", {"origin": {"equals": ["AWS_CLOUDTRAIL", "GCP_AUDIT_LOGS"]}, **other}, False),
            ("a field of neither", {"origin": {"equals": ["AWS_CLOUDTRAIL", "GCP_AUDIT_LOGS"]}, **self._leaf("$.nope")}, True),
            ("an unpublished shape", {"origin": azure, **self._leaf("$.nope")}, False),
            ("one unpublished", {"origin": {"equals": ["AZURE_ACTIVITY_LOGS", "GCP_AUDIT_LOGS"]}, **self._leaf("$.nope")}, False),
            ("both equals allow", {"origin": {"equals": ["AWS_CLOUDTRAIL", "GCP_AUDIT_LOGS"]}, "and": [{"origin": gcp}], **here}, True),
            ("no first name", {"origin": self.AWS, **self._leaf("$..x")}, False),
        ):
            with self.subTest(name):
                self.assertEqual(self._given(filters), want)


class WizNeverMatchesTests(unittest.TestCase):
    def _paths(self, filters: dict[str, Any]) -> list[str]:
        return _codes(filters, "wiz_filter_never_matches")

    def test_one_leaf(self) -> None:
        for node in (
            {"isSet": False, "equals": ["a"]}, {"isSet": False, "startsWith": ["a"]}, {"isSet": False, "containsAll": ["a"]},
            {"isSet": False, "endsWith": ["a"]}, {"isSet": False, "contains": ["a"]},
            {"equals": ["a"], "notEquals": ["a", "b"]}, {"equals": ["ab"], "doesNotStartWith": ["a"]},
            {"equals": ["ab"], "doesNotEndWith": ["b"]}, {"equals": ["ab", "cb"], "doesNotContain": ["b"]},
            {"equals": ["ab"], "startsWith": ["b"]}, {"equals": ["ab"], "endsWith": ["a"]}, {"equals": ["ab"], "contains": ["x"]},
            {"equals": ["ab"], "containsAll": ["a", "x"]}, {"startsWith": ["ab", "ac"], "doesNotStartWith": ["a"]},
            {"endsWith": ["ab"], "doesNotEndWith": ["b"]}, {"contains": ["abc"], "doesNotContain": ["b"]},
        ):
            with self.subTest(node):
                self.assertEqual(self._paths({"actor": {"name": node}}), ["actor.name"])

    def test_near_misses(self) -> None:
        for node in (
            {"isSet": False, "notEquals": ["a"]}, {"isSet": False, "doesNotContain": ["a"]}, {"isSet": True, "equals": ["a"]},
            {"isSet": False, "equals": [""]}, {"isSet": False, "equals": ["a", ""]}, {"isSet": False, "matchesRegex": ["a"]},
            {"equals": ["Admin"], "notEquals": ["admin"]}, {"equals": ["a", "b"], "notEquals": ["a"]},
            {"equals": ["Ab"], "doesNotStartWith": ["a"]}, {"equals": ["AB"], "startsWith": ["a"]},
            {"equals": ["é"], "startsWith": ["É"]}, {"equals": ["a"], "contains": ["é"]}, {"equals": ["ab"], "containsAll": ["b", "a"]},
            {"startsWith": ["ab", "c"], "doesNotStartWith": ["a"]}, {"startsWith": ["Ab"], "doesNotStartWith": ["a"]},
            {"startsWith": ["a"], "doesNotStartWith": ["ab"]}, {"startsWith": ["a"], "endsWith": ["b"]},
        ):
            with self.subTest(node):
                self.assertEqual(self._paths({"actor": {"name": node}}), [])

    def test_bounds(self) -> None:
        key = "actor.IPMetaAutonomousSystemNumber"
        for ops, want in (
            ({"greaterThan": 6, "lessThan": 5}, True), ({"greaterThan": 5, "lessThan": 5}, False), ({"greaterThan": 4, "lessThan": 5}, False),
            ({"equals": [1], "notEquals": [1]}, True), ({"isSet": False, "greaterThan": 1}, False), ({"isSet": False, "lessThan": 1}, False),
        ):
            with self.subTest(ops):
                self.assertEqual(self._paths({"actor": {key.split(".")[1]: ops}}), [key] if want else [])
        for ops, want in (
            ({"after": "2026-01-02T00:00:00Z", "before": "2026-01-01T00:00:00Z"}, True),
            ({"after": "2026-01-01T00:00:00.5Z", "before": "2026-01-01T00:00:00Z"}, True),
            ({"after": "2026-01-01T01:00:00+01:00", "before": "2026-01-01T00:00:00Z"}, False),
            ({"after": "2026-01-01T00:00:00Z", "before": "2026-01-02T00:00:00Z"}, False),
        ):
            with self.subTest(ops):
                self.assertEqual(self._paths({"timestamp": ops}), ["timestamp"] if want else [])

    def test_a_raw_record_path_only_for_is_set(self) -> None:
        for path, ops, want in (
            ("$.a", {"isSet": False, "equals": ["x"]}, True), ("$.a", {"isSet": False, "equals": [""]}, False),
            ("$.a", {"equals": ["x"], "notEquals": ["x"]}, False), ("$.a", {"greaterThan": 6, "lessThan": 5}, False),
            ("$.a[*]", {"isSet": False, "equals": ["x"]}, False),
        ):
            with self.subTest(path=path, ops=ops):
                leaf = {"origin": {"equals": ["AWS_CLOUDTRAIL"]}, "rawAuditLogRecordPath": {"path": path, **ops}}
                self.assertEqual(self._paths(leaf), ["rawAuditLogRecordPath"] if want else [])

    def test_a_field_with_several_values(self) -> None:
        for filters in (
            {"imageName": {"isSet": False, "equals": ["a"]}},
            {"imageName": {"equals": ["a"], "notEquals": ["a"]}},
            {"and": [{"imageName": {"equals": ["a"]}}, {"imageName": {"equals": ["b"]}}]},
            {"and": [{"resource": {"applicationService": {"equals": ["a"]}}}, {"resource": {"applicationService": {"equals": ["b"]}}}]},
            {"everyIpCIDR": {"isInRange": ["10.0.0.0/8"], "isNotInRange": ["10.0.0.0/8"]}},
        ):
            with self.subTest(filters):
                self.assertEqual(self._paths(filters), [])

    def test_ranges(self) -> None:
        for node, want in (
            ({"isInRange": ["10.1.0.0/16", "10.2.3.4/32"], "isNotInRange": ["10.0.0.0/8"]}, True),
            ({"isInRange": ["2001:db8:1::/48"], "isNotInRange": ["2001:db8::/32"]}, True),
            ({"isInRange": ["10.0.0.0/8"], "isNotInRange": ["10.1.0.0/16"]}, False),
            ({"isInRange": ["10.0.0.0/8"], "isNotInRange": ["10.0.0.0/9", "10.128.0.0/9"]}, False),
            ({"isInRange": ["10.1.0.0/16", "192.0.2.0/24"], "isNotInRange": ["10.0.0.0/8"]}, False),
            ({"isInRange": ["office"], "isNotInRange": ["0.0.0.0/0"]}, False),
        ):
            with self.subTest(node):
                self.assertEqual(self._paths({"actor": {"IPCIDR": node}}), ["actor.IPCIDR"] if want else [])

    def test_two_leaves_of_a_key(self) -> None:
        def ip(*nets: str) -> dict[str, Any]:
            return {"actor": {"IPCIDR": {"isInRange": list(nets)}}}

        def name(op: str, value: Any) -> dict[str, Any]:
            return {"actor": {"name": {op: value}}}

        def raw(path: str, op: str, value: Any) -> dict[str, Any]:
            return {"rawAuditLogRecordPath": {"path": path, op: value}}

        for filters, want in (
            ({"and": [ip("10.0.0.0/8"), ip("192.0.2.0/24")]}, [""]),
            ({"and": [ip("10.0.0.0/8", "192.0.2.0/24"), ip("192.0.2.1/32")]}, []),
            ({"and": [name("equals", ["a"]), name("equals", ["b"])]}, [""]),
            ({"and": [name("equals", ["Admin"]), name("equals", ["admin"])]}, []),
            ({"and": [name("equals", ["é"]), name("equals", ["É"])]}, []),
            ({"and": [name("isSet", False), name("equals", ["a"])]}, [""]),
            ({**name("equals", ["a"]), "or": [name("equals", ["b"])]}, ["or.0", "or"]),
            ({**name("equals", ["a"]), "or": [name("equals", ["b"]), name("equals", ["a"])]}, ["or.0"]),
            ({"or": [name("equals", ["a"]), name("equals", ["b"])]}, []),
            ({"and": [raw("$.a", "isSet", False), raw("$.a", "equals", ["y"])]}, [""]),
            ({"and": [raw("$.a", "isSet", False), raw("$.b", "equals", ["y"])]}, []),
            ({"and": [raw("$.a[*]", "isSet", False), raw("$.a[*]", "equals", ["y"])]}, []),
            ({"and": [raw("$.a", "equals", ["x"]), raw("$.a", "equals", ["y"])]}, []),
        ):
            with self.subTest(filters):
                self.assertEqual(self._paths(filters), want)

    def test_only_a_single_valued_key(self) -> None:
        both = {"equals": ["a"], "notEquals": ["a"]}
        ranges = {"isInRange": ["10.0.0.0/8"], "isNotInRange": ["10.0.0.0/8"]}
        for filters in (
            {"everyIp": both}, {"everyIPMetaCountryCode": both}, {"everyIpCIDR": ranges},
            {"networkConnectionSourceResource": {"ip": {"address": ranges}}},
            {"networkConnectionSourceResource": {"cloudAccount": {"id": both}}},
            {"networkConnectionSourceResource": {"technology": {"name": both}}},
            {"resource": {"type": both}},
        ):
            with self.subTest(filters):
                self.assertEqual(self._paths(filters), [])
        self.assertEqual(self._paths({"executionScopeType": {"equals": ["CONTAINER"], "notEquals": ["CONTAINER"]}}), ["executionScopeType"])
        self.assertEqual(self._paths({"cicdScan": {"state": {"equals": ["PENDING"], "notEquals": ["PENDING"]}}}), ["cicdScan.state"])

    def test_is_unset_needs_non_empty_strings(self) -> None:
        def raw(**ops: Any) -> dict[str, Any]:
            return {"rawAuditLogRecordPath": {"path": "$.a", "isSet": False, **ops}}

        for filters in (
            {"actor": {"MFA": {"isSet": False, "equals": False}}},
            raw(equals=[0]), raw(equals=["a", False]), raw(equals=[""]), raw(greaterThan=1, lessThan=2),
            {"actor": {"name": {"isSet": False, "matchesRegex": ["a"]}}},
        ):
            with self.subTest(filters):
                self.assertEqual(self._paths(filters), [])

    def test_origins_that_allow_none_are_not_a_path_origin(self) -> None:
        filters = {
            "origin": {"equals": ["AWS_CLOUDTRAIL"]},
            "and": [{"origin": {"equals": ["GCP_AUDIT_LOGS"]}}],
            "rawAuditLogRecordPath": {"path": "$.nope", "isSet": True},
        }
        self.assertEqual(_codes(filters, "wiz_filter_path_origin"), [])
        self.assertEqual(self._paths(filters), [""])

    def test_every_group_of_an_or(self) -> None:
        dead = {"actor": {"name": {"isSet": False, "equals": ["a"]}}}
        live = {"actor": {"MFA": {"equals": False}}}
        self.assertEqual(self._paths({"or": [dead, dead]}), ["or.0.actor.name", "or.1.actor.name", "or"])
        self.assertEqual(self._paths({"or": [dead, live]}), ["or.0.actor.name"])

    def test_open_enum(self) -> None:
        self.assertIsNone(wiz.CATALOGUE["enums"]["DurationFilterValueUnit"])
        date = next(key for key, shape in wiz.CATALOGUE["keys"].items() if shape[1] in ("CloudEventDateTimeFilter", "CommonDateFilter"))
        node: Any = {"inLast": {"amount": 1, "unit": "x"}}
        for part in reversed(date.split(".")):
            node = {part: node}
        self.assertEqual(_codes(node, "wiz_filter_value_open"), [f"{date}.inLast.unit"])
        review = {"admissionControllerReview": {"enforcementAction": ["x"]}}
        self.assertEqual(_codes(review, "wiz_filter_value_open"), ["admissionControllerReview.enforcementAction.0"])


if __name__ == "__main__":
    unittest.main()
