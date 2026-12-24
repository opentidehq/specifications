"""The Splunk 2.0 contract: the spec, RFC 0030, the fixtures and the request goldens agree.

Run: python3 -m unittest discover -s scripts -p 'test_*.py'
"""

from __future__ import annotations

import copy
import json
import re
import tomllib
import unittest
from pathlib import Path

import yaml

import splunk_saved_search as splunk
from object_fixtures import EXPECTED_INVALID_CODES

ROOT = splunk.ROOT
SPEC = ROOT / "specs" / "platforms" / "splunk-2.0.md"
RFC = ROOT / "rfcs" / "0030-splunk-2.0-saved-searches.md"
INVALID = ROOT / "fixtures" / "invalid"
CASES = splunk.KIT / "invalid"
# Reported by deploy, against a live tenant: no fixture can show them.
DEPLOY_ONLY = {"splunk_identity_conflict", "splunk_rule_lookup_failed"}


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def section(text: str, heading: str) -> str:
    """The text under a heading, up to the next heading of its level or above."""
    start = text.index(f"\n{heading}\n") + 1
    level = len(heading.split(" ", 1)[0])
    end = re.search(rf"^#{{1,{level}}} ", text[start + len(heading) :], re.M)
    return text[start:] if end is None else text[start : start + len(heading) + end.start()]


def fences(text: str, language: str) -> list[str]:
    return re.findall(rf"^```{language}\n(.*?)^```$", text, re.S | re.M)


def rows(text: str) -> list[list[str]]:
    """The cells of each table row of a text, split at unescaped pipes."""
    return [[cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]] for line in text.splitlines() if line.startswith("|")]


def cell(default: str) -> str:
    """A default as the spec's tables write it: `empty` for the empty text."""
    return "" if default == "empty" else default.strip("`")


def codes(errors: list) -> set[str]:
    return {error.code for error in errors}


def expected(path: Path) -> str:
    match = re.match(r"# Expected code: (\w+)", read(path))
    if match is None:
        raise AssertionError(f"{path}: the first line names no expected code")
    return match.group(1)


def case_codes(case: Path) -> set[str]:
    config = tomllib.loads(read(case / "splunk.toml"))
    rules = [yaml.safe_load(read(path)) for path in sorted(case.glob("*.yaml"))]
    found = splunk.validate_config(config) + splunk.validate_routing(rules, config)
    for rule in rules:
        found += splunk.validate_block(rule["configurations"]["splunk"], rule.get("name"), config)
    return codes(found)


class Goldens(unittest.TestCase):
    def test_goldens_are_the_mapping_of_the_fixtures(self) -> None:
        self.assertEqual([path.name for path in splunk.stale_goldens()], [], "run: python3 scripts/splunk_saved_search.py --write")

    def test_no_golden_is_left_over(self) -> None:
        self.assertEqual(set(splunk.KIT.glob("*.api.json")), set(splunk.goldens()))

    def test_an_update_is_the_create_without_the_name(self) -> None:
        for which in splunk.GOLDENS:
            create, update = (json.loads(read(splunk.KIT / f"rule-splunk-2.0-{which}.{call}.api.json")) for call in ("create", "update"))
            create["body"].pop("name")
            self.assertEqual(create["body"], update["body"])

    def test_every_owned_setting_is_sent(self) -> None:
        body = json.loads(read(splunk.KIT / "rule-splunk-2.0-minimal.create.api.json"))["body"]
        for setting, default in splunk.CATALOG["saved_search_defaults"].items():
            self.assertEqual(body[setting], default, setting)

    def test_a_removed_section_is_reset_on_an_enterprise_security_tenant_only(self) -> None:
        rule, config = splunk.load_rule("minimal"), splunk.load_config()
        for tenant in config["tenants"]:
            _, form = splunk.compile_rule(rule, tenant, config)
            sent = {key: value for key, value in form.items() if key.startswith("action.correlationsearch.")}
            wanted = splunk.CATALOG["correlation_search_defaults"] if tenant["setup"].get("enterprise_security") else {}
            self.assertEqual(sent, wanted, tenant["name"])

    def test_the_tenant_changes_no_value_of_the_block(self) -> None:
        rule, config = splunk.load_rule("complete"), splunk.load_config()
        tenant = next(tenant for tenant in config["tenants"] if tenant["name"] == "soc-es")
        knobs = copy.deepcopy(tenant)
        knobs["setup"].update(allow_skew="10%", schedule_offset=2, frequency_scheduling="current", actions_enabled=["risk"], default_actions=["notable"])
        self.assertEqual(splunk.compile_rule(rule, tenant, config), splunk.compile_rule(rule, knobs, config))


def block(**sections: object) -> dict:
    return {"schema": splunk.SCHEMA_2, "enabled": True, "status": "STAGING", "query": "index=main", **sections}


def found(**sections: object) -> set[str]:
    return codes(splunk.validate_block(block(**sections), "A rule", splunk.load_config()))


class SeenLive(unittest.TestCase):
    """What Splunk 9.4.18 and 10.9.0.3 answered, 2026-12-24 (spec 2.5)."""

    def test_cron(self) -> None:
        for cron in ("0 0 * * 7", "*/45 * * * *", "*/60 * * * *", "* */24 * * *", "0  0 * * *", "10-50/20 * * * *", "0 0 29 2 *", "0,30 9-17 * * 1-5"):
            self.assertTrue(splunk.cron_valid(cron), cron)
        for cron in ("@hourly", "0 0 * * SUN", "0 0 1 JAN *", "5-1 * * * *", "0/15 * * * *", "0 0 L * *", "*/90 * * * *", "* */25 * * *", "* * */31 * *", "* * * */12 *", "* * * * */8", "0 0 31 4 *", "0 0 30 2 *"):
            self.assertFalse(splunk.cron_valid(cron), cron)

    def test_a_window_that_ends_before_it_starts(self) -> None:
        for earliest, latest in (("-1h", "-2h"), ("-5m@m", "-5m@m"), ("1700000001", "1700000000"), ("+1h", "now")):
            for prefix in ("", "index_"):
                schedule = {"cron": "0 * * * *", f"{prefix}earliest": earliest, f"{prefix}latest": latest}
                self.assertEqual(found(schedule=schedule), {"splunk_time_invalid"}, (prefix, earliest, latest))
        for earliest, latest in (("-65m@m", "-5m@m"), ("-1h@h", "-30m@m"), ("-1h", ""), ("", "-1h"), ("", ""), ("now", ""), ("+1h", ""), ("@d", "now")):
            self.assertEqual(found(schedule={"cron": "0 * * * *", "earliest": earliest, "latest": latest}), set(), (earliest, latest))

    def test_threshold_and_skew(self) -> None:
        for comparator, threshold, wrong in (("rises by", "50%", False), ("drops by", "5000%", False), ("greater than", 0, False), ("greater than", "50%", True), ("rises by", "50 %", True), ("rises by", -1, True)):
            trigger = {"when": "number of events", "comparator": comparator, "threshold": threshold}
            self.assertEqual(found(trigger=trigger), {"schema_validation"} if wrong else set(), trigger)
        for skew, wrong in (("100%", False), ("5m", False), ("101%", True), ("200%", True)):
            self.assertEqual(found(schedule={"cron": "0 * * * *", "skew": skew}), {"schema_validation"} if wrong else set(), skew)

    def test_what_runs_on_every_run_says_so(self) -> None:
        schedule, actions = {"cron": "0 * * * *"}, {"webhook": {"url": "https://example.com"}}
        self.assertEqual(found(schedule=schedule, actions=actions), {"splunk_trigger_missing"})
        self.assertEqual(found(schedule=schedule, actions=actions, trigger={"when": "always"}), set())
        self.assertEqual(found(schedule=schedule, actions=actions, trigger={"mode": "each_result"}), set())
        self.assertEqual(found(realtime={}, actions=actions), set())
        self.assertEqual(found(actions=actions), set())

    def test_a_throttle_per_result_has_fields(self) -> None:
        for fields, wrong in (({}, True), ({"fields": []}, True), ({"fields": ["*"]}, False)):
            sent = found(trigger={"mode": "each_result", "throttle": {"period": "1h", **fields}})
            self.assertEqual("splunk_throttle_fields_missing" in sent, wrong, fields)

    def test_a_summary_index_is_continuous(self) -> None:
        trigger = {"when": "always"}
        for schedule, params, wrong in (({}, {}, True), ({"continuous": True}, None, False), ({}, {"force_realtime_schedule": True}, False)):
            sent = found(schedule={"cron": "0 * * * *", **schedule}, trigger=trigger, actions={"summary_index": params})
            self.assertEqual(sent, {"splunk_continuous_forced"} if wrong else set())

    def test_a_mail_uses_its_subject(self) -> None:
        rule, config = splunk.load_rule("complete"), splunk.load_config()
        _, form = splunk.compile_rule(rule, config["tenants"][0], config)
        self.assertEqual(form["action.email.useNSSubject"], "1")
        self.assertEqual(found(actions={"email": {"to": "a@example.com", "useNSSubject": False}}), {"splunk_action_param_unknown"})

    def test_a_finding_has_one_entity(self) -> None:
        entity = {"risk_object_field": "dest", "risk_object_type": "system", "risk_score": 0}
        for entities, wrong in (([entity], False), ([], True), ([entity, entity], True), ([{**entity, "risk_score": 101}], True), ([{**entity, "risk_message": "x"}], True)):
            self.assertEqual(found(actions={"notable": {"_entities": entities}}), {"splunk_action_param_invalid"} if wrong else set(), entities)
        for message, wrong in (("$user$", False), (" ", True), (1, True)):
            self.assertEqual(found(actions={"risk": {"_risk": [{**entity, "risk_message": message}]}}), {"splunk_action_param_invalid"} if wrong else set(), message)


class Fixtures(unittest.TestCase):
    def test_the_valid_fixtures_pass(self) -> None:
        config = splunk.load_config()
        self.assertEqual(splunk.validate_config(config), [])
        rules = [splunk.load_rule(which) for which in splunk.GOLDENS]
        self.assertEqual(splunk.validate_routing(rules, config), [])
        for rule in rules:
            self.assertEqual(splunk.validate_block(rule["configurations"]["splunk"], rule["name"], config), [])

    def test_the_complete_fixture_has_every_key(self) -> None:
        block = splunk.load_rule("complete")["configurations"]["splunk"]
        self.assertEqual(splunk.BLOCK_KEYS - set(block), {"realtime", "exclusions"}, "realtime excludes schedule; exclusions have fixtures of their own")

    def test_each_invalid_rule_names_the_code_the_checker_expects(self) -> None:
        paths = sorted(INVALID.glob("rule-splunk-*.yaml"))
        self.assertGreater(len(paths), 15)
        for path in paths:
            self.assertEqual(expected(path), EXPECTED_INVALID_CODES[path.name], path.name)

    def test_each_tenant_case_fails_with_its_code_alone(self) -> None:
        cases = sorted(path for path in CASES.iterdir() if path.is_dir())
        self.assertGreater(len(cases), 5)
        for case in cases:
            with self.subTest(case.name):
                self.assertEqual(case_codes(case), {expected(case / "splunk.toml")})


class Spec(unittest.TestCase):
    spec = read(SPEC)
    rfc = read(RFC)

    def test_every_constraint_code_has_its_fixture(self) -> None:
        for code, _, _, links in rows(section(self.spec, "### Constraints"))[2:]:
            targets = re.findall(r"\]\(([^)]+)\)", links)
            self.assertTrue(targets, code)
            for target in targets:
                self.assertEqual(expected((SPEC.parent / target).resolve()), code.strip("`"), target)

    def test_every_fixture_code_is_in_the_spec(self) -> None:
        listed = {row[0].strip("`") for row in rows(section(self.spec, "### Constraints"))[2:]}
        shown = {expected(path) for path in INVALID.glob("rule-splunk-2.0-*.yaml")} | {expected(path) for path in CASES.glob("*/splunk.toml")}
        self.assertEqual(shown - listed, {"unknown_field", "schema_validation"})
        self.assertEqual(listed - shown, set())

    def test_deploy_codes_are_defined_and_are_not_constraints(self) -> None:
        self.assertTrue(DEPLOY_ONLY.isdisjoint({row[0].strip("`") for row in rows(section(self.spec, "### Constraints"))}))
        for code in DEPLOY_ONLY:
            self.assertIn(f"`{code}`", section(self.spec, "### Finding the saved search"))

    def test_the_advisories_are_those_of_validation(self) -> None:
        mine = {row[0]: row[1] for row in rows(section(self.spec, "### Advisories"))[2:]}
        shared = {row[0]: row[1] for row in rows(section(read(ROOT / "specs" / "validation.md"), "### Platform advisories")) if row[2].startswith("Splunk 2.0: ")}
        self.assertEqual(mine, shared)

    def test_the_owned_settings_table_is_the_catalog(self) -> None:
        table = {row[0].strip("`"): cell(row[1]) for row in rows(section(self.spec, "### Owned settings"))[2:]}
        self.assertEqual(table, splunk.CATALOG["saved_search_defaults"])

    def test_the_action_table_is_the_catalog(self) -> None:
        text = section(self.spec, "### Action catalog").split("#### ")[0]
        table: dict[str, dict[str, tuple]] = {}
        for action, parameter, kind, default, allowed, scope in rows(text)[2:]:
            if action.startswith("**"):
                table[action.strip("*`")] = {}
                continue
            table[action.strip("`")][parameter.strip("`")] = (kind, cell(default), re.findall(r"`([^`]+)`", allowed), scope.split(",")[0])
        wanted = {
            name: {
                key: (spec["type"], "required" if spec.get("required") else spec["default"], [str(value) for value in spec.get("allowed", [])], spec["scope"])
                for key, spec in entry["params"].items()
            }
            for name, entry in splunk.CATALOG["actions"].items()
        }
        self.assertEqual(table, wanted)

    def test_the_tenant_example_is_the_fixture(self) -> None:
        setup = tomllib.loads(fences(section(self.spec, "### Tenant setup"), "toml")[0])
        actions = tomllib.loads(fences(section(self.spec, "#### Workspace actions"), "toml")[0])
        fixture = splunk.load_config()
        self.assertEqual(setup["tenants"][0], fixture["tenants"][0])
        self.assertEqual(actions["actions"], fixture["actions"])

    def test_the_minimal_example_is_the_fixture(self) -> None:
        shown = yaml.safe_load(fences(section(self.spec, "## Examples"), "yaml")[0])
        self.assertEqual(shown["configurations"], splunk.load_rule("minimal")["configurations"])

    def test_the_rfc_shows_the_fixtures_and_the_goldens(self) -> None:
        for heading, which in (("### 3. Complete block", "complete"), ("### 4. Minimal block", "minimal")):
            shown = yaml.safe_load(fences(section(self.rfc, heading), "yaml")[0])
            self.assertEqual(shown["configurations"], splunk.load_rule(which)["configurations"], heading)
        requests = [json.loads(body) for body in fences(section(self.rfc, "### 10. Request"), "json")]
        self.assertEqual(requests, [json.loads(read(splunk.KIT / f"rule-splunk-2.0-{which}.create.api.json")) for which in ("complete", "minimal")])

    def test_unconfirmed_enterprise_security_values_are_not_sent(self) -> None:
        for path in splunk.KIT.glob("*.api.json"):
            for word in ("fbd", "investigation_type"):
                self.assertNotIn(word, read(path), path.name)
        self.assertNotIn("investigation_type", splunk.CATALOG["actions"]["notable"]["params"])

    def test_both_revisions_are_normative_and_1_0_is_the_default(self) -> None:
        for revision in ("1.0", "2.0"):
            head = read(ROOT / "specs" / "platforms" / f"splunk-{revision}.md").split("---")[1]
            self.assertIn(f"schema_id: platform::splunk::{revision}\n", head)
            self.assertIn("status: normative\n", head)
        self.assertIn("| `platform::splunk::1.0` (default), `platform::splunk::2.0` |", read(ROOT / "specs" / "platforms" / "index.md"))
        self.assertFalse(splunk.is_v2({"query": "index=main"}))


if __name__ == "__main__":
    unittest.main()
