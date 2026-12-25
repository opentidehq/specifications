#!/usr/bin/env python3
"""specs/exclusions.md (RFC 0025), its fixtures, and what the platform specs say of it.

``exclusion_fixtures`` checks the fixtures; here a broken fixture is shown to fail, and the meaning
of the contract (dates, composition, the merge, literal values) is checked on the reference model.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import re
import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

import exclusion_fixtures as model
import splunk_saved_search as splunk
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPECS = ROOT / "specs"
SPEC = SPECS / "exclusions.md"
PLATFORMS = SPECS / "platforms"
FILES = {
    "sentinel": "sentinel-1.0.md",
    "microsoft_defender": "microsoft-defender-1.0.md",
    "splunk": "splunk-1.0.md",
    "sentinel_one": "sentinel-one-1.0.md",
    "crowdstrike": "crowdstrike-1.0.md",
    "carbon_black_cloud": "carbon-black-cloud-1.0.md",
    "harfanglab": "harfanglab-1.0.md",
    "elastic": "elastic-1.0.md",
    "graylog": "graylog-1.0.md",
    "exabeam": "exabeam-1.0.md",
    "google_secops": "google-secops-1.0.md",
    "datadog": "datadog-1.0.md",
    "sysdig": "sysdig-1.1.md",
    "bitdefender": "bitdefender-1.0.md",
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _section(text: str, title: str) -> str:
    match = re.search(rf"^(#+) {re.escape(title)}\n(.*?)(?=^#{{1,4}} |\Z)", text, flags=re.M | re.S)
    assert match is not None, title
    return match[2]


def _case(name: str) -> dict:
    return yaml.safe_load(_read(model.FIXTURES / "cases" / name))


class FixtureTests(unittest.TestCase):
    def test_fixtures_pass(self) -> None:
        self.assertEqual(model.check_exclusion_fixtures(), [])

    def _broken(self, path: str, old: str, new: str) -> list[str]:
        """The findings after one edit in a copy of the fixtures."""
        with tempfile.TemporaryDirectory() as folder:
            copied = Path(folder) / "exclusions"
            shutil.copytree(model.FIXTURES, copied)
            text = _read(copied / path)
            self.assertIn(old, text)
            (copied / path).write_text(text.replace(old, new, 1), encoding="utf-8")
            with mock.patch.object(model, "FIXTURES", copied):
                return model.check_exclusion_fixtures()

    def test_a_broken_golden_fails(self) -> None:
        found = self._broken("compiled/sentinel.yaml", 'DeviceName =~ "BUILD-01"', 'DeviceName == "BUILD-01"')
        self.assertTrue(any("compiled differs" in e for e in found), found)

    def test_a_broken_request_fails(self) -> None:
        found = self._broken("requests/sysdig-create.json", '"opentide_build_agents"', '"build_agents"')
        self.assertTrue(any("request differs" in e for e in found), found)

    def test_a_broken_case_fails(self) -> None:
        found = self._broken("cases/invalid/exclusion_targets.yaml", 'tenants = ["fabrikam"]', 'flags = ["network-scan"]')
        self.assertTrue(any("exclusion_targets" in e for e in found), found)

    def test_a_broken_record_fails(self) -> None:
        name = "state/valid/00000000-0000-4000-8003-000000000010.json"
        self.assertTrue(self._broken(name, '"rule"', '"block"'))
        self.assertTrue(self._broken(name, "2027-06-30", "2027-06-31"))

    def test_a_form_taken_or_refused_wrongly_fails(self) -> None:
        found = self._broken("forms.yaml", "comparator: greater than", "comparator: rises by")
        self.assertTrue(any("more events than: is refused" in e for e in found), found)
        found = self._broken("forms.yaml", "trigger: {operator: Equal,", "trigger: {operator: GreaterThan,")
        self.assertTrue(any("exactly so many results: is taken" in e for e in found), found)

    def test_no_qualifying_field_only_on_rows_that_name_one(self) -> None:
        found = self._broken("forms.yaml", "instead: missing, qualifies: none", "instead: pipe, qualifies: none")
        self.assertTrue(any("a key of one step only: `qualifies: none`" in e for e in found), found)

    def test_a_code_without_a_case_fails(self) -> None:
        with mock.patch.object(model, "declared_codes", return_value={**model.declared_codes(), "exclusion_new": "error"}):
            self.assertIn("`exclusion_new` has no case under fixtures/exclusions/cases/", model.check_exclusion_fixtures())

    def test_each_code_has_a_case_of_its_name(self) -> None:
        for code, level in model.declared_codes().items():
            folder = "invalid" if level == "error" else "warning"
            self.assertIn(code, _case(f"{folder}/{code}.yaml")["codes"])

    def test_seventeen_codes(self) -> None:
        self.assertEqual(len(model.declared_codes()), 17)


class MeaningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.case = _case("valid/rule-and-file.yaml")
        self.rule = self.case["rules"][0]
        self.file = tomllib.loads(self.case["exclusions_toml"])["exclusions"]

    def _names(self, tenant: str | None, day: str) -> list[str]:
        found = model.applicable(self.rule, "sentinel", tenant, dt.date.fromisoformat(day), self.file)
        return [entry["name"] for entry in found]

    def test_the_last_day_applies_and_the_next_does_not(self) -> None:
        self.assertEqual(self._names("fabrikam", "2027-03-31"), ["build-agents", "fabrikam-qualys-scanner"])
        self.assertEqual(self._names("fabrikam", "2027-04-01"), ["build-agents"])
        self.assertEqual(self._names("fabrikam", "2027-06-30"), ["build-agents"])
        self.assertEqual(self._names("fabrikam", "2027-07-01"), [])

    def test_another_tenant_and_the_preview_tenant(self) -> None:
        self.assertEqual(self._names("contoso", "2026-12-23"), [])
        self.assertEqual(self._names(None, "2026-12-23"), [])

    def test_a_disabled_entry_does_not_apply(self) -> None:
        self.file[0]["enabled"] = False
        self.assertEqual(self._names("fabrikam", "2026-12-23"), ["build-agents"])

    def test_a_later_layer_replaces_the_entry_whole(self) -> None:
        layers = [tomllib.loads(text)["exclusions"] for text in _case("valid/layers.yaml")["layers"]]
        (entry,) = model.merge(layers)
        self.assertEqual(entry["match"]["sentinel"][0]["cidr"], "10.30.0.0/24")
        self.assertEqual(entry["expires"], dt.date(2027, 6, 30))

    def test_the_digest_covers_what_is_compiled_only(self) -> None:
        entry = self.rule["configurations"]["sentinel"]["exclusions"][0]
        recorded = json.loads(_read(next((model.FIXTURES / "state" / "valid").glob("*.json"))))
        self.assertEqual(model.digest(entry), recorded["platforms"]["sentinel"]["fabrikam"][0]["digest"])
        other = copy.deepcopy(entry) | {"reason": "Another.", "owner": "other"}
        self.assertEqual(model.digest(entry), model.digest(other))
        other["match"][0]["is"] = ["build-agent-01"]
        self.assertNotEqual(model.digest(entry), model.digest(other))

    def test_no_entry_leaves_the_query_as_it_is(self) -> None:
        self.assertEqual(model.compile_platform("splunk", "index=a\n", []), "index=a\n")

    def test_names_map_to_identifiers_one_to_one(self) -> None:
        self.assertIsNone(model.NAME.fullmatch("a_b"))

    def test_the_regular_expressions_match_the_value_in_any_case_and_only_it(self) -> None:
        values = ["svc_build", 'C:\\Tools\\"scan" (x64)/a+b.exe', "50%*?", "a.b", "[x]{1}|^$", "a-b #&<>~@"]
        for value in values:
            for pattern in (model._regex(value, "/"), model._exabeam_regex(value), model._lucene_regex(value)):
                with self.subTest(value=value, pattern=pattern):
                    self.assertTrue(re.fullmatch(pattern, value.upper(), re.I))
                    self.assertIsNone(re.fullmatch(pattern, value.replace(value[0], "Z", 1), re.I))


class SpecTextTests(unittest.TestCase):
    def test_every_platform_spec_has_the_section(self) -> None:
        self.assertEqual(set(FILES), set(model.MODES))
        for platform, name in FILES.items():
            with self.subTest(platform=platform):
                section = _section(_read(PLATFORMS / name), "Exclusions")
                for label in ("Mode", "Target", "Operators", "Goldens"):
                    self.assertIn(f"- **{label}:** ", section)
                self.assertIn(f"- **Mode:** {model.MODES[platform]}", section)
                self.assertIn(f"fixtures/exclusions/compiled/{platform}.yaml", section)

    def test_the_matrix_names_the_mode(self) -> None:
        text = _section(_read(PLATFORMS / "index.md"), "Platform capability matrix")
        header = next(line for line in text.splitlines() if line.startswith("| Identifier |"))
        self.assertTrue(header.endswith("| Exclusions |"))
        for platform, mode in model.MODES.items():
            row = next(line for line in text.splitlines() if line.startswith(f"| `{platform}` | "))
            self.assertTrue(row.rstrip("| ").split(" | ")[-1].startswith(mode), row)

    def test_the_rfc_is_accepted(self) -> None:
        rfc = _read(ROOT / "rfcs" / "0025-exclusions-on-every-platform.md")
        self.assertIn("- **Status:** accepted\n", rfc)
        self.assertIn("- **Accepted:** 2026-12-23", rfc)

    def test_no_object_family(self) -> None:
        self.assertFalse((SPECS / "objects" / "exclusion-1.0.md").exists())

    def test_the_file_example_reads(self) -> None:
        block = re.search(r"```toml\n(.*?)```", _read(SPEC), flags=re.S)
        assert block is not None
        doc = tomllib.loads(block[1])
        for entry in doc["exclusions"]:
            self.assertEqual(model._entry_codes(entry, "file"), set())

    def test_the_record_example_fits_the_schema(self) -> None:
        block = re.search(r"```json\n(.*?)```", _read(SPEC), flags=re.S)
        assert block is not None
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "00000000-0000-4000-8003-000000000010.json"
            path.write_text(block[1], encoding="utf-8")
            self.assertEqual(model.state_errors(path, json.loads(block[1])), [])

    def test_the_compiled_example_is_what_the_compiler_writes(self) -> None:
        text = _section(_read(SPEC), "Examples")
        rule = yaml.safe_load(re.search(r"```yaml\n(.*?)```", text, flags=re.S)[1])  # type: ignore[index]
        block = rule["configurations"]["sentinel"]
        expected = re.search(r"```kql\n(.*?)```", text, flags=re.S)[1]  # type: ignore[index]
        self.assertEqual(model.compile_platform("sentinel", block["query"], block["exclusions"]) + "\n", expected)

    def test_a_splunk_2_0_block_takes_exclusions(self) -> None:
        self.assertIn("- **Mode:** inline.", _section(_read(PLATFORMS / "splunk-2.0.md"), "Exclusions"))
        config, rule = splunk.load_config(), splunk.load_rule("minimal")
        tenant = next(t for t in config["tenants"] if t["name"] == "core")
        block = rule["configurations"]["splunk"]
        _, plain = splunk.compile_rule(rule, tenant, config)
        block["exclusions"] = [{"name": "build-host", "expires": dt.date(2027, 6, 30), "match": [{"field": "dest", "is": "BUILD-01"}]}]
        self.assertEqual(splunk.validate_block(block, rule["name"], config), [])
        _, form = splunk.compile_rule(rule, tenant, config, dt.date(2027, 6, 30))
        self.assertEqual(form, {**plain, "search": plain["search"] + '\n| search NOT ((dest="BUILD-01"))'})
        _, expired = splunk.compile_rule(rule, tenant, config, dt.date(2027, 7, 1))
        self.assertEqual(expired, plain)


if __name__ == "__main__":
    unittest.main()
