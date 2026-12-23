#!/usr/bin/env python3
"""Consistency tests for specs/platforms/sysdig-1.1.md, its fixtures, RFC 0028, and the specs that list Sysdig.

The API bodies under fixtures/platforms/sysdig/ are the goldens implementations
compare against. These tests check that they follow the spec's derivations from
their source rule fixtures (priority, tags, desc, and expansion of the block's
own lists), so a golden cannot drift from the text.
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

import yaml

from object_fixtures import (
    EXPECTED_INVALID_CODES,
    SYSDIG_SOURCES,
    load_vocabularies,
    validate_fixture_file,
    validate_sysdig_block,
)

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "platforms" / "sysdig-1.1.md"
SPEC_1_0 = ROOT / "specs" / "platforms" / "sysdig-1.0.md"
RFC = ROOT / "rfcs" / "0028-sysdig-live-tenant-corrections.md"
INDEX = ROOT / "specs" / "platforms" / "index.md"
FIXTURES = ROOT / "fixtures"
GOLDEN = FIXTURES / "platforms" / "sysdig"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]

PRIORITY = {
    "Critical": ("CRITICAL", "critical"),
    "High": ("ERROR", "error"),
    "Medium": ("WARNING", "warning"),
    "Low": ("NOTICE", "notice"),
    "Informational": ("INFORMATIONAL", "info"),
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _codes(errors: list[Any]) -> set[str]:
    return {error.code for error in errors}


def _block(**keys: Any) -> dict[str, Any]:
    return {"enabled": True, "schema": "platform::sysdig::1.1", "status": "STAGING", **keys}


def _normalised(rule: dict[str, Any], sent: dict[str, Any]) -> dict[str, Any]:
    """specs/platforms/sysdig-1.1.md#write-safety: the keys sent, normalised as the table says."""
    details = rule.get("details", {})
    out: dict[str, Any] = {
        "name": rule.get("name", "").rstrip(),
        "description": rule.get("description", "").rstrip(),
        "tags": set(rule.get("tags", [])),
        "append": details.get("append"),
        "ruleType": details.get("ruleType"),
        "source": details.get("source", "syscall"),
        "condition": details.get("condition", {}).get("condition", "").rstrip(),
        "output": details.get("output", "").rstrip(),
        "priority": {"informational": "info"}.get(details.get("priority", "").lower(), details.get("priority", "").lower()),
        "exceptions": details.get("exceptions") or [],
        "minimumEngineVersion": details.get("minimumEngineVersion"),
    }
    keys = set(sent) | {f"details.{k}" for k in sent.get("details", {})}
    return {k: v for k, v in out.items() if k in keys or f"details.{k}" in keys}


def _constraint_codes(text: str) -> list[str]:
    section = text[text.index("### Constraints") : text.index("### Falco language")]
    return re.findall(r"^\| `(sysdig_[a-z_]+)` \|", section, flags=re.MULTILINE)


class SpecShapeTests(unittest.TestCase):
    def test_frontmatter_and_sections(self) -> None:
        text = _read(SPEC)
        self.assertIn("schema_id: platform::sysdig::1.1", text)
        self.assertIn("status: normative", text)
        self.assertIn("supersedes: sysdig-1.0.md", text)
        headings = re.findall(r"^## (.+)$", text, flags=re.MULTILINE)
        self.assertEqual(headings, SECTIONS)

    def test_constraint_table_is_complete(self) -> None:
        self.assertEqual(
            _constraint_codes(_read(SPEC)),
            [
                "sysdig_rule_shape",
                "sysdig_tuning_keys",
                "sysdig_priority",
                "sysdig_source_unknown",
                "sysdig_source_managed_only",
                "sysdig_policy_id",
                "sysdig_policy_required",
                "sysdig_exception_shape",
                "sysdig_definition_name",
                "sysdig_definition_duplicate",
                "sysdig_definition_order",
                "sysdig_list_in_value",
            ],
        )

    def test_list_order_follows_falco(self) -> None:
        """Real Falco 0.45.2: a macro naming a later macro is refused; a list naming a later list resolves."""
        text = _read(SPEC)
        row = next(line for line in text.splitlines() if line.startswith("| `sysdig_definition_order` |"))
        self.assertIn("for macros", row)
        self.assertIn("Lists have no ordering constraint", row)
        self.assertIn("a list may name a later list", text)
        advisories = text.split("### Diagnostics", 1)[1].split("\n### ", 1)[0]
        self.assertIn("| `sysdig_list_self_reference` |", advisories)
        self.assertIn("| `sysdig_list_self_reference` | warning |", _read(ROOT / "specs" / "validation.md"))

    def test_priority_table_matches(self) -> None:
        section = _read(SPEC).split("### Priority", 1)[1].split("###", 1)[0]
        for severity, (falco, api) in PRIORITY.items():
            self.assertIn(f"| `{severity}` | `{falco}` | `{api}` |", section)


class SpecContentTests(unittest.TestCase):
    def test_source_registry_matches_the_checker(self) -> None:
        section = _read(SPEC).split("### Source registry", 1)[1].split("\n### ", 1)[0]
        rows = re.findall(r"^\| `([a-z0-9_]+)` \| `([a-z0-9_]+)` \|", section, flags=re.MULTILINE)
        self.assertEqual(dict(rows), SYSDIG_SOURCES)
        self.assertEqual(len(rows), 11)

    def test_diagnostics_table(self) -> None:
        section = _read(SPEC).split("### Diagnostics", 1)[1].split("\n### ", 1)[0]
        codes = re.findall(r"^\| `(sysdig_[a-z_]+)` \| (error|warning)", section, flags=re.MULTILINE)
        self.assertEqual(
            [code for code, _ in codes],
            [
                "sysdig_tenant_policies",
                "sysdig_source_managed_only",
                "sysdig_policy_required",
                "sysdig_policy_missing",
                "sysdig_policy_type_mismatch",
                "sysdig_policy_managed",
                "sysdig_policy_renamed",
                "sysdig_policy_disabled",
                "sysdig_policy_unrecorded",
                "sysdig_rule_name_taken",
                "sysdig_rule_write_dropped",
                "sysdig_policy_write_conflict",
                "sysdig_rule_in_use",
                "sysdig_rate_limited",
                "sysdig_deploy_partial",
                "sysdig_rule_recreated",
                "sysdig_rule_missing",
                "sysdig_create_unconfirmed",
                "sysdig_rule_adopted",
                "sysdig_rule_duplicated",
                "sysdig_rule_lookup_failed",
                "sysdig_rule_invalid",
                "sysdig_tenant_unauthorized",
                "sysdig_tenant_unreachable",
                "sysdig_request_failed",
                "sysdig_forward_failed",
                "sysdig_falco_not_deployed",
            ],
        )

    def test_reconcile_replaces_the_1_0_membership_rule(self) -> None:
        old = _read(SPEC_1_0)
        self.assertIn("status: deprecated", old)
        self.assertIn("**Deprecated.**", old)
        self.assertNotIn("Deploy MUST NOT remove a rule from a policy the block or the tenant does not name.", old)
        self.assertIn("sysdig-1.1.md#reconcile", old)
        self.assertIn("**Reconcile.**", _read(SPEC))

    def test_every_status_strategy_in_the_lifecycle(self) -> None:
        section = _read(SPEC).split("#### Lifecycle", 1)[1].split("\n#### ", 1)[0]
        for status in ("INERT", "PREVIEW", "RELEASE", "UNIVERSAL", "DISABLEMENT", "DELETION"):
            self.assertIn(status, section)


class ListingTests(unittest.TestCase):
    def test_platform_index(self) -> None:
        text = _read(INDEX)
        self.assertIn("opentide ships fourteen detection platform integrations.", text)
        self.assertIn("| `sysdig` | `platform::sysdig::1.1` | [sysdig-1.1.md](sysdig-1.1.md)", text)
        self.assertIn("| `sysdig` | Sysdig Secure | yes* | **no**‡ | no | Falco condition | [sysdig-1.1](sysdig-1.1.md) |", text)
        self.assertIn("Excluded from `--live`: `crowdstrike`, `harfanglab`, `sysdig`, `bitdefender`.", text)

    def test_spec_index_and_llms(self) -> None:
        specs = _read(ROOT / "SPECS.md")
<<<<<<< HEAD
        self.assertIn("| 1.28 | `platform::sysdig::1.1` | normative | [specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md) |", specs)
=======
        self.assertIn("| 1.27 | `platform::sysdig::1.1` | normative | [specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md) |", specs)
>>>>>>> origin/main
        self.assertIn("| 1.4 | `platform::sysdig::1.0` | deprecated | [specs/platforms/sysdig-1.0.md](specs/platforms/sysdig-1.0.md) |", specs)
        self.assertIn("specs/platforms/sysdig-1.1.md (schema_id: platform::sysdig::1.1)", _read(ROOT / "llms.txt"))
        readme = _read(ROOT / "rfcs" / "README.md")
        self.assertIn("[0014](0014-sysdig-falco-platform.md)", readme)
        self.assertIn("[0028](0028-sysdig-live-tenant-corrections.md)", readme)

    def test_rule_specs_list_the_block(self) -> None:
        for name in ("rule-1.0.md", "rule-1.1.md"):
            text = _read(ROOT / "specs" / "objects" / name)
            self.assertIn("| `sysdig` | SysdigConfig | `platform::sysdig::1.1` | [sysdig-1.1.md]", text)

    def test_validation_excludes_sysdig(self) -> None:
        self.assertIn("| `sysdig` | no.", _read(ROOT / "specs" / "validation.md"))

    def test_deployment_state_holds_sysdig_bindings(self) -> None:
        schema = json.loads(_read(ROOT / "schemas" / "deployment.state.1.0.schema.json"))
        self.assertEqual(schema["properties"]["platforms"]["properties"]["sysdig"], {"$ref": "#/$defs/sysdigTenants"})
        self.assertIn("#### Sysdig bindings", _read(ROOT / "specs" / "deployment-state.md"))


class CheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(ROOT / "vocabularies")

    def test_valid_fixtures_pass(self) -> None:
        """The 1.1 fixtures, and the 1.0 ones, which 1.1 still reads."""
        for path in (
            FIXTURES / "platforms" / "sysdig.yaml",
            FIXTURES / "valid" / "rule-sysdig-1.0.yaml",
            FIXTURES / "valid" / "rule-sysdig-tuning-1.0.yaml",
            FIXTURES / "valid" / "rule-sysdig-complete-1.1.yaml",
            FIXTURES / "valid" / "rule-sysdig-minimal-1.1.yaml",
        ):
            with self.subTest(path=path.name):
                self.assertEqual(validate_fixture_file(path, self.vocabs), [])

    def test_invalid_fixture_codes(self) -> None:
        path = FIXTURES / "invalid" / "rule-sysdig-tuning-output.yaml"
        self.assertEqual(EXPECTED_INVALID_CODES[path.name], "sysdig_tuning_keys")
        self.assertEqual(
            _codes(validate_fixture_file(path, self.vocabs)), {"sysdig_tuning_keys", "sysdig_exception_shape"}
        )
        for name, code in (
            ("rule-sysdig-policy-name.yaml", "sysdig_policy_id"),
            ("rule-sysdig-policy-id.yaml", "sysdig_policy_id"),
            ("rule-sysdig-policies-empty.yaml", "sysdig_policy_required"),
            ("rule-sysdig-source-unknown.yaml", "sysdig_source_unknown"),
            ("rule-sysdig-source-observation.yaml", "sysdig_source_managed_only"),
        ):
            with self.subTest(name=name):
                path = FIXTURES / "invalid" / name
                self.assertEqual(EXPECTED_INVALID_CODES[name], code)
                self.assertTrue(_read(path).splitlines()[0].startswith(f"# {code}:"))
                self.assertEqual(_codes(validate_fixture_file(path, self.vocabs)), {code})

    def test_rule_shape(self) -> None:
        self.assertEqual(_codes(validate_sysdig_block(_block())), {"sysdig_rule_shape"})
        self.assertEqual(_codes(validate_sysdig_block(_block(condition="  "))), {"sysdig_rule_shape"})
        self.assertEqual(_codes(validate_sysdig_block(_block(append_to_rule="X"))), {"sysdig_rule_shape"})
        self.assertEqual(_codes(validate_sysdig_block(_block(append_to_rule="X", condition="and not a"))), set())
        tuning = _block(append_to_rule="X", exceptions=[{"name": "e", "fields": "proc.name", "values": ["sh"]}])
        self.assertEqual(_codes(validate_sysdig_block(tuning)), set())

    def test_tuning_keys(self) -> None:
        for key, value in (("output", "o"), ("priority", "ERROR"), ("policies", [101]), ("source", "syscall"), ("name", "n")):
            with self.subTest(key=key):
                block = _block(append_to_rule="X", condition="and not a", **{key: value})
                self.assertEqual(_codes(validate_sysdig_block(block)), {"sysdig_tuning_keys"})

    def test_priority(self) -> None:
        for value in ("warning", "INFO", "Informational", "DEBUG"):
            self.assertEqual(_codes(validate_sysdig_block(_block(condition="a", priority=value))), set())
        for value in ("HIGH", "", 4):
            self.assertEqual(_codes(validate_sysdig_block(_block(condition="a", priority=value))), {"sysdig_priority"})

    def test_source_registry(self) -> None:
        for value in SYSDIG_SOURCES:
            expected = {"sysdig_source_managed_only"} if value == "observation" else set()
            self.assertEqual(_codes(validate_sysdig_block(_block(condition="a", source=value))), expected, value)
        for value in ("aws_cloudtrail", "my_plugin2", "Syscall", "k8s-audit", "", "awscloudtrail_stateful", "malware", 3, ["x"], {"a": 1}):
            self.assertEqual(
                _codes(validate_sysdig_block(_block(condition="a", source=value))), {"sysdig_source_unknown"}, value
            )
        (error,) = validate_sysdig_block(_block(condition="a", source="aws_cloudtrail"))
        self.assertIn("awscloudtrail", error.message)

    def test_tuning_with_empty_policies(self) -> None:
        block = _block(append_to_rule="X", condition="and not a", policies=[])
        self.assertIn("sysdig_tuning_keys", _codes(validate_sysdig_block(block)))

    def test_policies(self) -> None:
        for value in ([101], [101, 103], [1]):
            self.assertEqual(_codes(validate_sysdig_block(_block(condition="a", policies=value))), set(), value)
        cases = (
            (["opentide runtime detections"], {"sysdig_policy_id"}),
            ([101, "Threat detection"], {"sysdig_policy_id"}),
            ([], {"sysdig_policy_required"}),
            ([0], {"sysdig_policy_id"}),
            ([-4], {"sysdig_policy_id"}),
            ([True], {"sysdig_policy_id"}),
            ([1.5], {"sysdig_policy_id"}),
            ([101, 101], {"sysdig_policy_id"}),
            (101, {"sysdig_policy_id"}),
        )
        for value, codes in cases:
            with self.subTest(value=value):
                self.assertEqual(_codes(validate_sysdig_block(_block(condition="a", policies=value))), codes)

    def test_exception_shapes(self) -> None:
        """Falco's validate_exception_info and build_rule_exception_infos (falcosecurity/falco)."""
        ok = [
            {"name": "a", "fields": ["proc.name", "proc.pname"], "values": [["sh", "bash"]]},
            {"name": "b", "fields": ["proc.name", "proc.pname"], "comps": ["=", "in"], "values": [["sh", ["bash", "zsh"]]]},
            # A single value under a list comparison: Falco wraps it, so it can name a list.
            {"name": "c", "fields": ["proc.name", "proc.pname"], "comps": ["=", "in"], "values": [["sh", "shell_binaries"]]},
            {"name": "d", "fields": "proc.name", "values": ["sh", "bash"]},
            {"name": "e", "fields": "proc.name", "comps": "pmatch", "values": ["/tmp"]},
            {"name": "f", "fields": "proc.name", "comps": "startswith oneof", "values": ["ba", "zs"]},
            {"name": "g", "fields": ["fd.name"]},
            {"name": "h", "fields": ["proc.name", "fd.name"], "comps": ["==", " glob anyof "], "values": [["sh", ["/tmp/*"]]]},
            {"name": "i", "fields": ["proc.name"], "comps": ["exists"], "values": []},
        ]
        self.assertEqual(_codes(validate_sysdig_block(_block(condition="a", exceptions=ok))), set())
        bad = [
            {"name": "", "fields": "proc.name"},
            {"name": "x", "fields": ["proc.name"], "comps": ["=", "="]},
            {"name": "x", "fields": ["proc.name"], "comps": ["~"]},
            {"name": "x", "fields": ["proc.name"], "comps": ["< oneof"]},
            {"name": "x", "fields": ["proc.name"], "comps": ["startswith someof"]},
            {"name": "x", "fields": ["proc.name", "proc.pname"], "values": [["sh"]]},
            {"name": "x", "fields": "proc.name", "comps": "="},
            {"name": "x", "fields": "proc.name", "comps": ["in"]},
            {"name": "x", "fields": "proc.name", "values": [["sh"]]},
            {"name": "x", "fields": []},
        ]
        for exc in bad:
            with self.subTest(exc=exc):
                self.assertEqual(
                    _codes(validate_sysdig_block(_block(condition="a", exceptions=[exc]))), {"sysdig_exception_shape"}
                )

    def test_repeated_exception_names_are_not_a_constraint(self) -> None:
        """Falco only warns (LOAD_EXCEPTION_NAME_NOT_UNIQUE); the engine reports the warning."""
        repeated = [{"name": "a", "fields": "proc.name"}, {"name": "a", "fields": "proc.pname"}]
        self.assertEqual(_codes(validate_sysdig_block(_block(condition="a", exceptions=repeated))), set())

    def test_definitions(self) -> None:
        for name in ("in", "and", "1abc", "has-dash", "contains"):
            with self.subTest(name=name):
                block = _block(condition="a", macros=[{"name": name, "condition": "b"}])
                self.assertEqual(_codes(validate_sysdig_block(block)), {"sysdig_definition_name"})
        block = _block(
            condition="a",
            macros=[{"name": "shared", "condition": "b"}],
            lists=[{"name": "shared", "items": ["c"]}],
        )
        self.assertEqual(_codes(validate_sysdig_block(block)), {"sysdig_definition_duplicate"})


class GoldenTests(unittest.TestCase):
    """The requests deploy sends, derived from their rule fixtures as the spec says."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tenant = tomllib.loads(_read(GOLDEN / "tenant.toml"))["tenants"][0]["setup"]

    def _rule(self, stem: str) -> dict[str, Any]:
        return yaml.safe_load(_read(FIXTURES / "valid" / f"{stem}.yaml"))

    def _golden(self, name: str) -> dict[str, Any]:
        return json.loads(_read(GOLDEN / name))

    def test_golden_files(self) -> None:
        self.assertEqual(
            sorted(path.name for path in GOLDEN.iterdir()),
            [
                "invalid",
                "policy-103.get.json",
                "rule-sysdig-1.0.api.json",
                "rule-sysdig-complete-1.1.create.api.json",
                "rule-sysdig-complete-1.1.get.json",
                "rule-sysdig-complete-1.1.join.api.json",
                "rule-sysdig-complete-1.1.update.api.json",
                "rule-sysdig-minimal-1.1.create.api.json",
                "rule-sysdig-tuning-1.0.api.json",
                "sysdig-falco-list.create.api.json",
                "sysdig-falco-list.update.api.json",
                "sysdig-falco-macro-append.create.api.json",
                "tenant.toml",
            ],
        )

    def test_tenant_policies_are_a_flat_list(self) -> None:
        policies = self.tenant["policies"]
        self.assertIsInstance(policies, list)
        self.assertTrue(policies)
        ids = [entry["id"] for entry in policies]
        self.assertEqual(len(ids), len(set(ids)))
        for entry in policies:
            self.assertLessEqual(set(entry), {"id", "name", "description"})
            self.assertIsInstance(entry["id"], int)
            self.assertNotIsInstance(entry["id"], bool)
            self.assertGreaterEqual(entry["id"], 1)
            for label in ("name", "description"):
                if label in entry:
                    self.assertIsInstance(entry[label], str)
        self.assertTrue(any("description" in entry for entry in policies))

    def test_keyed_tenant_policies_are_refused(self) -> None:
        path = GOLDEN / "invalid" / "tenant-policies-keyed.toml"
        text = _read(path)
        self.assertTrue(text.startswith("# sysdig_tenant_policies:"))
        policies = tomllib.loads(text)["tenants"][0]["setup"]["policies"]
        self.assertIsInstance(policies, dict)
        self.assertIn("[fixtures/platforms/sysdig/invalid/tenant-policies-keyed.toml]", _read(SPEC))

    def test_tenant_policies_examples_use_the_array_of_tables(self) -> None:
        for text in (_read(SPEC), _read(GOLDEN / "tenant.toml")):
            self.assertIn("[[tenants.setup.policies]]", text)
            self.assertNotIn("[tenants.setup.policies]\n", text)
        self.assertNotIn("allow_managed_policies", self.tenant)

    def test_complete_create(self) -> None:
        rule = self._rule("rule-sysdig-complete-1.1")
        block = rule["configurations"]["sysdig"]
        request = self._golden("rule-sysdig-complete-1.1.create.api.json")
        self.assertEqual((request["method"], request["path"]), ("POST", "/api/secure/rules"))
        body = request["body"]
        details = body["details"]
        self.assertEqual(body["name"], block["name"])
        self.assertEqual(body["description"], " ".join(rule["description"].split()))
        # Block tags, technique, tactic, maturity for a PREVIEW strategy (STAGING), tenant tags, marker.
        self.assertEqual(
            body["tags"],
            [
                *block["tags"],
                "T1059.004",
                "mitre_execution",
                "maturity_incubating",
                *self.tenant["tags"],
                f"opentide_uuid:{rule['metadata']['uuid']}",
            ],
        )
        self.assertEqual(details["ruleType"], "FALCO")
        self.assertIs(details["append"], False)
        self.assertEqual(details["source"], block["source"])
        self.assertEqual(details["priority"], block["priority"].lower())
        self.assertEqual(details["output"], " ".join(block["output"].split()))
        self.assertEqual(details["minimumEngineVersion"], block["minimum_engine_version"])
        self.assertEqual(details["exceptions"], block["exceptions"])
        self.assertNotIn("policies", details)
        # Lists first (Falco's resolve_list), then each macro as a parenthesised expansion.
        expected = " ".join(block["condition"].split())
        lists = {d["name"]: " " + ", ".join(d["items"]) + " " for d in block["lists"]}
        macros = {}
        for macro in block["macros"]:
            text = macro["condition"]
            for name, items in lists.items():
                text = text.replace(name, items)
            macros[macro["name"]] = "(" + text + ")"
        for name, items in lists.items():
            expected = expected.replace(name, items)
        for name, text in macros.items():
            expected = re.sub(rf"\b{name}\b", lambda _m, text=text: text, expected)
        self.assertEqual(details["condition"], {"condition": expected, "components": []})

    def test_complete_update(self) -> None:
        create = self._golden("rule-sysdig-complete-1.1.create.api.json")["body"]
        request = self._golden("rule-sysdig-complete-1.1.update.api.json")
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["path"], f"/api/secure/rules/{request['body']['id']}")
        body = dict(request["body"])
        self.assertIsInstance(body.pop("version"), int)
        body.pop("id")
        self.assertEqual(body, create)

    def test_complete_join(self) -> None:
        rule = self._rule("rule-sysdig-complete-1.1")
        name = rule["configurations"]["sysdig"]["name"]
        policy = self._golden("policy-103.get.json")
        request = self._golden("rule-sysdig-complete-1.1.join.api.json")
        self.assertEqual((request["method"], request["path"]), ("PUT", f"/api/v2/policies/{policy['id']}"))
        self.assertIn(policy["id"], rule["configurations"]["sysdig"]["policies"])
        self.assertEqual(policy["type"], SYSDIG_SOURCES[rule["configurations"]["sysdig"]["source"]])
        self.assertEqual(policy["templateId"], 0)
        expected = json.loads(json.dumps(policy))
        expected["ruleNames"].append(name)
        expected["rules"].append({"ruleName": name, "enabled": True})
        self.assertEqual(request["body"], expected)

    def test_write_check_normalises_the_answer(self) -> None:
        """B1: a recorded GET answer (no `source` for syscall, upper-case priority, trailing newline,
        tags reordered) equals the update golden after the spec's normalisation."""
        sent = self._golden("rule-sysdig-complete-1.1.update.api.json")["body"]
        held = self._golden("rule-sysdig-complete-1.1.get.json")
        self.assertNotIn("source", held["details"])
        self.assertEqual(_normalised(held, sent), _normalised(sent, sent))
        changed = json.loads(json.dumps(held))
        changed["details"]["output"] = "something else"
        self.assertNotEqual(_normalised(changed, sent), _normalised(sent, sent))

    def test_minimal_create(self) -> None:
        rule = self._rule("rule-sysdig-minimal-1.1")
        block = rule["configurations"]["sysdig"]
        self.assertEqual(set(block), {"enabled", "schema", "status", "condition"})
        body = self._golden("rule-sysdig-minimal-1.1.create.api.json")["body"]
        self.assertEqual(body["name"], rule["name"])
        self.assertEqual(
            body["tags"], ["maturity_stable", *self.tenant["tags"], f"opentide_uuid:{rule['metadata']['uuid']}"]
        )
        details = body["details"]
        self.assertEqual(details["priority"], PRIORITY[rule["response"]["alert_severity"]][1])
        self.assertEqual(details["source"], "syscall")
        output = _read(SPEC).split("| `syscall` | ` ", 1)[1].split("` |", 1)[0].replace("\\|", "|")
        self.assertEqual(details["output"], rule["name"] + " " + output)
        self.assertEqual(details["condition"], {"condition": block["condition"], "components": []})
        self.assertNotIn("exceptions", details)
        self.assertNotIn("minimumEngineVersion", details)

    def test_1_0_bodies(self) -> None:
        rule = self._rule("rule-sysdig-1.0")
        body = self._golden("rule-sysdig-1.0.api.json")
        self.assertEqual(body["name"], rule["name"])
        self.assertEqual(body["details"]["priority"], PRIORITY[rule["response"]["alert_severity"]][1])
        tuning = self._golden("rule-sysdig-tuning-1.0.api.json")
        self.assertIs(tuning["details"]["append"], True)
        self.assertEqual(tuning["tags"], [])


class RfcTests(unittest.TestCase):
    """RFC 0028 shows the fixtures and goldens as they are (platform-rfc skill)."""

    def _section(self, words: str) -> str:
        text = _read(RFC)
        match = re.search(rf"^### \d+\. [^\n]*{words}[^\n]*$", text, flags=re.MULTILINE | re.IGNORECASE)
        self.assertIsNotNone(match, words)
        rest = text[match.end():]
        stop = re.search(r"^#{1,3} ", rest, flags=re.MULTILINE)
        return rest[: stop.start()] if stop else rest

    def test_complete_block_equals_the_fixture(self) -> None:
        (block,) = re.findall(r"```yaml\n(configurations:\n.*?)```", self._section("complete block"), flags=re.S)
        rule = yaml.safe_load(_read(FIXTURES / "valid" / "rule-sysdig-complete-1.1.yaml"))
        self.assertEqual(yaml.safe_load(block), {"configurations": rule["configurations"]})

    def test_minimal_block_equals_the_fixture(self) -> None:
        (block,) = re.findall(r"```yaml\n(configurations:\n.*?)```", self._section("minimal block"), flags=re.S)
        rule = yaml.safe_load(_read(FIXTURES / "valid" / "rule-sysdig-minimal-1.1.yaml"))
        self.assertEqual(yaml.safe_load(block), {"configurations": rule["configurations"]})

    def test_requests_equal_the_goldens(self) -> None:
        shown = [json.loads(b) for b in re.findall(r"```json\n(.*?)```", self._section("request"), flags=re.S)]
        for name in (
            "rule-sysdig-complete-1.1.create.api.json",
            "rule-sysdig-complete-1.1.update.api.json",
            "rule-sysdig-complete-1.1.join.api.json",
        ):
            with self.subTest(golden=name):
                self.assertIn(json.loads(_read(GOLDEN / name)), shown)

    def test_tenant_setup_equals_the_fixture(self) -> None:
        (toml,) = re.findall(r"```toml\n(.*?)```", self._section("tenant setup"), flags=re.S)
        fixture = tomllib.loads(_read(GOLDEN / "tenant.toml"))
        self.assertEqual(tomllib.loads(toml)["tenants"], fixture["tenants"])

    def test_every_code_has_a_row(self) -> None:
        section = self._section("validation")
        spec = _read(SPEC)
        codes = set(re.findall(r"`(sysdig_[a-z_]+)`", spec)) - {"sysdig_source"}
        for code in sorted(codes):
            self.assertIn(f"| `{code}` |", section, code)


if __name__ == "__main__":
    unittest.main()
