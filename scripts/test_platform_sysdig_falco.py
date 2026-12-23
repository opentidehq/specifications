#!/usr/bin/env python3
"""specs/platforms/sysdig-falco-1.0.md (normative): the Falco definitions file, its fixtures,
the request goldens derived from it, and RFC 0029."""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "platforms" / "sysdig-falco-1.0.md"
OLD = ROOT / "specs" / "objects" / "falco-1.0.md"
RFC = ROOT / "rfcs" / "0029-falco-definitions.md"
FIXTURES = ROOT / "fixtures" / "platforms" / "sysdig-falco"
GOLDEN = ROOT / "fixtures" / "platforms" / "sysdig"
STATE = ROOT / "fixtures" / "deployment" / "sysdig-falco"
STATE_SCHEMA = ROOT / "schemas" / "sysdig.falco.state.1.0.schema.json"
STATE_INVALID = {"kind-rule.json", "tenant-mismatch.json", "duplicate-key.json", "unsorted.json", "numeric-id.json"}
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
# The Sysdig tenants these fixtures assume platforms/sysdig.toml configures.
TENANTS = frozenset({"sysdig-eu3", "sysdig-us2"})
INVALID = {
    "sysdig-falco-macro-items.toml": "sysdig_falco_config",
    "sysdig-falco-tenants-missing.toml": "sysdig_falco_config",
    "sysdig-falco-unknown-key.toml": "sysdig_falco_config",
    "sysdig-falco-unknown-tenant.toml": "sysdig_falco_tenant",
    "sysdig-falco-name.toml": "falco_definition_name",
    "sysdig-falco-append-condition.toml": "falco_append_condition",
    "sysdig-falco-duplicate.toml": "sysdig_falco_duplicate",
    "sysdig-falco-cycle.toml": "falco_definition_cycle",
    "sysdig-falco-kind-clash.toml": "sysdig_falco_duplicate",
    "sysdig-falco-tenants-empty.toml": "sysdig_falco_config",
    "sysdig-falco-append-empty.toml": "sysdig_falco_config",
}
KEYS = {
    "lists": {"name", "tenants", "description", "items", "append", "enabled"},
    "macros": {"name", "tenants", "description", "condition", "append", "enabled"},
}
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
RESERVED = frozenset(
    {"and", "or", "not", "in", "exists", "val", "contains", "icontains", "startswith", "endswith",
     "glob", "pmatch", "intersects", "regex", "bcontains", "bstartswith", "bendswith"}
)
APPEND_START = re.compile(r"^\s*(and|or)\b")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def check(doc: Any, tenants: frozenset[str] = TENANTS) -> set[str]:
    """The configuration-load codes of sysdig-falco-1.0 that need no Falco parser or tenant."""
    codes: set[str] = set()
    if not isinstance(doc, dict) or not set(doc) <= set(KEYS):
        return {"sysdig_falco_config"}
    seen: dict[tuple[str, str, bool, str], int] = {}
    kinds: dict[tuple[str, str], set[str]] = {}
    for table, entries in doc.items():
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            codes.add("sysdig_falco_config")
            continue
        for entry in entries:
            payload = "items" if table == "lists" else "condition"
            append = entry.get("append", False)
            enabled = entry.get("enabled", True)
            names = entry.get("tenants")
            items = entry.get("items")
            shape = (
                set(entry) <= KEYS[table]
                and isinstance(entry.get("name"), str)
                and isinstance(names, list) and bool(names) and all(isinstance(t, str) for t in names)
                and payload in entry
                and isinstance(append, bool) and isinstance(enabled, bool)
                and isinstance(entry.get("description", ""), str)
            )
            if shape and table == "lists":
                shape = (
                    isinstance(items, list)
                    and all(isinstance(i, (str, int, float)) and not isinstance(i, bool) for i in items)
                    and (bool(items) or not append)
                )
            if shape and table == "macros":
                shape = isinstance(entry["condition"], str) and bool(entry["condition"].strip())
            if not shape:
                codes.add("sysdig_falco_config")
                continue
            name = entry["name"]
            if not NAME.match(name) or name in RESERVED:
                codes.add("falco_definition_name")
            if table == "macros" and append and not APPEND_START.match(entry["condition"]):
                codes.add("falco_append_condition")
            if any(t not in tenants for t in names):
                codes.add("sysdig_falco_tenant")
            if not enabled:
                continue
            for tenant in names:
                key = (table, name, append, tenant)
                seen[key] = seen.get(key, 0) + 1
                kinds.setdefault((name, tenant), set()).add(table)
    if any(count > 1 for count in seen.values()) or any(len(k) > 1 for k in kinds.values()):
        codes.add("sysdig_falco_duplicate")
    if "sysdig_falco_config" not in codes and _has_cycle(doc):
        codes.add("falco_definition_cycle")
    return codes


def _has_cycle(doc: dict[str, Any]) -> bool:
    """Whether, on some tenant, enabled entries name each other in a cycle (macros through
    their conditions, lists through their items)."""
    edges: dict[tuple[str, str], set[str]] = {}
    names: dict[str, set[str]] = {}
    for table, entries in doc.items():
        for entry in entries:
            if not entry.get("enabled", True):
                continue
            for tenant in entry["tenants"]:
                names.setdefault(tenant, set()).add(entry["name"])
    for table, entries in doc.items():
        for entry in entries:
            if not entry.get("enabled", True):
                continue
            words = (
                set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", entry["condition"]))
                if table == "macros"
                else {str(i) for i in entry["items"]}
            )
            for tenant in entry["tenants"]:
                node = (tenant, entry["name"])
                edges.setdefault(node, set()).update(w for w in words if w in names[tenant] and w != entry["name"])
    state: dict[tuple[str, str], int] = {}

    def visit(node: tuple[str, str]) -> bool:
        state[node] = 1
        for name in edges.get(node, ()):
            nxt = (node[0], name)
            if state.get(nxt) == 1 or (state.get(nxt) is None and visit(nxt)):
                return True
        state[node] = 2
        return False

    return any(state.get(node) is None and visit(node) for node in list(edges))


def _toml(name: str) -> dict[str, Any]:
    return tomllib.loads(_read(FIXTURES / "valid" / name))


def _golden(name: str) -> dict[str, Any]:
    return json.loads(_read(GOLDEN / name))


def _joined(condition: str) -> str:
    return " ".join(condition.split())


class SpecTests(unittest.TestCase):
    def test_frontmatter_and_sections(self) -> None:
        text = _read(SPEC)
        for line in ("spec: sysdig-falco", 'version: "1.4"', "schema_id: sysdig.falco::1.0", "status: normative", "supersedes: ../objects/falco-1.0.md"):
            self.assertIn(line, text)
        self.assertEqual(re.findall(r"^## (.+)$", text, flags=re.MULTILINE), SECTIONS)

    def test_the_object_family_is_withdrawn(self) -> None:
        self.assertIn("status: deprecated", _read(OLD))
        for path in (ROOT / "fixtures" / "valid", ROOT / "fixtures" / "invalid"):
            self.assertEqual(sorted(p.name for p in path.glob("falco-*")), [])
        self.assertFalse((ROOT / "schemas" / "pins" / "falco.toml").exists())
        self.assertNotIn("objects/falco-definitions", _read(ROOT / "specs" / "workspace.md").split("## History")[0])

    def test_constraint_table_matches_the_fixtures(self) -> None:
        section = _read(SPEC).split("### Constraints", 1)[1].split("### Resolution", 1)[0]
        codes = re.findall(r"^\| `([a-z_]+)` \|", section, flags=re.MULTILINE)
        self.assertEqual(set(INVALID.values()) | {"falco_definition_cycle"}, set(codes))

    def test_every_code_is_in_the_diagnostics(self) -> None:
        text = _read(SPEC)
        diagnostics = text.split("### Diagnostics", 1)[1].split("## Relationships", 1)[0]
        for code in sorted(set(re.findall(r"`((?:sysdig_falco|falco_definition|falco_append)_[a-z_]+)`", text))):
            self.assertIn(f"| `{code}` |", diagnostics, code)

    def test_listed(self) -> None:
        self.assertIn("[specs/platforms/sysdig-falco-1.0.md](specs/platforms/sysdig-falco-1.0.md)", _read(ROOT / "SPECS.md"))
        self.assertIn("[0029](0029-falco-definitions.md)", _read(ROOT / "rfcs" / "README.md"))

    def test_example_is_the_complete_fixture(self) -> None:
        (block,) = re.findall(r"```toml\n(.*?)```", _read(SPEC).split("## Examples", 1)[1], flags=re.S)
        self.assertEqual(tomllib.loads(block), _toml("sysdig-falco.toml"))


class FixtureTests(unittest.TestCase):
    def test_valid(self) -> None:
        for path in sorted((FIXTURES / "valid").glob("*.toml")):
            with self.subTest(name=path.name):
                self.assertEqual(check(tomllib.loads(_read(path))), set())

    def test_invalid(self) -> None:
        self.assertEqual(sorted(p.name for p in (FIXTURES / "invalid").glob("*.toml")), sorted(INVALID))
        for name, code in INVALID.items():
            with self.subTest(name=name):
                text = _read(FIXTURES / "invalid" / name)
                self.assertTrue(text.splitlines()[0].startswith(f"# {code}:"))
                self.assertEqual(check(tomllib.loads(text)), {code})

    def test_complete_fixture_has_every_key(self) -> None:
        doc = _toml("sysdig-falco.toml")
        self.assertEqual(set(doc["lists"][0]), KEYS["lists"])
        self.assertEqual(set(doc["macros"][0]), KEYS["macros"])

    def test_one_name_on_disjoint_tenants(self) -> None:
        doc = _toml("sysdig-falco-split.toml")
        self.assertEqual({e["name"] for e in doc["lists"]}, {"trusted_registries"})
        self.assertEqual(check(doc), set())
        # The disabled entry is absent; enabled, it duplicates the eu3 base.
        doc["lists"][2]["enabled"] = True
        self.assertEqual(check(doc), {"sysdig_falco_duplicate"})

    def test_a_macro_and_a_list_share_no_name_on_a_tenant(self) -> None:
        doc = {
            "lists": [{"name": "shared", "tenants": ["sysdig-eu3"], "items": ["a"]}],
            "macros": [{"name": "shared", "tenants": ["sysdig-us2"], "condition": "proc.name = a"}],
        }
        self.assertEqual(check(doc), set())
        doc["macros"][0]["tenants"] = ["sysdig-eu3"]
        self.assertEqual(check(doc), {"sysdig_falco_duplicate"})

    def test_a_base_and_its_append_share_a_tenant(self) -> None:
        doc = {
            "macros": [
                {"name": "m", "tenants": ["sysdig-eu3"], "condition": "proc.name = a"},
                {"name": "m", "tenants": ["sysdig-eu3"], "condition": "or proc.name = b", "append": True},
            ]
        }
        self.assertEqual(check(doc), set())


class GoldenTests(unittest.TestCase):
    def test_list_create_and_update(self) -> None:
        entry = _toml("sysdig-falco.toml")["lists"][0]
        create = _golden("sysdig-falco-list.create.api.json")
        self.assertEqual((create["method"], create["path"]), ("POST", "/api/secure/falco/lists"))
        self.assertEqual(create["body"], {"name": entry["name"], "append": entry["append"], "items": {"items": entry["items"]}})
        update = _golden("sysdig-falco-list.update.api.json")
        self.assertEqual(update["method"], "PUT")
        self.assertEqual(update["path"], f"/api/secure/falco/lists/{update['body']['id']}")
        sent = dict(update["body"])
        self.assertIsInstance(sent.pop("version"), int)
        sent.pop("id")
        self.assertEqual(sent, create["body"])

    def test_macro_append_create(self) -> None:
        entry = _toml("sysdig-falco.toml")["macros"][0]
        create = _golden("sysdig-falco-macro-append.create.api.json")
        self.assertEqual((create["method"], create["path"]), ("POST", "/api/secure/falco/macros"))
        self.assertEqual(
            create["body"],
            {"name": entry["name"], "append": True, "condition": {"condition": _joined(entry["condition"])}},
        )
        # Definitions are deployed, not expanded: the list keeps its name.
        self.assertIn("(ci_runners)", create["body"]["condition"]["condition"])

    def test_nothing_but_the_payload_is_sent(self) -> None:
        for name in ("sysdig-falco-list.create.api.json", "sysdig-falco-macro-append.create.api.json"):
            body = _golden(name)["body"]
            self.assertFalse({"tenants", "description", "enabled"} & set(body), name)


def state_problems(path: Path) -> list[str]:
    """What a reader of .opentide/states/sysdig-falco/<tenant>.json refuses (deployment_state_shape)."""
    text = _read(path)
    doc = json.loads(text)
    problems = [e.message for e in jsonschema.Draft202012Validator(json.loads(_read(STATE_SCHEMA))).iter_errors(doc)]
    if problems:
        return problems
    if doc["tenant"] != path.stem:
        problems.append("tenant differs from the file's stem")
    keys = [(e["kind"], e["name"], e["append"]) for e in doc["entries"]]
    if len(keys) != len(set(keys)):
        problems.append("a (kind, name, append) appears twice")
    if keys != sorted(keys):
        problems.append("entries are not sorted by kind, name, append")
    if json.dumps(doc, indent=2, sort_keys=True) + "\n" != text:
        problems.append("not in canonical form")
    return problems


class StateTests(unittest.TestCase):
    def test_valid(self) -> None:
        paths = sorted((STATE / "valid").glob("*.json"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(name=path.name):
                self.assertEqual(state_problems(path), [])

    def test_invalid(self) -> None:
        self.assertEqual({p.name for p in (STATE / "invalid").glob("*.json")}, STATE_INVALID)
        for path in sorted((STATE / "invalid").glob("*.json")):
            with self.subTest(name=path.name):
                self.assertNotEqual(state_problems(path), [])

    def test_spec_example_is_valid(self) -> None:
        section = _read(SPEC).split("#### Deployment state", 1)[1]
        (block,) = re.findall(r"```json\n(.*?)```", section.split("####", 1)[0], flags=re.S)
        doc = json.loads(block)
        jsonschema.Draft202012Validator(json.loads(_read(STATE_SCHEMA))).validate(doc)

    def test_deployment_state_documents_the_file(self) -> None:
        text = _read(ROOT / "specs" / "deployment-state.md")
        self.assertIn(".opentide/states/sysdig-falco/<tenant>.json", text)
        self.assertIn("sysdig.falco.state::1.0", text)
        self.assertIn(".opentide/states/sysdig-falco/", _read(ROOT / "specs" / "workspace.md"))


class RfcTests(unittest.TestCase):
    def _section(self, words: str) -> str:
        text = _read(RFC)
        match = re.search(rf"^### \d+\. [^\n]*{words}[^\n]*$", text, flags=re.MULTILINE | re.IGNORECASE)
        self.assertIsNotNone(match, words)
        rest = text[match.end():]
        stop = re.search(r"^#{1,3} ", rest, flags=re.MULTILINE)
        return rest[: stop.start()] if stop else rest

    def test_files_equal_the_fixtures(self) -> None:
        for words, name in (("complete block", "sysdig-falco.toml"), ("minimal block", "sysdig-falco-minimal.toml")):
            with self.subTest(words=words):
                blocks = [tomllib.loads(b) for b in re.findall(r"```toml\n(.*?)```", self._section(words), flags=re.S)]
                self.assertIn(_toml(name), blocks)

    def test_rule_blocks_name_the_definitions(self) -> None:
        blocks = [yaml.safe_load(b) for b in re.findall(r"```yaml\n(.*?)```", self._section("complete block"), flags=re.S)]
        (rule,) = [b for b in blocks if isinstance(b, dict) and "configurations" in b]
        self.assertIn("ci_runners", rule["configurations"]["sysdig"]["condition"])

    def test_requests_equal_the_goldens(self) -> None:
        shown = [json.loads(b) for b in re.findall(r"```json\n(.*?)```", self._section("request"), flags=re.S)]
        for name in ("sysdig-falco-list.create.api.json", "sysdig-falco-macro-append.create.api.json", "sysdig-falco-list.update.api.json"):
            with self.subTest(golden=name):
                self.assertIn(_golden(name), shown)

    def test_every_spec_code_has_a_row(self) -> None:
        codes = set(re.findall(r"`((?:sysdig_falco|falco_definition|falco_append)_[a-z_]+)`", _read(SPEC)))
        section = self._section("validation")
        for code in sorted(codes):
            self.assertIn(f"`{code}`", section, code)


if __name__ == "__main__":
    unittest.main()
