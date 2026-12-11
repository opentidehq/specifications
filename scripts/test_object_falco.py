#!/usr/bin/env python3
"""specs/objects/falco-1.0.md (draft), its fixtures and request goldens, and RFC 0029."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from typing import Any

import yaml

from object_fixtures import EXPECTED_INVALID_CODES, load_vocabularies, validate_fixture_file

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "objects" / "falco-1.0.md"
RFC = ROOT / "rfcs" / "0029-falco-definitions.md"
FIXTURES = ROOT / "fixtures"
GOLDEN = FIXTURES / "platforms" / "sysdig"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
INVALID = {
    "falco-two-kinds.yaml": "falco_definition_kind",
    "falco-definition-name.yaml": "falco_definition_name",
    "falco-append-condition.yaml": "falco_append_condition",
    "falco-platform-key.yaml": "falco_definition_platform",
    "falco-platform-other.yaml": "falco_definition_platform",
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _yaml(name: str) -> dict[str, Any]:
    return yaml.safe_load(_read(FIXTURES / "valid" / name))


def _golden(name: str) -> dict[str, Any]:
    return json.loads(_read(GOLDEN / name))


class SpecTests(unittest.TestCase):
    def test_frontmatter_and_sections(self) -> None:
        text = _read(SPEC)
        self.assertIn("schema_id: falco::1.0", text)
        self.assertIn("status: draft", text)
        self.assertEqual(re.findall(r"^## (.+)$", text, flags=re.MULTILINE), SECTIONS)

    def test_constraint_table_matches_the_fixtures(self) -> None:
        section = _read(SPEC).split("### Constraints", 1)[1].split("Workspace checks", 1)[0]
        codes = re.findall(r"^\| `([a-z_]+)` \|", section, flags=re.MULTILINE)
        self.assertEqual(sorted(codes), sorted(set(INVALID.values())))

    def test_listed(self) -> None:
        self.assertIn("[specs/objects/falco-1.0.md](specs/objects/falco-1.0.md)", _read(ROOT / "SPECS.md"))
        self.assertIn("[0029](0029-falco-definitions.md)", _read(ROOT / "rfcs" / "README.md"))


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(ROOT / "vocabularies")

    def test_valid(self) -> None:
        for name in ("falco-macro-append-1.0.yaml", "falco-macro-1.0.yaml", "falco-list-1.0.yaml"):
            with self.subTest(name=name):
                self.assertEqual(validate_fixture_file(FIXTURES / "valid" / name, self.vocabs), [])

    def test_invalid(self) -> None:
        for name, code in INVALID.items():
            with self.subTest(name=name):
                path = FIXTURES / "invalid" / name
                self.assertEqual(EXPECTED_INVALID_CODES[name], code)
                self.assertTrue(_read(path).splitlines()[0].startswith(f"# {code}:"))
                self.assertEqual({e.code for e in validate_fixture_file(path, self.vocabs)}, {code})

    def test_complete_object_has_every_key(self) -> None:
        doc = _yaml("falco-macro-append-1.0.yaml")
        self.assertEqual(set(doc["falco"]), {"macro", "append", "condition"})
        self.assertEqual(set(doc["configurations"]["sysdig"]), {"enabled", "status", "tenants", "flags"})


class GoldenTests(unittest.TestCase):
    def test_list_create_and_update(self) -> None:
        body = _yaml("falco-list-1.0.yaml")["falco"]
        create = _golden("falco-list-1.0.create.api.json")
        self.assertEqual((create["method"], create["path"]), ("POST", "/api/secure/falco/lists"))
        self.assertEqual(create["body"], {"name": body["list"], "append": False, "items": {"items": body["items"]}})
        update = _golden("falco-list-1.0.update.api.json")
        self.assertEqual(update["method"], "PUT")
        self.assertEqual(update["path"], f"/api/secure/falco/lists/{update['body']['id']}")
        sent = dict(update["body"])
        self.assertIsInstance(sent.pop("version"), int)
        sent.pop("id")
        self.assertEqual(sent, create["body"])

    def test_macro_append_create(self) -> None:
        body = _yaml("falco-macro-append-1.0.yaml")["falco"]
        create = _golden("falco-macro-append-1.0.create.api.json")
        self.assertEqual((create["method"], create["path"]), ("POST", "/api/secure/falco/macros"))
        self.assertEqual(
            create["body"],
            {"name": body["macro"], "append": True, "condition": {"condition": " ".join(body["condition"].split())}},
        )
        # Workspace definitions are deployed, not expanded: the list keeps its name.
        self.assertIn("(ci_runners)", create["body"]["condition"]["condition"])


class RfcTests(unittest.TestCase):
    def _section(self, words: str) -> str:
        text = _read(RFC)
        match = re.search(rf"^### \d+\. [^\n]*{words}[^\n]*$", text, flags=re.MULTILINE | re.IGNORECASE)
        self.assertIsNotNone(match, words)
        rest = text[match.end():]
        stop = re.search(r"^#{1,3} ", rest, flags=re.MULTILINE)
        return rest[: stop.start()] if stop else rest

    def test_objects_equal_the_fixtures(self) -> None:
        for words, name in (("complete block", "falco-macro-append-1.0.yaml"), ("minimal block", "falco-macro-1.0.yaml")):
            with self.subTest(words=words):
                blocks = [yaml.safe_load(b) for b in re.findall(r"```yaml\n(.*?)```", self._section(words), flags=re.S)]
                doc = _yaml(name)
                self.assertIn(doc, blocks)
                self.assertIn({"configurations": doc["configurations"]}, blocks)

    def test_requests_equal_the_goldens(self) -> None:
        shown = [json.loads(b) for b in re.findall(r"```json\n(.*?)```", self._section("request"), flags=re.S)]
        for name in ("falco-list-1.0.create.api.json", "falco-macro-append-1.0.create.api.json", "falco-list-1.0.update.api.json"):
            with self.subTest(golden=name):
                self.assertIn(_golden(name), shown)

    def test_every_spec_code_has_a_row(self) -> None:
        codes = set(re.findall(r"`(falco_definition_[a-z_]+|sysdig_falco_[a-z_]+|falco_append_condition)`", _read(SPEC)))
        section = self._section("validation")
        for code in sorted(codes):
            self.assertIn(f"`{code}`", section, code)


if __name__ == "__main__":
    unittest.main()
