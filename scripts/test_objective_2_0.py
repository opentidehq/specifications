#!/usr/bin/env python3
"""Consistency tests for specs/objects/objective-2.0.md.

`migrate` below is a reference migration from objective::1.x, not the opentide
implementation. It must reproduce fixtures/migration/objective-2.0/, written by
hand from the spec. The workspaces of RFC 0011 are then read with their
objectives migrated, all of them and one at a time: coverage, relations and
diagnostics must be the ones of expected.json, under the names of 2.0.
"""

from __future__ import annotations

import copy
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml

from object_fixtures import OBJECTIVE_SHAPES, load_vocabularies, validate_fixture_file
from test_rfc_0011 import CODES_2_0, Workspace, _section, _table_codes

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "objects" / "objective-2.0.md"
FIXTURES = ROOT / "fixtures"
MIGRATION = FIXTURES / "migration" / "objective-2.0"
REUSE = FIXTURES / "cross-object" / "signal-reuse"
VOCABS = load_vocabularies(ROOT / "vocabularies")


def load(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def migrate(old: dict[str, Any]) -> dict[str, Any]:
    """The objective::2.0 document of an objective::1.x one."""
    doc = copy.deepcopy(old)
    if doc["metadata"]["schema"] == "objective::2.0":
        return doc
    doc["metadata"]["schema"] = "objective::2.0"
    body = doc["objective"]
    body["requirements"] = [_requirement(entry) for entry in body.pop("signals")]
    return doc


def _requirement(entry: dict[str, Any]) -> dict[str, Any]:
    signal = {key: entry.pop(key) for key in ("severity", "entities") if key in entry}
    if signal:
        entry["signal"] = signal
    data = entry.get("data")
    if isinstance(data, dict) and "requirements" in data:
        data["description"] = data.pop("requirements")
    return entry


def codes(doc: dict[str, Any]) -> list[tuple[str, str]]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "probe.yaml"
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        return [(error.code, error.path) for error in validate_fixture_file(path, VOCABS)]


class Migration(unittest.TestCase):
    EXPECTED = json.loads((MIGRATION / "expected.json").read_text(encoding="utf-8"))

    def test_goldens(self) -> None:
        names = {path.name for path in (MIGRATION / "before").glob("*.yaml")}
        self.assertTrue(names)
        self.assertEqual(names, {path.name for path in (MIGRATION / "after").glob("*.yaml")})
        for name in sorted(names):
            before, after = MIGRATION / "before" / name, MIGRATION / "after" / name
            with self.subTest(name):
                self.assertEqual(validate_fixture_file(before, VOCABS), [])
                self.assertEqual(validate_fixture_file(after, VOCABS), [])
                self.assertEqual(migrate(load(before)), load(after))
                self.assertEqual(migrate(load(after)), load(after))

    def test_needs_person(self) -> None:
        """Valid as declared, and an error on 2.0: the migration stops at that field."""
        names = {path.name for path in (MIGRATION / "needs-person").glob("*.yaml")}
        self.assertEqual(names, set(self.EXPECTED["needs_person"]))
        for name, at in self.EXPECTED["needs_person"].items():
            with self.subTest(name):
                path = MIGRATION / "needs-person" / name
                self.assertEqual(validate_fixture_file(path, VOCABS), [])
                self.assertEqual(codes(migrate(load(path))), [("invalid_uuid", at)])

    def test_every_valid_objective_migrates(self) -> None:
        found = 0
        for path in sorted(FIXTURES.rglob("*.yaml")):
            if "invalid" in path.parts or "needs-person" in path.parts:
                continue
            doc = load(path)
            if not isinstance(doc, dict) or "objective" not in doc:
                continue
            found += 1
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                self.assertEqual(codes(migrate(doc)), [])
        self.assertGreater(found, 5)


class Shape(unittest.TestCase):
    def test_every_legacy_key_is_reported(self) -> None:
        path = FIXTURES / "invalid" / "objective-2.0-legacy-keys.yaml"
        found = [(error.code, error.path) for error in validate_fixture_file(path, VOCABS)]
        entry = "objective.requirements[0]"
        expected = ["objective.signals", f"{entry}.entities", f"{entry}.severity", f"{entry}.data.requirements"]
        self.assertCountEqual(found, [("unknown_key", at) for at in expected])

    def test_signal_and_data_are_complete(self) -> None:
        for at in ("signal.severity", "signal.entities", "data.availability", "data.description", "signal", "data"):
            doc = load(FIXTURES / "valid" / "objective-2.0.yaml")
            target = doc["objective"]["requirements"][1]
            *parents, key = at.split(".")
            for parent in parents:
                target = target[parent]
            del target[key]
            with self.subTest(at):
                self.assertEqual(codes(doc), [("missing_field", f"objective.requirements[1].{at}")])


class MigratedWorkspaces(unittest.TestCase):
    """RFC 0011's workspaces, with some or all of their objectives on 2.0."""

    EXPECTED = json.loads((REUSE / "expected.json").read_text(encoding="utf-8"))

    def variants(self, name: str) -> list[tuple[str, Workspace, set[str]]]:
        root = REUSE / name
        # objective::1.0 does not check what 2.0 does, so only its valid files keep their diagnostics.
        movable = [
            path
            for path in sorted((root / "objectives").glob("*.yaml"))
            if name == "valid" or load(path)["metadata"]["schema"] == "objective::1.1"
        ]
        self.assertGreater(len(movable), 1)
        out = []
        for label, chosen in [("all", movable), *((path.name, [path]) for path in movable)]:
            with tempfile.TemporaryDirectory() as tmp:
                copied = Path(tmp) / name
                shutil.copytree(root, copied)
                for path in chosen:
                    target = copied / path.relative_to(root)
                    target.write_text(yaml.safe_dump(migrate(load(path))), encoding="utf-8")
                moved = {path.relative_to(root).as_posix() for path in chosen}
                out.append((label, Workspace(copied), moved))
        return out

    def renamed(self, diagnostics: list[dict[str, str]], moved: set[str]) -> list[dict[str, str]]:
        return [
            {
                "file": entry["file"],
                "path": entry["path"].replace("objective.signals", "objective.requirements"),
                "code": CODES_2_0.get(entry["code"], entry["code"]),
            }
            if entry["file"] in moved
            else entry
            for entry in diagnostics
        ]

    def test_nothing_changes_but_the_names(self) -> None:
        for name in ("valid", "invalid"):
            expected = self.EXPECTED[name]
            for label, workspace, moved in self.variants(name):
                with self.subTest(workspace=name, migrated=label):
                    self.assertEqual(workspace.diagnostics, self.renamed(expected["diagnostics"], moved))
                    effective = {
                        doc["metadata"]["uuid"].lower(): workspace.effective_entries(doc)
                        for _, doc in workspace.objectives()
                    }
                    self.assertEqual(effective, expected["effective_signals"])
                    relations = {
                        doc["metadata"]["uuid"].lower(): workspace.relations(doc) for _, doc in workspace.docs
                    }
                    self.assertEqual(relations, expected["misp_relations"])
                    if name == "valid":
                        coverage = {rule["metadata"]["uuid"]: workspace.coverage(rule) for rule in workspace.rules()}
                        self.assertEqual(coverage, expected["coverage"])
                        self.assertEqual(workspace.implements(), expected["implements"])


class SpecText(unittest.TestCase):
    spec = SPEC.read_text(encoding="utf-8")

    def test_example_is_the_fixture(self) -> None:
        example = re.search(r"```yaml\n(.*?)```", _section(self.spec, "Examples"), re.S)
        assert example
        self.assertEqual(example.group(1), (FIXTURES / "valid" / "objective-2.0.yaml").read_text(encoding="utf-8"))

    def test_codes(self) -> None:
        validation = (ROOT / "specs" / "validation.md").read_text(encoding="utf-8")
        listed = _table_codes(_section(validation, "Requirement bindings (`objective::2.0`)"))
        ours = [CODES_2_0.get(code, code) for code in _table_codes(_section(validation, "Signal bindings"))]
        self.assertEqual(listed, [code for code in ours if code != "binding_requires_1_1"])
        requirements = _section(self.spec, "Requirements")
        for code in listed:
            self.assertIn(f"`{code}`", requirements, code)

    def test_definition_table_is_the_shape(self) -> None:
        shape = OBJECTIVE_SHAPES["objective::2.0"]
        table = _section(self.spec, "`requirements[]` definition (DetectionRequirement)")
        rows = re.findall(r"^\| `(\w+)` \| [^|]+ \| (yes|no) \|", table, re.M)
        self.assertEqual({name for name, _ in rows}, set(shape.fields))
        self.assertEqual({name for name, needed in rows if needed == "yes"}, set(shape.required))


if __name__ == "__main__":
    unittest.main()
