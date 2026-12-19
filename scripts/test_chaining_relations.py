#!/usr/bin/env python3
"""Tests for the chaining relation rename `preceeds` -> `precedes` (chaining_relations::2.0, threat::1.1)."""

from __future__ import annotations

import subprocess
import tomllib
import unittest
from pathlib import Path

from object_fixtures import (
    load_vocabularies,
    load_yaml,
    validate_fixture_file,
    validate_threat,
)

ROOT = Path(__file__).resolve().parents[1]
VOCAB_DIR = ROOT / "vocabularies"
FIXTURES = ROOT / "fixtures"

# The misspelling is documented, as deprecated, only in these files.
MISSPELLING_ALLOWED = {
    "CHANGELOG.md",
    "SPECS.md",
    "site/index.md",
    "rfcs/0009-machine-readable-vocabulary-contract.md",
    "scripts/object_fixtures.py",
    "scripts/test_chaining_relations.py",
    "scripts/validate.py",
    "schemas/pins/threat.toml",
    "specs/objects/threat-1.0.md",
    "specs/objects/threat-1.1.md",
    "specs/validation.md",
    "vocabularies/chaining_relations.vocab.toml",
    "fixtures/valid/threat-chaining-preceeds-1.0.yaml",
    "fixtures/invalid/threat-chaining-preceeds-1.1.yaml",
}
MISSPELLING = "pre" + "ceeds"


def codes(errors) -> set[str]:
    return {item.code for item in errors}


class ChainingContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(VOCAB_DIR)
        cls.chaining = cls.vocabs["chaining_relations"]
        cls.pins = tomllib.loads((ROOT / "schemas" / "pins" / "threat.toml").read_text(encoding="utf-8"))

    def test_rename_follows_the_per_key_lifecycle(self) -> None:
        doc = tomllib.loads((VOCAB_DIR / "chaining_relations.vocab.toml").read_text(encoding="utf-8"))
        keys = {entry["name"]: entry for entry in doc["keys"]}
        self.assertEqual(keys[MISSPELLING]["version"], "1.0")
        self.assertEqual(keys[MISSPELLING]["removed"], "2.0")
        self.assertEqual(keys["precedes"]["version"], "2.0")
        self.assertNotIn("removed", keys["precedes"])

    def test_contract_1_0_keeps_the_misspelling_only(self) -> None:
        names = self.chaining.resolve((1, 0)).identities()
        self.assertIn(MISSPELLING, names)
        self.assertNotIn("precedes", names)

    def test_contract_2_0_has_precedes_only(self) -> None:
        names = self.chaining.resolve((2, 0)).identities()
        self.assertIn("precedes", names)
        self.assertNotIn(MISSPELLING, names)

    def test_every_other_relation_is_in_both_contracts(self) -> None:
        before = self.chaining.resolve((1, 0)).identities() - {MISSPELLING}
        after = self.chaining.resolve((2, 0)).identities() - {"precedes"}
        self.assertEqual(before, after)
        self.assertEqual(len(before), 6)

    def test_scoped_forms_resolve(self) -> None:
        v2 = self.chaining.resolve((2, 0))
        self.assertTrue(v2.has_scoped("sequence::precedes"))
        self.assertFalse(v2.has_scoped("support::precedes"))
        self.assertTrue(self.chaining.resolve((1, 0)).has_scoped(f"sequence::{MISSPELLING}"))

    def test_only_the_chaining_pin_moves_between_threat_revisions(self) -> None:
        old, new = self.pins["threat::1.0"], self.pins["threat::1.1"]
        self.assertEqual(old["threat.chaining"], "chaining_relations::1.0")
        self.assertEqual(new["threat.chaining"], "chaining_relations::2.0")
        self.assertEqual(
            {k: v for k, v in old.items() if k != "threat.chaining"},
            {k: v for k, v in new.items() if k != "threat.chaining"},
        )


class ChainingFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(VOCAB_DIR)

    def check(self, kind: str, name: str):
        return validate_fixture_file(FIXTURES / kind / name, self.vocabs)

    def test_scoped_relations_are_valid_on_1_1(self) -> None:
        self.assertEqual(self.check("valid", "threat-1.1.yaml"), [])

    def test_bare_shorthand_is_valid_on_1_1(self) -> None:
        self.assertEqual(self.check("valid", "threat-chaining-bare.yaml"), [])

    def test_deprecated_spelling_still_validates_on_1_0(self) -> None:
        self.assertEqual(self.check("valid", "threat-chaining-preceeds-1.0.yaml"), [])

    def test_removed_spelling_is_rejected_on_1_1(self) -> None:
        errors = self.check("invalid", "threat-chaining-preceeds-1.1.yaml")
        self.assertEqual(codes(errors), {"chaining_relation_unknown"})
        self.assertIn("precedes", errors[0].message)

    def test_precedes_is_not_a_1_0_relation(self) -> None:
        doc = load_yaml(FIXTURES / "valid" / "threat-1.1.yaml")
        doc["metadata"]["schema"] = "threat::1.0"
        self.assertEqual(codes(validate_threat(doc, self.vocabs)), {"chaining_relation_unknown"})

    def test_wrong_stage_is_rejected(self) -> None:
        errors = self.check("invalid", "threat-chaining-wrong-stage.yaml")
        self.assertEqual(codes(errors), {"chaining_relation_unknown"})

    def test_entry_shape(self) -> None:
        doc = load_yaml(FIXTURES / "valid" / "threat-1.1.yaml")
        doc["threat"]["chaining"] = [{"vector": "not-a-uuid", "relation": "succeeds", "weight": 1}]
        self.assertEqual(codes(validate_threat(doc, self.vocabs)), {"invalid_uuid", "chaining_entry_invalid"})


class MisspellingTests(unittest.TestCase):
    def test_the_misspelling_is_only_documented_as_deprecated(self) -> None:
        tracked = subprocess.run(
            ["git", "grep", "--untracked", "-l", "-I", MISSPELLING],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.split()
        self.assertEqual(sorted(set(tracked) - MISSPELLING_ALLOWED), [])


if __name__ == "__main__":
    unittest.main()
