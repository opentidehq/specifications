"""The limits of specs/platforms/sentinel-1.0.md, as the fixture checker applies them."""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any

from object_fixtures import EXPECTED_INVALID_CODES, load_vocabularies, validate_fixture_file, validate_sentinel_block

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


def _entity(identifiers: int) -> dict[str, Any]:
    return {"entity": "Host", "mappings": [{"identifier": f"I{n}", "column": "C"} for n in range(identifiers)]}


def _details(keys: list[str]) -> dict[str, Any]:
    return {"alert": {"custom_details": [{"key": key, "column": "C"} for key in keys]}}


class LimitTests(unittest.TestCase):
    def _found(self, block: dict[str, Any]) -> list[tuple[str, str]]:
        return [(error.code, error.path) for error in validate_sentinel_block(block)]

    def test_fixtures(self) -> None:
        vocabs = load_vocabularies(ROOT / "vocabularies")
        self.assertEqual(validate_fixture_file(FIXTURES / "platforms" / "sentinel.yaml", vocabs), [])
        for name in (
            "rule-sentinel-entity-mappings.yaml",
            "rule-sentinel-entity-identifiers.yaml",
            "rule-sentinel-custom-details-limit.yaml",
        ):
            errors = validate_fixture_file(FIXTURES / "invalid" / name, vocabs)
            self.assertEqual([error.code for error in errors], [EXPECTED_INVALID_CODES[name]], name)

    def test_entities(self) -> None:
        code, base = "sentinel_entity_mapping_limit", "configurations.sentinel.entities"
        self.assertEqual(self._found({"entities": [_entity(3)] * 10}), [])
        self.assertEqual(self._found({"entities": [_entity(3)] * 11}), [(code, base)])
        self.assertEqual(self._found({"entities": [_entity(3), _entity(4)]}), [(code, f"{base}.1.mappings")])

    def test_custom_details(self) -> None:
        keys = [f"D{n}" for n in range(20)]
        self.assertEqual(self._found(_details(keys)), [])
        self.assertEqual(self._found(_details([*keys, "D0"])), [])
        self.assertEqual(
            self._found(_details([*keys, "D20"])),
            [("sentinel_custom_details_limit", "configurations.sentinel.alert.custom_details")])


if __name__ == "__main__":
    unittest.main()
