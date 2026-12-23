#!/usr/bin/env python3
"""Tests for specs/contracts.md: its fixtures, its examples, and those of RFC 0040."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import contract_syntax as contracts

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "contracts"
SPEC = (ROOT / "specs" / "contracts.md").read_text(encoding="utf-8")
RFC = (ROOT / "rfcs" / "0040-query-contracts.md").read_text(encoding="utf-8")

CONSTRAINTS = {
    "comment-key.yaml": [("contract_syntax", "rule.detection.sentinel.query")],
    "cut-by-hash.yaml": [("contract_syntax", "rule.contract.spec.ticket(e)")],
    "hidden-comment.yaml": [("contract_syntax", "rule.contract.spec.shell(e)")],
    "incomplete-entries.yaml": [
        ("unknown_key", "rule.contract.tests"),
        ("contract_syntax", "rule.contract.assume[0].of"),
        ("missing_field", "rule.contract.assume[0].source"),
        ("invalid_type", "rule.contract.ensures"),
        ("missing_field", "rule.contract.accept[0].expires"),
    ],
    "leading-not.yaml": [("contract_syntax", "rule.contract.ensures[0]")],
    "name-taken.yaml": [
        ("contract_name_taken", "rule.contract.context.window"),
        ("contract_name_taken", "rule.contract.spec.failed(x)"),
        ("contract_name_taken", "rule.contract.spec.user(e)"),
    ],
    "quoted-formula.yaml": [
        ("contract_syntax", "rule.contract.spec.shell(e)"),
        ("contract_syntax", "rule.contract.ensures[0]"),
    ],
    "reads-query.yaml": [
        ("contract_circular", "rule.contract.spec.listed(e)"),
        ("contract_circular", "rule.contract.assume[0].holds"),
    ],
    "unbound-names.yaml": [
        ("contract_unbound_name", "rule.contract.accept[0].platform"),
        ("contract_unbound_name", "rule.contract.accept[0].obligation"),
        ("contract_unbound_name", "rule.contract.proof.by.only(shell)"),
        ("contract_unbound_name", "rule.contract.proof.invariants.counted"),
    ],
    "undeclared-tuning.yaml": [("exclusion_undeclared", "rule.detection.sentinel.query")],
    "waived-refutation.yaml": [("contract_accept_refuted", "rule.contract.accept[0].verdict")],
}


def examples(document: str) -> list[str]:
    """The document's YAML blocks, without the ones that show a shape in capitals."""
    blocks = re.findall(r"^```yaml\n(.*?)^```", document, re.S | re.M)
    return [block for block in blocks if "FORMULA" not in block]


def codes(text: str) -> list[tuple[str, str]]:
    return [(error.code, error.path) for error in contracts.check(text)]


class ContractTests(unittest.TestCase):
    def test_valid_fixtures(self) -> None:
        paths = sorted((FIXTURES / "valid").glob("*.yaml"))
        self.assertTrue(paths)
        for path in paths:
            self.assertEqual(codes(path.read_text(encoding="utf-8")), [], path.name)

    def test_invalid_fixtures_report_their_codes(self) -> None:
        found = {path.name: codes(path.read_text(encoding="utf-8")) for path in sorted((FIXTURES / "invalid").glob("*.yaml"))}
        self.assertEqual(found, CONSTRAINTS)

    def test_examples_of_the_spec_and_the_rfc(self) -> None:
        for name, document in (("specs/contracts.md", SPEC), ("RFC 0040", RFC)):
            blocks = examples(document)
            self.assertTrue(blocks, name)
            for block in blocks:
                self.assertEqual(codes(block), [], f"{name}: {block[:80]}")

    def test_the_reader_knows_the_keys_the_spec_shows(self) -> None:
        shape = SPEC.split("### Where a contract lives", 1)[1].split("```yaml\n", 1)[1].split("```", 1)[0]
        contract, detection = shape.split("  contract:\n", 1)[1].split("  detection:\n", 1)
        self.assertEqual(tuple(re.findall(r"^    (\w+):", contract, re.M)), contracts.CONTRACT_KEYS)
        self.assertEqual(tuple(re.findall(r"^        (\w+):", detection.split("contract:", 1)[1], re.M)), contracts.BLOCK_KEYS)
        for key, expected in (("assume", contracts.ASSUME_KEYS), ("accept", contracts.ACCEPT_KEYS)):
            entry = re.split(r"^    \w", contract.split(f"    {key}:", 1)[1], maxsplit=1, flags=re.M)[0]
            self.assertEqual(tuple(re.findall(r"^      [- ] (\w+):", entry, re.M)), expected)

    def test_every_code_is_in_the_rfc_table(self) -> None:
        table = set(re.findall(r"^\| `(\w+)` \|", RFC, re.M))
        reported = {code for errors in CONSTRAINTS.values() for code, _ in errors if code.startswith(("contract_", "exclusion_"))}
        self.assertLessEqual(reported, table)

    def test_yaml_cannot_change_a_formula(self) -> None:
        for value in ("!present(e.user.name)", "!present(x) && y", "&a exact(b)", "'exact(b)'", '"exact(b)"', 'f("a #1")', "[a, b]"):
            found = codes(f"rule:\n  contract:\n    ensures:\n      - {value}\n")
            self.assertIn("contract_syntax", [code for code, _ in found], value)
        block = "rule:\n  contract:\n    ensures:\n      - |\n        !present(x) && f(y) == \"a #1: b\"   // both\n"
        self.assertEqual(codes(block), [])


if __name__ == "__main__":
    unittest.main()
