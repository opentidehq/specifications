#!/usr/bin/env python3
"""The shared form of a rule with exclusions (specs/sharing.md, "Exclusions in a shared rule")."""

import copy
import unittest
from pathlib import Path

import yaml

FOLDER = Path(__file__).resolve().parent.parent / "fixtures" / "sharing" / "exclusions"


def shared(rule: dict) -> dict:
    """`rule` without the exclusions that set `tenants`, and without the others' `ticket`."""
    rule = copy.deepcopy(rule)
    for block in rule["configurations"].values():
        kept = [entry for entry in block.get("exclusions") or [] if entry.get("tenants") is None]
        for entry in kept:
            entry.pop("ticket", None)
        block.pop("exclusions", None)
        if kept:
            block["exclusions"] = kept
    return rule


class SharedExclusions(unittest.TestCase):
    def setUp(self) -> None:
        self.source = (FOLDER / "source.yaml").read_text(encoding="utf-8")
        self.shared = (FOLDER / "shared.yaml").read_text(encoding="utf-8")

    def test_the_shared_rule_is_the_source_without_its_private_exclusions(self) -> None:
        source, emitted = yaml.safe_load(self.source), yaml.safe_load(self.shared)
        self.assertNotEqual(source, emitted)
        self.assertEqual(shared(source), emitted)

    def test_every_line_that_stays_is_the_source_s_in_order(self) -> None:
        lines = iter(self.source.splitlines())
        for line in self.shared.splitlines():
            self.assertIn(line, lines)

    def test_no_comment_names_whose_entry_was_removed(self) -> None:
        self.assertIn("Contoso", self.source)
        self.assertNotIn("Contoso", self.shared)


if __name__ == "__main__":
    unittest.main()
