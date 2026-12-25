#!/usr/bin/env python3
"""Tests for specs/evasion.md: its codes, their pages, and the fixtures that hold each page's examples.

The lints themselves are opentide's. Here the modules are checked against the MIR, and the pages, the fixtures,
the catalogue and the spec against each other.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

import lint_reference as ref
import mir_reference as mir

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in sorted((ROOT / "fixtures" / "evasion").glob("*.json"))}
SPEC = (ROOT / "specs" / "evasion.md").read_text(encoding="utf-8")
# Defined by RFC 0040 or shipped: named by the spec, with a page of their own or none yet.
ELSEWHERE = {"schedule_gap", "limit_fillable", "kql_unknown_column", "sigma_unknown_field"}
TABLE = SPEC[SPEC.index("### The classes and their codes") : SPEC.index("### How a lint reads the MIR")]
CODES = set(re.findall(r"`([a-z_]+)`", "\n".join(re.findall(r"^\| \d-\d\d .*$", TABLE, re.M)))) - ELSEWHERE


class Evasion(unittest.TestCase):
    def test_the_spec_names_every_code(self) -> None:
        defined = {code for code, lint in ref.CATALOGUE.items() if lint["rfc"] == "0044"}
        self.assertEqual(defined | {"query_never_matches"}, CODES)

    def test_the_highest_level_is_the_catalogues(self) -> None:
        for row in re.findall(r"^\| \d-\d\d .*$", TABLE, re.M):
            *_, codes, level = (cell.strip() for cell in row.strip("|").split("|"))
            found = [ref.CATALOGUE[code]["level"] for code in re.findall(r"`([a-z_]+)`", codes) if code in ref.CATALOGUE]
            if found:
                self.assertEqual(min(found, key=ref.LEVELS.index), level, row)

    def test_every_class_has_its_section(self) -> None:
        self.assertEqual(len(re.findall(r"^\| \d-\d\d ", TABLE, re.M)), 17)
        for number, name, level in re.findall(r"^\| (\d-\d\d) \| ([^|]+) \|.*\| ([^|]+) \|$", TABLE, re.M):
            self.assertIn(f"#### ADE{number} {name}: {level}\n", SPEC)

    def test_modules_are_valid(self) -> None:
        for name, fixture in FIXTURES.items():
            with self.subTest(name):
                self.assertEqual(mir.check(fixture["module"]), [])
                self.assertLessEqual(set(fixture["expect"]), CODES)

    def test_each_page_example_is_a_fixture(self) -> None:
        used = set()
        for code in CODES:
            page = ref.PAGES[code]
            for kind, word in (("finds", "yes"), ("accepts", "no")):
                for number, example in enumerate(page[kind], 1):
                    name = f"{code.replace('_', '-')}-{word}-{number}"
                    with self.subTest(name):
                        fixture = FIXTURES[name]
                        used.add(name)
                        self.assertEqual((fixture["language"], fixture["query"]), (example["language"], example["text"]))
                        self.assertEqual(code in fixture["expect"], kind == "finds")
        self.assertEqual(used, set(FIXTURES))

    def test_one_exclusion_gives_one_code_in_every_language(self) -> None:
        same = [fixture for name, fixture in FIXTURES.items() if name.startswith("exclusion-attacker-controlled-yes")]
        self.assertGreaterEqual(len({fixture["language"] for fixture in same}), 4)
        self.assertEqual({tuple(fixture["expect"]) for fixture in same}, {("exclusion_attacker_controlled",)})


if __name__ == "__main__":
    unittest.main()
