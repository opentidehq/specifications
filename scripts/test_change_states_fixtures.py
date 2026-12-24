#!/usr/bin/env python3
"""Tests for the change-states file read by `opentide deploy --change-states`."""

from __future__ import annotations

import unittest
from pathlib import Path

from change_states_fixtures import (
    EXPECTED_INVALID,
    change_states_problems,
    check_change_states_fixtures,
)

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "fixtures" / "change-states"


class ChangeStatesTests(unittest.TestCase):
    def test_checker_passes_on_repository_fixtures(self) -> None:
        self.assertEqual(check_change_states_fixtures(), [])

    def test_every_invalid_fixture_has_an_expectation(self) -> None:
        names = {p.name for p in (FILES / "invalid").iterdir()}
        self.assertEqual(names, set(EXPECTED_INVALID))

    def test_nothing_known_is_valid(self) -> None:
        self.assertEqual(change_states_problems("{}"), [])
        self.assertEqual(change_states_problems('{"gitlab": {}}'), [])

    def test_the_same_number_on_two_forges_is_not_a_duplicate(self) -> None:
        self.assertEqual(change_states_problems('{"github": {"7": "open"}, "gitlab": {"7": "merged"}}'), [])

    def test_a_key_written_twice_with_one_value_is_refused(self) -> None:
        text = '{"github": {"7": "merged", "7": "merged"}}'
        self.assertEqual(change_states_problems(text), ["the key `7` is written twice"])

    def test_keys_are_case_sensitive(self) -> None:
        self.assertEqual(change_states_problems('{"GitHub": {}}'), ["`GitHub` is not a forge (github, gitlab, azure)"])
        self.assertTrue(change_states_problems('{"github": {"7": "Merged"}}'))

    def test_a_change_number_is_a_plain_decimal(self) -> None:
        for key in ("+7", "-7", " 7", "7 ", "7\\n", "7.0", ""):
            self.assertTrue(change_states_problems(f'{{"azure": {{"{key}": "open"}}}}'), repr(key))

    def test_both_levels_are_objects(self) -> None:
        for text in ("[]", "null", '"merged"', '{"github": []}', '{"github": "merged"}', '{"github": {"7": null}}'):
            self.assertTrue(change_states_problems(text), text)

    def test_non_json_constants_are_refused(self) -> None:
        self.assertIn("not JSON", change_states_problems('{"github": {"7": NaN}}')[0])


if __name__ == "__main__":
    unittest.main()
