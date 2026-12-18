#!/usr/bin/env python3
"""Tests for the `[platform]` key checker (specs/platforms/index.md, "The `[platform]` table")."""

from __future__ import annotations

import tempfile
import tomllib
import unittest
from pathlib import Path

from platform_config_keys import (
    PLATFORM_KEYS,
    ROOT,
    check_platform_config_keys,
    platform_table_findings,
)


class PlatformTableFindingsTests(unittest.TestCase):
    def test_accepted_keys_pass(self) -> None:
        text = '[platform]\nenabled = true\nname = "X"\ndescription = "Y"\n'
        self.assertEqual(platform_table_findings(text), [])

    def test_the_keys_earlier_examples_carried_are_refused(self) -> None:
        text = (
            '[platform]\nenabled = true\nidentifier = "sysdig"\nname = "S"\n'
            'subschema = "S"\ndescription = "d"\nflags = []\n'
        )
        found = platform_table_findings(text)
        self.assertEqual([line for line, _ in found], [3, 5, 7])
        self.assertIn("identifier", found[0][1])

    def test_keys_outside_the_platform_table_are_not_checked(self) -> None:
        text = '[platform]\nenabled = true\n\n[[tenants]]\nname = "t"\nflags = ["a"]\nidentifier = "x"\n'
        self.assertEqual(platform_table_findings(text), [])

    def test_a_platform_subtable_is_refused(self) -> None:
        self.assertEqual(len(platform_table_findings("[platform.extra]\nx = 1\n")), 1)

    def test_a_tide_style_commented_table_header_still_closes_the_table(self) -> None:
        text = "[platform]  # identity\nenabled = true\n[[modifiers]]\nflags = []\n"
        self.assertEqual(platform_table_findings(text), [])


class RepositoryExamplesTests(unittest.TestCase):
    def test_the_accepted_keys_are_the_ones_the_spec_documents(self) -> None:
        spec = (ROOT / "specs" / "platforms" / "index.md").read_text(encoding="utf-8")
        section = spec.split("#### The `[platform]` table", 1)[1].split("\n###", 1)[0]
        documented = {
            cell.strip("` ")
            for cell in (line.split("|")[1] for line in section.splitlines() if line.startswith("| `"))
        }
        self.assertEqual(documented, set(PLATFORM_KEYS))

    def test_every_platform_table_in_a_spec_rfc_or_fixture_uses_accepted_keys(self) -> None:
        self.assertEqual(check_platform_config_keys(), [])

    def test_the_checker_reads_a_markdown_example_and_a_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "specs").mkdir()
            (root / "rfcs").mkdir()
            (root / "fixtures").mkdir()
            (root / "specs" / "a.md").write_text(
                "text\n\n```toml\n[platform]\nenabled = true\nsubschema = \"S\"\n```\n",
                encoding="utf-8",
            )
            (root / "fixtures" / "t.toml").write_text(
                '[platform]\nidentifier = "x"\n', encoding="utf-8"
            )
            errors = check_platform_config_keys(root)
        self.assertEqual(
            errors,
            [
                "specs/a.md:6: unknown [platform] key 'subschema'",
                "fixtures/t.toml:2: unknown [platform] key 'identifier'",
            ],
        )

    def test_the_tenant_fixtures_load_as_toml_with_only_accepted_platform_keys(self) -> None:
        paths = sorted((ROOT / "fixtures" / "platforms").glob("*/tenant.toml"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.parent.name):
                doc = tomllib.loads(path.read_text(encoding="utf-8"))
                self.assertLessEqual(set(doc.get("platform", {})), PLATFORM_KEYS)


if __name__ == "__main__":
    unittest.main()
