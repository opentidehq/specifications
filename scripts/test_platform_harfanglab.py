"""RFC 0042: HarfangLab source ids per rule kind."""

from __future__ import annotations

import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "platforms" / "harfanglab"


def _setup(name: str) -> dict:
    return tomllib.loads((FIXTURES / name).read_text(encoding="utf-8"))["tenants"][0]["setup"]


def _source(setup: dict, kind: str) -> str | None:
    """The source a rule of `kind` writes to: its own key, else the deprecated `source_id`."""
    return setup.get(f"{kind}_source_id") or setup.get("source_id")


class HarfangLabSourceTests(unittest.TestCase):
    def test_each_kind_takes_its_own_source(self) -> None:
        setup = _setup("tenant.toml")
        self.assertNotEqual(_source(setup, "sigma"), _source(setup, "yara"))

    def test_the_other_kinds_source_never_counts(self) -> None:
        setup = _setup("tenant-no-yara-source.toml")
        self.assertIsNotNone(_source(setup, "sigma"))
        self.assertIsNone(_source(setup, "yara"))

    def test_the_deprecated_key_stands_for_both_kinds(self) -> None:
        setup = _setup("tenant-deprecated-source-id.toml")
        self.assertEqual(_source(setup, "sigma"), _source(setup, "yara"))

    def test_the_spec_names_the_codes(self) -> None:
        spec = (ROOT / "specs" / "platforms" / "harfanglab-1.0.md").read_text(encoding="utf-8")
        for code in ("compile_missing_field", "harfanglab_source_id_deprecated"):
            self.assertIn(f"`{code}`", spec)


if __name__ == "__main__":
    unittest.main()
