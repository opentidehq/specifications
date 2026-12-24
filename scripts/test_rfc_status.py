"""The RFC index and the RFCs agree on every status, and a retired RFC says what replaced it."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

RFCS = Path(__file__).resolve().parents[1] / "rfcs"
ROW = re.compile(r"^\| \[\d{4}\]\(([^)]+)\) \|.*\| (\w+) \|$", flags=re.MULTILINE)


class RfcStatusTests(unittest.TestCase):
    def test_the_index_matches_the_files(self) -> None:
        index = dict(ROW.findall((RFCS / "README.md").read_text(encoding="utf-8")))
        status = {}
        for path in RFCS.glob("[0-9]*.md"):
            if path.name != "0000-template.md":
                match = re.search(r"^- \*\*Status:\*\* (\w+)", path.read_text(encoding="utf-8"), flags=re.MULTILINE)
                status[path.name] = match and match.group(1)
        self.assertEqual(index, status)

    def test_a_superseded_rfc_names_its_replacement(self) -> None:
        for path in RFCS.glob("[0-9]*.md"):
            text = path.read_text(encoding="utf-8")
            if re.search(r"^- \*\*Status:\*\* superseded", text, flags=re.MULTILINE):
                with self.subTest(path.name):
                    self.assertRegex(text, r"(?m)^- \*\*Superseded:\*\* .*\]\(")


if __name__ == "__main__":
    unittest.main()
