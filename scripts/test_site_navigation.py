"""Every spec is in the site's navigation (site/meta.json).

opentide.org builds the Specifications menu and llms.txt from this list. A spec left out of it has
an address and no menu entry.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"\[[^\]]+\]\(/docs/specifications/([^)#]+)\)")


def reached(entries: list[str]) -> set[str]:
    """The specs that ``entries`` give a menu entry, as paths without ``.md``."""
    pages: set[str] = set()
    for entry in entries:
        link = LINK.fullmatch(entry)
        if link:
            pages.add(link.group(1))
        elif (ROOT / entry).is_dir():
            # The site reads a name that is both a folder and a page as the folder.
            pages |= {path.relative_to(ROOT).with_suffix("").as_posix() for path in (ROOT / entry).rglob("*.md")}
        else:
            pages.add(entry)
    return pages


class SiteNavigation(unittest.TestCase):
    def setUp(self) -> None:
        self.entries = json.loads((ROOT / "site" / "meta.json").read_text(encoding="utf-8"))["pages"]

    def test_every_spec_is_in_the_menu(self) -> None:
        specs = {path.relative_to(ROOT).with_suffix("").as_posix() for path in (ROOT / "specs").rglob("*.md")}
        self.assertEqual(sorted(specs - reached(self.entries)), [])

    def test_every_menu_entry_is_a_page(self) -> None:
        pages = {page for page in reached(self.entries) if not page.startswith("---")}
        missing = [page for page in pages if not any((ROOT / base / f"{page}.md").is_file() for base in ("", "site"))]
        self.assertEqual(sorted(missing), [])


if __name__ == "__main__":
    unittest.main()
