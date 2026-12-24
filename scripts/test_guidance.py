"""The guidance reaches the agents that need it, its links work, and a spec's version is the same everywhere.

Claude Code reads CLAUDE.md and .claude/skills, and other agents AGENTS.md and .agents/skills. Until
2026-12-24 this repository had only the second pair, so Claude Code sessions worked without either.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / ".agents" / "skills"
PAGES = [ROOT / name for name in ("AGENTS.md", "GOVERNANCE.md", "README.md", "rfcs/README.md", "rfcs/0000-template.md")]
VERSION = re.compile(r'^version: "?([\d.]+)', flags=re.MULTILINE)


def anchors(text: str) -> set[str]:
    headings = re.findall(r"^#+ (.+)$", re.sub(r"```.*?```", "", text, flags=re.S), flags=re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", heading.lower()).strip().replace(" ", "-") for heading in headings}


class Guidance(unittest.TestCase):
    def test_claude_code_reads_it(self) -> None:
        self.assertIn("\n@AGENTS.md\n", (ROOT / "CLAUDE.md").read_text(encoding="utf-8"))
        self.assertEqual((ROOT / ".claude" / "skills").resolve(), SKILLS)

    def test_every_skill_is_named_in_the_agent_guide(self) -> None:
        guide = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for skill in SKILLS.glob("*/SKILL.md"):
            self.assertIn(f"({skill.relative_to(ROOT).as_posix()})", guide)
            self.assertIn(f"\nname: {skill.parent.name}\n", skill.read_text(encoding="utf-8"))

    def test_links_resolve(self) -> None:
        for page in [*PAGES, *SKILLS.glob("*/SKILL.md")]:
            text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.S)
            for link in re.findall(r"\]\(([^)\s]+)\)", text):
                link = link.removeprefix("https://github.com/opentidehq/specifications/blob/main/")
                if re.match(r"\w+:|/", link):
                    continue
                path, _, anchor = link.partition("#")
                with self.subTest(f"{page.relative_to(ROOT)}: {link}"):
                    targets = [target for target in ((page.parent / path if path else page), ROOT / path) if target.exists()]
                    self.assertTrue(targets, "no such file")
                    if anchor:
                        self.assertIn(anchor, anchors(targets[0].read_text(encoding="utf-8")))


class Versions(unittest.TestCase):
    def test_a_version_is_the_same_everywhere(self) -> None:
        index = (ROOT / "SPECS.md").read_text(encoding="utf-8")
        headings = re.findall(r"^## (.+)$", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), flags=re.MULTILINE)
        for path in sorted((ROOT / "specs").rglob("*.md")):
            text, name = path.read_text(encoding="utf-8"), path.relative_to(ROOT).as_posix()
            version, spec = VERSION.search(text), re.search(r"^spec: (\S+)$", text, flags=re.MULTILINE)
            assert version and spec
            number = version.group(1)
            with self.subTest(name):
                rows = re.findall(r"^\| ([\d.]+) \|", text.partition("\n## History")[2], flags=re.MULTILINE)
                if rows:
                    self.assertEqual(max(rows, key=lambda row: [int(part) for part in row.split(".")]), number, "the last History row")
                self.assertRegex(index, rf"(?m)^\|[^|]*\| {re.escape(number)} \|.*\({re.escape(name)}\) \|$", "SPECS.md")
                self.assertTrue(any(spec.group(1) in heading and number in re.findall(r"[\d.]+", heading) for heading in headings), "no heading in CHANGELOG.md")


if __name__ == "__main__":
    unittest.main()
