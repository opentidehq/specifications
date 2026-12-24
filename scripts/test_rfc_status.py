"""The RFC index agrees with the RFCs, a retired RFC says what replaced it, and a new one says why it is an RFC.

The last check is the test of GOVERNANCE.md, "When a change needs an RFC", as far as a script can go:
an RFC names what is new. RFCs 0042 and 0043 could not have, and both had to be retired.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RFCS = ROOT / "rfcs"
ROW = re.compile(r"^\| \[\d{4}\]\(([^)]+)\) \|.*\| (\w+) \|$", flags=re.MULTILINE)
EXTENDS = re.compile(r"^- \*\*Extends:\*\* question ([123]), (.+)$", flags=re.MULTILINE)
# RFCs settled before the line existed do not carry it.
EXTENDS_FROM = 53


def rfcs() -> list[Path]:
    return sorted(path for path in RFCS.glob("[0-9]*.md") if path.name != "0000-template.md")


def status(text: str) -> str | None:
    match = re.search(r"^- \*\*Status:\*\* (\w+)", text, flags=re.MULTILINE)
    return match and match.group(1)


def is_new(spec: Path, number: str) -> bool:
    """A spec is an RFC's own when it is not there yet, is a draft, or its first History row names the RFC."""
    if not spec.is_file():
        return True
    text = spec.read_text(encoding="utf-8")
    if re.search(r"^status: draft$", text, flags=re.MULTILINE):
        return True
    rows = re.findall(r"^\| ([\d.]+) \|(.*)$", text.partition("\n## History")[2], flags=re.MULTILINE)
    first = min(rows, key=lambda row: [int(part) for part in row[0].split(".")], default=("", ""))
    return f"RFC {number}" in first[1]


def fault(number: str, text: str, root: Path = ROOT) -> str | None:
    """What is wrong with the ``Extends`` line of an RFC, or None."""
    match = EXTENDS.search(text)
    if not match:
        return "no `- **Extends:** question N, ...` line (.agents/skills/publish-rfc/SKILL.md)"
    question, what = match.groups()
    specs = re.findall(r"`(specs/[\w./-]+\.md)`", what)
    if question == "1":
        if not specs:
            return "question 1 names the new spec file"
        known = [spec for spec in specs if not is_new(root / spec, number)]
        return f"{known[0]} exists without this RFC: a change to it is a spec update" if known else None
    if question == "2":
        revision = re.search(r"`(?:platform::)?[a-z_.]+::\d+\.\d+`", what)
        if not revision:
            return "question 2 names the new schema revision"
        if "platform::" in revision.group() and not revision.group().endswith(".0`"):
            return "a minor revision of a platform's block is a spec update"
        return None
    if not specs or any(spec.startswith(("specs/platforms/", "specs/languages/")) for spec in specs if spec != "specs/platforms/index.md"):
        return "question 3 names the shared spec that gets the rule, not one platform's or language's"
    return None


class RfcStatusTests(unittest.TestCase):
    def test_the_index_matches_the_files(self) -> None:
        index = dict(ROW.findall((RFCS / "README.md").read_text(encoding="utf-8")))
        self.assertEqual(index, {path.name: status(path.read_text(encoding="utf-8")) for path in rfcs()})

    def test_a_superseded_rfc_names_its_replacement(self) -> None:
        for path in rfcs():
            text = path.read_text(encoding="utf-8")
            if status(text) == "superseded":
                with self.subTest(path.name):
                    self.assertRegex(text, r"(?m)^- \*\*Superseded:\*\* .*\]\(")

    def test_an_rfc_says_what_it_extends(self) -> None:
        for path in rfcs():
            text = path.read_text(encoding="utf-8")
            if status(text) == "draft" or int(path.name[:4]) >= EXTENDS_FROM:
                with self.subTest(path.name):
                    self.assertIsNone(fault(path.name[:4], text))

    def test_a_correction_cannot_say_what_it_extends(self) -> None:
        wrong = {
            "": "no `- **Extends:**",
            "question 1, corrects `specs/platforms/harfanglab-1.0.md`": "exists without this RFC",
            "question 1, a better drift report": "names the new spec file",
            "question 2, opens `platform::harfanglab::1.1`": "minor revision",
            "question 2, a new block": "names the new schema revision",
            "question 3, sets a rule in `specs/platforms/harfanglab-1.0.md`": "not one platform's",
        }
        for line, message in wrong.items():
            with self.subTest(line):
                self.assertIn(message, fault("0042", f"- **Extends:** {line}\n") or "")

    def test_an_extension_can(self) -> None:
        for number, line in {
            "0024": "question 1, adds `specs/drift.md`",
            "0030": "question 2, opens `platform::splunk::2.0`",
            "0041": "question 3, sets a rule for every platform in `specs/deployment-state.md`",
        }.items():
            with self.subTest(line):
                self.assertIsNone(fault(number, f"- **Extends:** {line}\n"))


if __name__ == "__main__":
    unittest.main()
