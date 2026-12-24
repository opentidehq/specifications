"""Platform RFCs meet the bar of .agents/skills/platform-rfc/SKILL.md.

Every RFC whose header carries `- **Type:** platform` must hold the sections and artefacts the
skill's checklist lists: the complete and minimal YAML blocks, the field table, every validation
code, the vendor request, tenant setup, the deploy lifecycle, the upgrade path, and a test plan.
A thin platform RFC (decisions and links only) fails here instead of in review.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RFCS = ROOT / "rfcs"
SKILL = ROOT / ".agents" / "skills" / "platform-rfc" / "SKILL.md"
MARKER = "- **Type:** platform"

TOP_SECTIONS = [
    "Summary",
    "Motivation",
    "Research",
    "Detailed design",
    "Drawbacks",
    "Alternatives",
    "Unresolved questions",
    "References",
]
# Words a `###` or `####` heading must contain, numbering ignored ("### 2. Shape" → "shape").
DESIGN_HEADINGS = [
    "affected specs",
    "complete block",
    "minimal block",
    "block fields",
    "validation",
    "derived fields",
    "request",
    "tenant setup",
    "deploy lifecycle",
    "query validation",
    "fixtures",
    "upgrade",
]
HEADER_LINES = ["- **Status:**", "- **Issue:**", "- **Implementation:**"]
# Pull-request staging became a required section with RFC 0041 (opentidehq/opentide#4229). The
# platform RFCs accepted before it are grandfathered by number: their platforms gained the section in
# their specs through RFC 0041, and their RFCs stay as provenance. Every other platform RFC carries it,
# including 0037 and 0038, which were numbered before RFC 0041 but written after it.
STAGING = "pull-request staging"
STAGING_GRANDFATHERED = frozenset({21, 22, 27, 28, 29, 30, 31, 32, 33, 36})
STAGING_WORDS = ["inflight id record", "retire-staging"]
STATUSES = ["PREVIEW", "RELEASE", "UNIVERSAL", "DISABLEMENT", "DELETION", "INERT"]


def platform_rfcs() -> list[Path]:
    rfcs = RFCS.glob("[0-9][0-9][0-9][0-9]-*.md")
    return sorted(p for p in rfcs if p.name != "0000-template.md" and re.search(r"^- \*\*Type:\*\* platform$", p.read_text(encoding="utf-8"), flags=re.MULTILINE))


def headings(text: str, levels: str) -> list[str]:
    found = re.findall(rf"^(?:{levels}) (.+)$", text, flags=re.MULTILINE)
    return [re.sub(r"^\d+(\.\d+)*\.?\s+", "", h).strip().lower() for h in found]


def section(text: str, words: str) -> str:
    """The body of the first `###`/`####` heading containing *words*, up to the next heading of that level or higher."""
    for match in re.finditer(r"^(#{3,4}) (.+)$", text, flags=re.MULTILINE):
        if words in match.group(2).lower():
            rest = text[match.end():]
            stop = re.search(rf"^#{{1,{len(match.group(1))}}} ", rest, flags=re.MULTILINE)
            return rest[: stop.start()] if stop else rest
    return ""


def code_blocks(text: str, lang: str) -> list[str]:
    return re.findall(rf"```{lang}\n(.*?)```", text, flags=re.S)


def rfc_number(path: Path) -> int:
    match = re.match(r"(\d{4})-", path.name)
    return int(match.group(1)) if match else 0


def staging_problems(text: str) -> list[str]:
    if not any(STAGING in h for h in headings(text, "###|####")):
        return [f"a ### or #### heading containing {STAGING!r}"]
    body = section(text, STAGING).lower()
    return [f"{words!r} under the pull-request staging heading" for words in STAGING_WORDS if words not in body]


def problems(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    found: list[str] = []
    if rfc_number(path) not in STAGING_GRANDFATHERED:
        found.extend(staging_problems(text))
    for line in HEADER_LINES:
        if line not in text:
            found.append(f"header line {line!r}")
    top = headings(text, "##")
    for name in TOP_SECTIONS:
        if name.lower() not in top:
            found.append(f"## {name}")
    if not any("test plan" in h for h in headings(text, "##|###|####")):
        found.append("a heading containing 'test plan'")
    sub = headings(text, "###|####")
    for words in DESIGN_HEADINGS:
        if not any(words in h for h in sub):
            found.append(f"a ### or #### heading containing {words!r}")
    complete = section(text, "complete block")
    if not any(b.startswith("configurations:\n") for b in code_blocks(complete, "yaml")):
        found.append("a `configurations:` YAML block under the complete-block heading")
    minimal = section(text, "minimal block")
    if not any(b.startswith("configurations:\n") for b in code_blocks(minimal, "yaml")):
        found.append("a `configurations:` YAML block under the minimal-block heading")
    fields = section(text, "block fields")
    if not re.search(r"^\|[^\n]*Type[^\n]*Required[^\n]*Default[^\n]*\|$", fields, flags=re.MULTILINE):
        found.append("a field table (Type, Required, Default columns) under the block-fields heading")
    validation = section(text, "validation")
    if not re.search(r"^\| Code \|", validation, flags=re.MULTILINE):
        found.append("a `| Code |` table under the validation heading")
    request = section(text, "request")
    if not (code_blocks(request, "json") or code_blocks(text, "json")):
        found.append("the vendor request body as a ```json block")
    if not code_blocks(section(text, "tenant setup"), "toml"):
        found.append("a ```toml tenant setup example under the tenant-setup heading")
    lifecycle = section(text, "deploy lifecycle")
    for status in STATUSES:
        if status not in lifecycle:
            found.append(f"status {status} in the deploy lifecycle")
    if "--json" not in lifecycle or "dry run" not in lifecycle.lower():
        found.append("the plan, dry run, and --json rows in the deploy lifecycle")
    return found


class PlatformRfcChecklistTests(unittest.TestCase):
    def test_platform_rfcs_meet_the_checklist(self) -> None:
        rfcs = platform_rfcs()
        self.assertTrue(rfcs, f"no RFC carries {MARKER!r}")
        for path in rfcs:
            with self.subTest(rfc=path.name):
                self.assertEqual(problems(path), [])

    def test_guidance_points_at_the_skill(self) -> None:
        self.assertTrue(SKILL.exists())
        for path in (ROOT / "AGENTS.md", RFCS / "0000-template.md", RFCS / "README.md", ROOT / ".agents" / "skills" / "publish-rfc" / "SKILL.md"):
            self.assertIn("platform-rfc", path.read_text(encoding="utf-8"), path)

    def test_skill_lists_what_the_test_checks(self) -> None:
        skill = SKILL.read_text(encoding="utf-8").lower()
        for words in DESIGN_HEADINGS + [STAGING] + STAGING_WORDS:
            self.assertIn(words, skill, words)
        self.assertIn("test plan", skill)
        self.assertIn("pull-request staging", (ROOT / "AGENTS.md").read_text(encoding="utf-8").lower())

    def test_a_new_platform_rfc_without_pull_request_staging_fails(self) -> None:
        # An RFC that meets every other item (RFC 0022's text) but is numbered after RFC 0041.
        complete = (RFCS / "0022-datadog-cloud-siem-platform.md").read_text(encoding="utf-8")
        self.assertEqual(staging_problems(complete), [f"a ### or #### heading containing {STAGING!r}"])
        with tempfile.TemporaryDirectory() as directory:
            old = Path(directory) / "0022-old.md"
            new = Path(directory) / "0042-new.md"
            old.write_text(complete, encoding="utf-8")
            new.write_text(complete, encoding="utf-8")
            self.assertNotIn(f"a ### or #### heading containing {STAGING!r}", problems(old))
            self.assertIn(f"a ### or #### heading containing {STAGING!r}", problems(new))
            thin_section = complete + "\n### 99. Pull-request staging\n\nThe platform stages.\n"
            new.write_text(thin_section, encoding="utf-8")
            found = problems(new)
        self.assertIn("'inflight id record' under the pull-request staging heading", found)
        self.assertIn("'retire-staging' under the pull-request staging heading", found)

    def test_only_the_listed_rfcs_are_grandfathered(self) -> None:
        # A platform RFC numbered below 0041 but not accepted before it (0037, 0038) still needs the section.
        complete = (RFCS / "0022-datadog-cloud-siem-platform.md").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as directory:
            late = Path(directory) / "0037-late.md"
            late.write_text(complete, encoding="utf-8")
            self.assertIn(f"a ### or #### heading containing {STAGING!r}", problems(late))

    def test_a_pull_request_staging_section_passes(self) -> None:
        text = "### 9. Pull-request staging\n\nThe marker, the inflight id record, and retire-staging.\n"
        self.assertEqual(staging_problems(text), [])

    def test_a_thin_rfc_fails(self) -> None:
        # The template is not a platform RFC; checked as one, it lacks the artefacts.
        with tempfile.TemporaryDirectory() as directory:
            thin = Path(directory) / "9999-thin.md"
            thin.write_text((RFCS / "0000-template.md").read_text(encoding="utf-8"), encoding="utf-8")
            found = problems(thin)
        self.assertIn("a ### or #### heading containing 'complete block'", found)
        self.assertIn("## Research", found)


if __name__ == "__main__":
    unittest.main()
