#!/usr/bin/env python3
"""Consistency tests for specs/languages/datadog-1.0.md and fixtures/languages/datadog/.

There is no reference checker here: the spec records what opentide implements, and its
fixtures were proved with that release (see the spec's Examples). The tests tie the spec's
diagnostics table, its fixtures and its examples to one another. With OPENTIDE set to an
opentide binary, they also run its offline check on every fixture.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "languages" / "datadog-1.0.md"
LANG = ROOT / "fixtures" / "languages" / "datadog"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
PROFILES = {"rule", "search"}
# The codes opentide 1.2.0 emits for the language (opentide-core's `codes`, opentide-datadog's
# check.rs), with their severity. `datadog_range` is an error, or a warning for mixed brackets.
CODES = {
    "datadog_parse_error": "error",
    "datadog_unescaped_special": "error",
    "datadog_regex": "error",
    "datadog_cidr": "error",
    "datadog_range": "error",
    "datadog_mixed_boolean": "warning",
    "datadog_lowercase_operator": "warning",
    "datadog_curly_quote": "warning",
    "datadog_wildcard_in_phrase": "warning",
    "datadog_unescaped_colon": "error",
    "datadog_symbol_operator": "warning",
    "datadog_detached_operator": "warning",
    "datadog_full_text_in_rule": "error",
    "datadog_comparison_without_colon": "error",
    "datadog_duration_in_rule": "warning",
    "datadog_cidr_as_value": "warning",
    "datadog_slash_regex": "warning",
    "datadog_or_free_text": "warning",
    "datadog_calculated_field_in_rule": "warning",
    "datadog_pipelines_only": "warning",
    "datadog_unknown_attribute": "hint",
}
RULE_ONLY = {"datadog_full_text_in_rule", "datadog_calculated_field_in_rule", "datadog_duration_in_rule", "datadog_cidr_as_value"}
# Invalid fixtures that show the warning form of an error code: mixed range brackets.
WARNING_FORM = {"datadog_range.search.datadog"}
# The HighlightSpec legend, opentide's highlights/spec.toml (0.3.3).
HIGHLIGHT_LEGEND = {
    "comment", "keyword", "operator", "operator.pipe", "function", "function.builtin", "type", "variable",
    "property", "string", "number", "boolean", "constant", "punctuation", "punctuation.bracket",
    "punctuation.delimiter", "error", "tide.keyword", "tide.property", "tide.uuid", "tide.schema",
    "markdown.heading", "markdown.emphasis", "markdown.strong", "markdown.code", "markdown.link",
    "markdown.list", "markdown.quote", "macro",
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _section(text: str, start: str, end: str) -> str:
    return text[text.index(start) : text.index(end, text.index(start))]


def _profile(path: Path) -> str:
    return path.name.split(".")[-2]


def _fixtures(kind: str) -> list[Path]:
    return sorted((LANG / kind).glob("*.datadog"))


def _diagnostic_rows() -> list[list[str]]:
    section = _section(_read(SPEC), "### Diagnostics", "## Relationships")
    rows = []
    for line in section.splitlines():
        if re.match(r"^\| `datadog_", line):
            cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]]
            rows.append(cells)
    return rows


class SpecShapeTests(unittest.TestCase):
    def test_frontmatter(self) -> None:
        front = _read(SPEC).split("---", 2)[1]
        for line in ("spec: language-datadog", 'version: "1.1"', "schema_id: null", "status: normative", "supersedes: null"):
            self.assertIn(f"\n{line}\n", front)

    def test_sections_in_order(self) -> None:
        self.assertEqual(re.findall(r"^## (.+)$", _read(SPEC), flags=re.MULTILINE), SECTIONS)

    def test_language_identity(self) -> None:
        text = _read(SPEC)
        self.assertIn("The opentide language id is **`datadog`**, a query file ends in **`.datadog`**", text)
        for profile in PROFILES:
            self.assertIn(f"| `{profile}` |", _section(text, "### Profiles", "### Lexical structure"))

    def test_recorded_behaviour_names_the_probes(self) -> None:
        section = _section(_read(SPEC), "### Behaviour recorded on a tenant", "### Catalogues")
        self.assertIn("opentidehq/opentide#1918", section)
        self.assertIn("open question 2", section)

    def test_mdx_safe_prose(self) -> None:
        """Outside code, a bare `<`, `>`, `{` or `}` breaks the site's MDX; a `|` in a table's code span splits the cell."""
        lines = _read(SPEC).splitlines()
        body = lines.index("---", 1) + 1
        in_code = False
        for number, line in enumerate(lines[body:], body + 1):
            if line.startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue
            prose = re.sub(r"(`+).+?\1", "", line)
            prose = re.sub(r"\]\([^)]*\)", "]", prose)
            with self.subTest(line=number):
                self.assertNotRegex(prose, r"[<>{}]")
                if line.startswith("|"):
                    for span in re.finditer(r"(`+)(.+?)\1", line):
                        self.assertNotRegex(span.group(2), r"(?<!\\)\|")

    def test_highlight_captures_exist(self) -> None:
        section = _section(_read(SPEC), "### Highlighting", "### Diagnostics")
        captures = set(re.findall(r"\| `([a-z.]+)` \|$", section, flags=re.MULTILINE))
        self.assertTrue(captures)
        self.assertLessEqual(captures, HIGHLIGHT_LEGEND)


class DiagnosticsTests(unittest.TestCase):
    def test_table_lists_every_code_once_with_its_severity(self) -> None:
        rows = _diagnostic_rows()
        codes = [row[0].strip("`") for row in rows]
        self.assertEqual(sorted(codes), sorted(CODES))
        self.assertEqual(len(codes), len(set(codes)))
        for row in rows:
            with self.subTest(code=row[0]):
                self.assertEqual(len(row), 4, "code, severity, trigger, example")
                self.assertEqual(row[1].split(";")[0], CODES[row[0].strip("`")])
                self.assertTrue(row[2] and row[3])

    def test_every_code_has_an_invalid_fixture(self) -> None:
        covered = {path.name.split(".")[0] for path in _fixtures("invalid")}
        self.assertEqual(covered, set(CODES))

    def test_every_invalid_fixture_names_a_code_and_a_profile(self) -> None:
        paths = _fixtures("invalid")
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.name):
                code, profile, suffix = path.name.split(".")
                self.assertIn(code, CODES)
                self.assertIn(profile, PROFILES)
                self.assertEqual(suffix, "datadog")
                self.assertTrue(_read(path).strip())
                if code in RULE_ONLY:
                    self.assertEqual(profile, "rule")

    def test_valid_fixtures_exist(self) -> None:
        paths = _fixtures("valid")
        self.assertGreaterEqual(len(paths), 8)
        self.assertEqual({_profile(path) for path in paths}, PROFILES)
        for path in paths:
            with self.subTest(path=path.name):
                self.assertEqual(len(path.name.split(".")), 3)
                self.assertTrue(_read(path).strip())

    def test_spec_examples_are_fixtures(self) -> None:
        examples = _read(SPEC).split("## Examples", 1)[1]
        blocks = re.findall(r"```text\n(.*?)\n```", examples, flags=re.DOTALL)
        fixtures = {_read(path).rstrip("\n"): _profile(path) for path in _fixtures("valid")}
        self.assertEqual([fixtures.get(block) for block in blocks], ["rule", "rule", "search"])


@unittest.skipUnless(os.environ.get("OPENTIDE"), "set OPENTIDE to an opentide 1.2+ binary to run it on the fixtures")
class CliTests(unittest.TestCase):
    """`opentide validate query` reports a query's errors; its warnings and hints are lint's."""

    def _check(self, path: Path) -> tuple[int, list[str]]:
        run = subprocess.run(
            [os.environ["OPENTIDE"], "--json", "validate", "query", "--platform", "datadog",
             "--file", path.name, "--position", _profile(path)],
            capture_output=True, text=True, cwd=path.parent, check=False,
        )
        return run.returncode, [d["code"] for d in json.loads(run.stdout)["diagnostics"]]

    def test_valid_fixtures_pass(self) -> None:
        for path in _fixtures("valid"):
            with self.subTest(path=path.name):
                self.assertEqual(self._check(path), (0, []))

    def test_invalid_fixtures(self) -> None:
        for path in _fixtures("invalid"):
            code = path.name.split(".")[0]
            with self.subTest(path=path.name):
                if CODES[code] == "error" and path.name not in WARNING_FORM:
                    self.assertEqual(self._check(path), (1, [code]))
                else:
                    self.assertEqual(self._check(path), (0, []))


if __name__ == "__main__":
    unittest.main()
