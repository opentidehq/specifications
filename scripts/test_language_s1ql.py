#!/usr/bin/env python3
"""Consistency tests for specs/languages/s1ql-1.0.md and the specs that list or use it.

There is no reference checker here: the spec is the contract opentide implements, and
SentinelOne's pq_lint.py and live cases are the oracle opentide runs. The tests tie the spec's diagnostics table,
its sections, its highlighting, its listings, and the SentinelOne platform spec's examples and
fixtures to one another.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "languages" / "s1ql-1.0.md"
RFC = ROOT / "rfcs" / "0035-sentinelone-s1ql-language.md"
PLATFORM = ROOT / "specs" / "platforms" / "sentinel-one-1.0.md"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
PINNED = "f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a"
CODES = {
    "s1ql_parse_error": "error",
    "s1ql_pipe_in_rule": "error",
    "s1ql_bare_star": "error",
    "s1ql_not_star": "error",
    "s1ql_null_comparison": "error",
    "s1ql_unparenthesised_negation": "error",
    "s1ql_legacy_operator": "error",
    "s1ql_shortcut_field": "error",
    "s1ql_any_quoted_field": "error",
    "s1ql_indexed_array": "error",
    "s1ql_bracket_key": "error",
    "s1ql_backtick": "error",
    "s1ql_anycase_eq": "error",
    "s1ql_unknown_function": "error",
    "s1ql_regex_backslash": "error",
    "s1ql_literal_backslash": "warning",
    "s1ql_regex_dot": "warning",
    "s1ql_regex_too_long": "error",
    "s1ql_contradiction": "error",
    "s1ql_hyphen_field": "warning",
    "s1ql_all_field_search": "warning",
    "s1ql_event_type_case": "warning",
    "s1ql_field_near_miss": "hint",
    "s1ql_ocsf_field": "hint",
    "s1ql_ocsf_value": "hint",
    "s1ql_subquery_too_long": "error",
    "s1ql_subquery_leading_not": "warning",
    "s1ql_unknown_command": "error",
    "s1ql_sort_direction": "error",
    "s1ql_columns_star": "error",
    "s1ql_command_position": "error",
    "s1ql_duplicate_let": "error",
    "s1ql_ambiguous_hyphen": "error",
    "s1ql_named_subquery": "error",
    "s1ql_first_last_without_sort": "error",
    "s1ql_nolimit_subquery": "error",
    "s1ql_dot_quote": "error",
    "s1ql_presence_in_expression": "error",
    "s1ql_subquery_position": "error",
}
# The codes only a rule body gets, and the codes only a hunt (the `search` profile) gets.
RULE_ONLY = {
    "s1ql_pipe_in_rule", "s1ql_all_field_search", "s1ql_subquery_too_long", "s1ql_subquery_leading_not",
}
SEARCH_ONLY = {
    "s1ql_unknown_command",
    "s1ql_sort_direction",
    "s1ql_columns_star",
    "s1ql_command_position",
    "s1ql_duplicate_let",
    "s1ql_ambiguous_hyphen",
    "s1ql_named_subquery",
    "s1ql_first_last_without_sort",
    "s1ql_nolimit_subquery",
    "s1ql_dot_quote",
    "s1ql_presence_in_expression",
    "s1ql_subquery_position",
}
COMMANDS = [
    "filter", "columns", "let", "group", "sort", "limit", "nolimit", "parse", "lookup", "dataset", "savelookup",
    "datasource", "join", "union", "transpose", "compare", "top",
]
# The HighlightSpec legend, opentide's highlights/spec.toml (0.3.4).
HIGHLIGHT_LEGEND = {
    "comment", "keyword", "operator", "operator.pipe", "function", "function.builtin", "type", "variable",
    "property", "string", "number", "boolean", "constant", "punctuation", "punctuation.bracket",
    "punctuation.delimiter", "error", "tide.keyword", "tide.property", "tide.uuid", "tide.schema",
    "markdown.heading", "markdown.emphasis", "markdown.strong", "markdown.code", "markdown.link",
    "markdown.list", "markdown.quote", "macro",
}
# S1QL 1.0 (Deep Visibility) syntax the SentinelOne fixtures and examples must not use.
LEGACY = re.compile(r"\b(EventType|TgtProcName|SrcProcName|ContainsCIS)\b")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _section(text: str, start: str, end: str) -> str:
    return text[text.index(start) : text.index(end, text.index(start))]


def _diagnostic_rows() -> list[list[str]]:
    section = _section(_read(SPEC), "### Diagnostics", "#### Scope under `search`")
    rows = []
    for line in section.splitlines():
        if re.match(r"^\| `s1ql_", line):
            rows.append([cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]])
    return rows


class SpecShapeTests(unittest.TestCase):
    def test_frontmatter(self) -> None:
        front = _read(SPEC).split("---", 2)[1]
        for line in ("spec: language-s1ql", 'version: "1.5"', "schema_id: null", "status: normative", "supersedes: null"):
            self.assertIn(f"\n{line}\n", front)

    def test_sections_in_order(self) -> None:
        self.assertEqual(re.findall(r"^## (.+)$", _read(SPEC), flags=re.MULTILINE), SECTIONS)

    def test_language_identity(self) -> None:
        text = _read(SPEC)
        self.assertIn("The opentide language id is **`s1ql`**, a query file ends in **`.s1ql`**", text)
        self.assertIn("| `rule` |", _section(text, "### Profiles", "### Lexical structure"))
        self.assertIn("| `search` |", _section(text, "### Profiles", "### Lexical structure"))

    def test_sources_are_pinned(self) -> None:
        text = _read(SPEC)
        self.assertIn(PINNED, text)
        self.assertIn(PINNED, _read(RFC))
        self.assertIn("f5b1adeae44be4a78df58b80a00641ca8b963ed1", _read(RFC))
        for url in re.findall(r"https://github\.com/Sentinel-One/ai-siem/blob/([0-9a-f]+|[a-z]+)/", text):
            self.assertEqual(url, PINNED)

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
        self.assertIn("This language adds no capture", section)

    def test_a_query_that_does_not_parse_gets_one_diagnostic(self) -> None:
        text = _read(SPEC)
        self.assertIn("exactly one diagnostic, `s1ql_parse_error`", text)
        self.assertIn("An unknown field MUST NOT be a diagnostic", text)
        self.assertIn("Deploy MUST send a query as written", text)
        self.assertIn("MUST NOT claim that a query matches events", text)


class DiagnosticsTests(unittest.TestCase):
    def test_table_lists_every_code_once_with_its_severity(self) -> None:
        rows = _diagnostic_rows()
        codes = [row[0].strip("`") for row in rows]
        self.assertEqual(sorted(codes), sorted(CODES))
        self.assertEqual(len(codes), len(set(codes)))
        for row in rows:
            with self.subTest(code=row[0]):
                self.assertEqual(len(row), 6, "code, severity, profiles, trigger, example, evidence")
                self.assertEqual(row[1].split(";")[0], CODES[row[0].strip("`")])
                self.assertTrue(row[3] and row[5])

    def test_every_code_names_its_evidence(self) -> None:
        for row in _diagnostic_rows():
            with self.subTest(code=row[0]):
                self.assertRegex(row[5], r"`[EW]_[A-Z_0-9]+`|syntax §|pitfalls|rules,|fields,")

    def test_every_code_names_its_profiles(self) -> None:
        scope = _section(_read(SPEC), "#### Scope under `search`", "### The oracle")
        scoped = {code for line in scope.splitlines() if line.startswith("| `s1ql_") for code in re.findall(r"`(s1ql_\w+)`", line.split(" | ")[0])}
        for row in _diagnostic_rows():
            code = row[0].strip("`")
            with self.subTest(code=code):
                if code in RULE_ONLY:
                    self.assertEqual(row[2], "`rule`")
                elif code in SEARCH_ONLY:
                    self.assertEqual(row[2], "`search`")
                elif row[2] == "`rule`, `search`":
                    self.assertNotIn(code, scoped)
                else:
                    self.assertEqual(row[2], "`rule`; `search`, scoped")
                    self.assertIn(code, scoped)

    def test_history_counts_the_codes(self) -> None:
        self.assertIn(f"{len(CODES)} stable `s1ql_*` diagnostics", _read(SPEC))
        self.assertIn(f"{len(CODES)} stable `s1ql_*` diagnostics", _read(ROOT / "CHANGELOG.md"))

    def test_validation_names_the_warnings(self) -> None:
        text = _read(ROOT / "specs" / "validation.md")
        for code, severity in CODES.items():
            if severity in ("warning", "hint") or code in SEARCH_ONLY:
                with self.subTest(code=code):
                    self.assertIn(f"`{code}`", text)


class PipelineTests(unittest.TestCase):
    def test_every_command_has_a_rule_and_a_catalogue_entry(self) -> None:
        text = _read(SPEC)
        grammar = _section(text, "#### The pipeline", "### Semantics")
        catalogue = next(line for line in text.splitlines() if line.startswith("| Commands |"))
        for command in COMMANDS:
            with self.subTest(command=command):
                self.assertRegex(grammar, rf'(?m)^{command} +=')
                self.assertIn(f"`{command}`", catalogue)

    def test_the_live_cases_add_up(self) -> None:
        """37 refused cases: 26 errors and the listed exceptions; 8 that ran are errors on purpose."""
        text = _read(SPEC)
        exceptions = _section(text, "#### Refused and not reported", "### Catalogues")
        cases = [case for line in exceptions.splitlines() if line.startswith("| `") for case in re.findall(r"`([a-z0-9]+(?:-[a-z0-9]+)+)`", line.split(" | ")[0])]
        self.assertEqual(len(cases), len(set(cases)))
        self.assertEqual(len(cases), 37 - 26)
        self.assertIn("Of the 37 cases a tenant refused (`error_contains`), 26 MUST be an error of the engine and 11 are", text)
        silent = next(line for line in text.splitlines() if line.startswith("- Of the 93 cases a tenant ran"))
        self.assertEqual(len(re.findall(r"`[a-z0-9]+(?:-[a-z0-9]+)+`", silent.split("`sq-on-let-field")[0])), 8)


class ListingTests(unittest.TestCase):
    def test_listed_everywhere_the_datadog_language_is(self) -> None:
        self.assertIn("[specs/languages/s1ql-1.0.md](specs/languages/s1ql-1.0.md)", _read(ROOT / "SPECS.md"))
        self.assertIn("| S1QL language (queryLang 2.0) | 1.5 |", _read(ROOT / "SPECS.md"))
        self.assertIn("specs/languages/s1ql-1.0.md", _read(ROOT / "llms.txt"))
        self.assertIn("specs/languages/s1ql-1.0", json.loads(_read(ROOT / "site" / "meta.json"))["pages"])
        self.assertIn("(0035-sentinelone-s1ql-language.md)", _read(ROOT / "rfcs" / "README.md"))

    def test_rfc_header(self) -> None:
        head = _read(RFC).split("## Summary", 1)[0]
        for label in ("RFC", "Title", "Author", "Status", "Created", "Accepted", "Spec", "Issue", "Implementation", "Related"):
            self.assertRegex(head, rf"(?m)^- \*\*{label}:\*\* ", f"{label} line")
        self.assertIn("- **Status:** accepted", head)
        self.assertIn("- **Accepted:** 2026-12-19", head)

    def test_sentinel_one_platform_names_the_language(self) -> None:
        text = _read(PLATFORM)
        self.assertIn('version: "1.11"', text)
        self.assertIn("(../languages/s1ql-1.0.md)", text)
        self.assertIn("### Query validation", text)
        self.assertIn("STAR rule creation", text)
        self.assertIn("(../languages/s1ql-1.0.md#profiles)", text)

    def test_no_current_text_says_a_hunt_is_unchecked(self) -> None:
        """History rows keep what was true at their date; everything before them must agree with the profile."""
        for name in ("validation.md", "platforms/index.md", "platforms/sentinel-one-1.0.md", "objects/rule-1.0.md", "objects/rule-1.1.md", "languages/s1ql-1.0.md"):
            text = _read(ROOT / "specs" / name).split("\n## History", 1)[0]
            with self.subTest(spec=name):
                self.assertNotRegex(text, r"no offline (PowerQuery )?engine|not checked offline in opentide|PowerQuery is not checked offline|is PowerQuery and is not (checked|injected)")

    def test_sentinel_one_examples_and_fixtures_are_s1ql_2(self) -> None:
        paths = [PLATFORM, ROOT / "fixtures" / "platforms" / "sentinel-one.yaml"]
        paths += sorted((ROOT / "fixtures" / "deployment" / "invalid").glob("rule-with-rule-id*.yaml"))
        paths += sorted((ROOT / "fixtures" / "drift" / "sentinel_one" / "reverse").glob("*.json"))
        for path in paths:
            text = _read(path)
            if path == PLATFORM:
                text = _section(text, "## Examples", "## History")
            with self.subTest(path=path.name):
                self.assertNotRegex(text, LEGACY)


if __name__ == "__main__":
    unittest.main()
