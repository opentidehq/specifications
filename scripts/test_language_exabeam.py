#!/usr/bin/env python3
"""Conformance tests for specs/languages/exabeam-1.0.md.

The reference checker (exabeam_language.py) runs every conformance query, the spec's own
examples, and the published Exabeam queries quoted in RFC 0018. The tests also tie the
spec's diagnostic and highlight tables to the checker, so neither can drift from the other.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from exabeam_language import CAPTURES, ERRORS, WARNINGS, analyze

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "languages" / "exabeam-1.0.md"
RFC = ROOT / "rfcs" / "0018-exabeam-platform.md"
LANG = ROOT / "fixtures" / "languages" / "exabeam"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
CATALOGUE_CODES = {"exabeam_unknown_field", "exabeam_string_field_number", "exabeam_unknown_value"}
# The HighlightSpec legend in opentidehq/language-server highlights/spec.toml (0.3.0).
HIGHLIGHT_LEGEND = {
    "comment", "keyword", "operator", "operator.pipe", "function", "function.builtin", "type", "variable",
    "property", "string", "number", "boolean", "constant", "punctuation", "punctuation.bracket",
    "punctuation.delimiter", "error", "tide.keyword", "tide.property", "tide.uuid", "tide.schema",
    "markdown.heading", "markdown.emphasis", "markdown.strong", "markdown.code", "markdown.link",
    "markdown.list", "markdown.quote", "macro",
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _profile(path: Path) -> str:
    return path.name.split(".")[-2]


def _table_codes(text: str, heading: str, until: str) -> list[str]:
    section = text[text.index(heading) : text.index(until)]
    return re.findall(r"^\| `(exabeam_[a-z_0-9]+)` \|", section, flags=re.MULTILINE)


class SpecShapeTests(unittest.TestCase):
    def test_frontmatter_and_sections(self) -> None:
        text = _read(SPEC)
        self.assertIn("spec: language-exabeam", text)
        self.assertIn("status: normative", text)
        self.assertEqual(re.findall(r"^## (.+)$", text, flags=re.MULTILINE), SECTIONS)

    def test_table_code_spans_escape_pipes(self) -> None:
        """A `|` in a code span still splits a GFM table cell; the docs site's MDX then fails."""
        for path in (SPEC, ROOT / "specs" / "platforms" / "exabeam-1.0.md"):
            in_code = False
            for number, line in enumerate(_read(path).splitlines(), 1):
                if line.startswith("```"):
                    in_code = not in_code
                if in_code or not line.startswith("|"):
                    continue
                for span in re.finditer(r"(`+)(.+?)\1", line):
                    with self.subTest(path=path.name, line=number):
                        self.assertNotRegex(span.group(2), r"(?<!\\)\|")

    def test_diagnostic_tables_match_the_checker(self) -> None:
        text = _read(SPEC)
        errors = _table_codes(text, "#### Errors", "#### Warnings")
        warnings = _table_codes(text, "#### Warnings", "#### Reserved words")
        self.assertEqual(set(errors), ERRORS)
        self.assertEqual(set(warnings), WARNINGS)
        self.assertEqual(len(errors), len(set(errors)))
        self.assertFalse(set(errors) & set(warnings))

    def test_language_id_is_not_eql(self) -> None:
        text = _read(SPEC)
        self.assertIn("The opentide language id is **`exabeam`**, and a query file ends in **`.exabeam`**.", text)
        self.assertIn("opentide never does, because `eql` is Elastic's Event Query Language", text)

    def test_highlight_table_uses_existing_captures(self) -> None:
        text = _read(SPEC)
        section = text[text.index("### Highlighting") : text.index("### Diagnostics")]
        table_captures = set(re.findall(r"\| `([a-z.]+)` \|\n", section))
        self.assertEqual(table_captures, set(CAPTURES))
        self.assertLessEqual(set(CAPTURES), HIGHLIGHT_LEGEND)

    def test_validation_lists_the_warnings(self) -> None:
        text = _read(ROOT / "specs" / "validation.md")
        for code in WARNINGS:
            self.assertIn(f"`{code}`", text)


class ConformanceTests(unittest.TestCase):
    def test_valid_queries_are_clean(self) -> None:
        paths = sorted((LANG / "valid").glob("*.exabeam"))
        self.assertGreaterEqual(len(paths), 8)
        for path in paths:
            with self.subTest(path=path.name):
                self.assertEqual(analyze(_read(path), _profile(path)).codes, [])

    def test_each_invalid_query_reports_its_code(self) -> None:
        paths = sorted((LANG / "invalid").glob("*.exabeam"))
        for path in paths:
            code = path.name.split(".")[0]
            with self.subTest(path=path.name):
                self.assertEqual(set(analyze(_read(path), _profile(path)).codes), {code})

    def test_every_catalogue_free_code_has_a_fixture(self) -> None:
        covered = {p.name.split(".")[0] for p in (LANG / "invalid").glob("*.exabeam")}
        self.assertEqual(covered, (ERRORS | WARNINGS) - CATALOGUE_CODES)

    def test_highlight_goldens(self) -> None:
        paths = sorted((LANG / "highlight").glob("*.exabeam"))
        self.assertGreaterEqual(len(paths), 3)
        for path in paths:
            with self.subTest(path=path.name):
                text = _read(path)
                golden = json.loads(_read(path.with_suffix(".tokens.json")))
                tokens = analyze(text, _profile(path)).tokens
                self.assertEqual(
                    [{"text": text[t.start : t.end], "range": [t.start, t.end], "capture": t.capture} for t in tokens],
                    golden,
                )
                self.assertLessEqual({t["capture"] for t in golden}, set(CAPTURES))

    def test_spec_examples_parse(self) -> None:
        text = _read(SPEC)
        examples = text.split("## Examples", 1)[1]
        blocks = re.findall(r"```text\n(.*?)\n```", examples, flags=re.DOTALL)
        self.assertEqual(len(blocks), 3)
        self.assertEqual(analyze(blocks[0], "rule").codes, [])
        self.assertEqual(analyze(blocks[1], "rule").codes, [])
        self.assertEqual(analyze(blocks[2], "search").codes, [])
        self.assertEqual(analyze(blocks[2], "rule").codes, ["exabeam_advanced_in_rule"])

    def test_what_the_grammar_refuses(self) -> None:
        """Each query breaks one rule of the two grammars that the checker once did not hold."""
        rows = {
            'a: AND b:"c"': "exabeam_parse_error",
            'OR:"x"': "exabeam_parse_error",
            "a AND OR(b)": "exabeam_parse_error",
            "a:AND(b)": "exabeam_parse_error",
            "a:TO": "exabeam_parse_error",
            "a:(b, in)": "exabeam_parse_error",
            'a:"b" AND': "exabeam_parse_error",
            'WHERE a:"b" AND LIMIT 5': "exabeam_parse_error",
            'WHERE a:"b" OR select c': "exabeam_parse_error",
            "WHERE SELECT a": "exabeam_parse_error",
            "SELECT a AS b.c": "exabeam_parse_error",
            "SELECT a AS b-c": "exabeam_parse_error",
            "SELECT a AS GROUP-BY": "exabeam_parse_error",
            'FROM a.b c:"d"': "exabeam_parse_error",
            'a:RGX("x",)': "exabeam_parse_error",
            'SELECT RGX_EXTRACT(a "x")': "exabeam_parse_error",
            'SELECT RGX_EXTRACT(a, "x",)': "exabeam_parse_error",
            'SELECT RGX_EXTRACT("x", a)': "exabeam_function_arity",
            "SELECT a | FOREACH a [FOREACH b [SELECT c]]": "exabeam_parse_error",
            '*"x"': "exabeam_bare_wildcard",
            "*| SELECT a": "exabeam_bare_wildcard",
            "SELECT a | FOREACH a [WHERE b:@]": "exabeam_parse_error",
            "SELECT a | FOREACH a [WHERE b:@1]": "exabeam_parse_error",
        }
        for query, code in rows.items():
            with self.subTest(query=query):
                self.assertEqual([d.code for d in analyze(query, "search").errors], [code])

    def test_what_the_grammar_accepts(self) -> None:
        """Queries the checker once refused, and their neighbours."""
        for query in (
            'from-host:"x"',
            'limit-of:"x" AND group-by-x:"y"',
            'web in-reply:"x"',
            'WHERE limit:"5"',
            'to:"joe" AND in:"x"',
            'WHERE a:"b" AND limit:"5"',
            "WHERE (web OR limit)",
            'a IN "b" . "c"',
            "SELECT a | FOREACH a [WHERE b < @a AND c:(@a, @a.b)]",
        ):
            with self.subTest(query=query):
                self.assertEqual(analyze(query, "search").errors, [])

    def test_spec_example_table(self) -> None:
        rows = {
            'user != "SYSTEM"': ["exabeam_not_equal"],
            'subject:"app" NOT vendor:"Exabeam"': ["exabeam_implicit_operator"],
            'process_command_line: contains("-enc")': ["exabeam_unknown_function"],
            "src_ip:[fd00::/8]": ["exabeam_ipv6_range"],
            'user IN "Executives" OR src_ip IN "Admins"': ["exabeam_context_table_or", "exabeam_context_table_or"],
        }
        text = _read(SPEC)
        for query, codes in rows.items():
            with self.subTest(query=query):
                self.assertIn(f"| `{query}` |", text)
                self.assertEqual(analyze(query, "rule").codes, codes)

    def test_published_exabeam_queries_parse(self) -> None:
        """The queries RFC 0018 quotes from Exabeam's own content are clean under their profile."""
        text = _read(RFC)
        block = text.split("**Real content.**", 1)[1].split("```text\n", 1)[1].split("\n```", 1)[0]
        lines = block.splitlines()
        self.assertEqual(len(lines), 4)
        for line in lines[:3]:
            self.assertEqual(analyze(line, "rule").codes, [], line)
        self.assertEqual(analyze(lines[3], "search").codes, [])


class SemanticsTests(unittest.TestCase):
    def test_profiles(self) -> None:
        query = 'SELECT user WHERE activity_type:"app-login"'
        self.assertEqual(analyze(query, "rule").codes, ["exabeam_advanced_in_rule"])
        self.assertEqual(analyze(query, "search").codes, [])
        self.assertTrue(analyze('vendor:"a" | SELECT vendor', "search").advanced)
        self.assertFalse(analyze('vendor:"a" AND NOT b:"c"', "search").advanced)

    def test_operators_any_case_keywords_one_case(self) -> None:
        self.assertEqual(analyze('vendor:"a" and not user:"b"', "rule").codes, [])
        self.assertEqual(analyze('select user where vendor:"a"', "search").codes, [])
        self.assertEqual(analyze('SELECT user Where vendor:"a"', "search").codes, ["exabeam_keyword_case"])

    def test_regex_is_re2(self) -> None:
        for pattern, ok in (
            ("^a+b$", True),
            ("(?i)admin", True),
            ("(a)\\1", False),
            ("foo(?=bar)", False),
            ("a{2,", True),
            ("[a-", False),
            # RE2 receives the body as written: `\\s` is a literal backslash then `s`.
            ("back\\\\slash", True),
            ("\\(Microsoft\\)", True),
            ("\\pL+", True),
            ("\\p{Greek}", True),
            ("end\\z", True),
            ("\\x{263a}", True),
            ("\\Q.*\\E", True),
            ("(?<n>a)", True),
            ("(?P<n>a)", True),
            ("[a?+]", True),
            ("[*+]", True),
            ("a(?i)b", True),
            ("(?U)a+", True),
            ("[[:alpha:]]+", True),
            ("end\\Z", False),
            ("a{1001}", False),
            ("a{2,1001}", False),
            ("a*+", False),
            ("a{2}+", False),
            ("(?>a)", False),
            ("(?P=n)", False),
            ("(?#note)a", False),
            ("(?x)a", False),
            ("a$?", True),
            ("^*a", True),
            ("\\\\b+", True),
            ("a\\\u00a0b", False),
            ("\\\\0", True),
            ("\\\\012", True),
            ("\\\\12", True),
            ("\\\\18", False),
            ("[[:foo:]]", False),
            ("[[:^alpha:]]", True),
            ("(?P<a.b>x)", False),
            ("(?P<1a>x)", True),
            ("(?<n>a)(?<n>b)", False),
            ("[\\\\Q]\\\\E]", False),
            ("(" * 999 + "a" + ")" * 999, True),
            ("(" * 1001 + "a" + ")" * 1001, False),
        ):
            with self.subTest(pattern=pattern):
                codes = analyze(f'process_name:RGX("{pattern}")', "rule").codes
                self.assertEqual(codes == [], ok, codes)

    def test_ranges(self) -> None:
        cases = {
            "count:[1 TO 5]": [],
            "count:[1 TO *]": [],
            "count:[* TO *]": ["exabeam_range"],
            "count:[5 TO 1]": ["exabeam_range"],
            "count:[1 TO 5}": ["exabeam_range"],
            "src_ip:[10.0.0.9 TO 10.0.0.1]": ["exabeam_range"],
            "src_ip:[10.0.0.0/33]": ["exabeam_range"],
            "count:[1 TO 10.0.0.1]": ["exabeam_range"],
        }
        for query, codes in cases.items():
            with self.subTest(query=query):
                self.assertEqual(analyze(query, "rule").codes, codes)

    def test_time_fields_take_ranges(self) -> None:
        self.assertEqual(analyze("approxLogTime:[1730000000000 TO *]", "rule").codes, [])
        self.assertEqual(analyze('approxLogTime:"1730000000000"', "rule").codes, ["exabeam_time_exact"])

    def test_time_fields_take_instants(self) -> None:
        cases = {
            "time:1700000000000": ["exabeam_time_exact"],
            "time:2024-01-01T00:00:00Z": ["exabeam_time_exact"],
            "time:null": [],
            "time:[1800000000000 TO 2024-01-01T00:00:00Z]": ["exabeam_range"],
            "time:[1700000000000 TO 2024-01-01T00:00:00Z]": [],
            "time:[2024-01-01T10:00:00+05:00 TO 2024-01-01T06:00:00Z]": [],
            "time:[2024-01-01T10:00:00Z TO 2024-01-01T06:00:00Z]": ["exabeam_range"],
            "bytes:[1700000000000 TO 1800000000000]": [],
        }
        for query, codes in cases.items():
            with self.subTest(query=query):
                self.assertEqual(analyze(query, "rule").codes, codes)

    def test_a_datetime_is_a_real_one(self) -> None:
        real = [
            "2024-02-29T00:00:00Z", "2000-02-29T23:59:59.999", "2024-12-31T00:00:00+23:59", "2024-04-30T00:00:00-08:00",
        ]
        unreal = [
            "2024-00-01T00:00:00Z", "2024-13-01T00:00:00Z", "2024-01-00T00:00:00Z", "2024-01-32T00:00:00Z",
            "2024-04-31T00:00:00Z", "2023-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2024-02-30T00:00:00Z",
            "2024-01-01T24:00:00Z", "2024-01-01T00:60:00Z", "2024-01-01T00:00:60Z", "2024-01-01T00:00:00+24:00",
            "2024-01-01T00:00:00-00:60",
        ]
        for text, codes in [(t, []) for t in real] + [(t, ["exabeam_range"]) for t in unreal]:
            for query in (f"time:[{text} TO *]", f"time:[* TO {text}]"):
                with self.subTest(query=query):
                    self.assertEqual(analyze(query, "rule").codes, codes)

    def test_operator_words_are_never_operands(self) -> None:
        for query in ('AND x:"a"', 'OR x:"a"', 'x:"a" AND AND y:"b"', 'x:"a" AND OR y:"b"', 'NOT AND x:"a"', 'x:"a" IN', "TO", 'x:"a" and'):
            with self.subTest(query=query):
                self.assertIn("exabeam_parse_error", analyze(query, "rule").codes)

    def test_clause_order_after_a_filter(self) -> None:
        for query in ('WHERE vendor:"x" SELECT user', 'WHERE vendor:"x" FROM t'):
            with self.subTest(query=query):
                self.assertEqual(analyze(query, "search").codes, ["exabeam_clause_order"])
        self.assertEqual(
            analyze('SELECT user WHERE a:"b" WHERE c:"d"', "search").codes, ["exabeam_clause_order"]
        )

    def test_review_round_grammar(self) -> None:
        """The cases the spec review found where the grammar and the checker disagreed."""
        search = {
            'c-table IN "Admins"': [],
            'a.b-c IN "T"': [],
            'SELECT first-name WHERE vendor:"x"': [],
            'SELECT c-uri, COUNT(*) GROUP-BY c-uri': [],
            'SELECT User, COUNT(*) GROUP-BY user': [],
            'SELECT user As u': ["exabeam_keyword_case"],
            'vendor:"x" AS t': [],
            'vendor:"x" |': ["exabeam_parse_error"],
            '| SELECT user': ["exabeam_parse_error"],
            'SELECT user | | SELECT user': ["exabeam_parse_error"],
            'SELECT user vendor:"x"': ["exabeam_parse_error"],
        }
        for query, codes in search.items():
            with self.subTest(query=query):
                self.assertEqual(analyze(query, "search").codes, codes)
        self.assertTrue(analyze('vendor:"x" AS t', "search").advanced)
        rule = {
            'c-group-by:"x"': [],
            'c-order-by:"x"': [],
            "x:rgx(\"a\")": [],
            "x:Wld(\"a\")": [],
            "user:'bob'": [],
            "user IN 'Admins'": [],
            'bytes > "100"': [],
            'bytes > "abc"': ["exabeam_parse_error"],
        }
        for query, codes in rule.items():
            with self.subTest(query=query):
                self.assertEqual(analyze(query, "rule").codes, codes)

    def test_the_first_reading_that_starts_is_the_one_meant(self) -> None:
        """What two rules could read, and the words that are no name and no value."""
        parse, search = ["exabeam_parse_error"], "search"
        cases = {
            'time: AND a:"b"': parse,
            "time:@": parse,
            'count:[-10 TO-5]': [],
            "count:[1 TOx 5]": parse,
            "a:[10.0.0.0/008]": ["exabeam_range"],
            "a < \u0663": parse,
            "SELECT a LIMIT \u0663": parse,
            'a:"x\0y"': parse,
            'SELECT RGX_EXTRACT("a", "b")': ["exabeam_function_arity"],
            'SELECT RGX_EXTRACT("a", b)': ["exabeam_function_arity"],
            "SELECT NOT": parse,
            "SELECT a, and": parse,
            "SELECT COUNT(or)": parse,
            "SELECT a GROUP-BY not": parse,
            "WHERE a: LIMIT 5": parse,
            "WHERE a: SELECT b": parse,
            'WHERE a:"b" AND limit:"5"': [],
            'WHERE a:"b" limit:"5"': parse,
            "SELECT from": [],
            "known as speedlimit zone": [],
            "a:b (c OR d)": ["exabeam_unknown_function"],
        }
        for query, codes in cases.items():
            with self.subTest(query=query):
                self.assertEqual([d.code for d in analyze(query, search).errors], codes)

    def test_a_keyword_is_in_ascii_letters(self) -> None:
        # Python folds a dotless i and a long s into `I` and `S`: no keyword has either.
        for query in ("a:\u0131n", "WHERE a:\u017felect", "\u0131n", "a l\u0131m\u0131t 5"):
            with self.subTest(query=query):
                self.assertNotIn("exabeam_parse_error", [d.code for d in analyze(query, "search").errors])
        self.assertNotIn("exabeam_advanced_in_rule", [d.code for d in analyze("a l\u0131m\u0131t 5", "rule").errors])
        self.assertIn("exabeam_parse_error", [d.code for d in analyze("a:In", "search").errors])

    def test_context_tables_are_reported(self) -> None:
        self.assertEqual(len(analyze('user IN "A" AND src_ip IN "B"."IP"', "rule").context_tables), 2)
        self.assertEqual(analyze('message:"user signed in \'admin\'"', "rule").context_tables, [])

    def test_foreach_scope(self) -> None:
        ok = 'vendor:"a" | FOREACH host [ SELECT user WHERE src_host: @host ]'
        self.assertEqual(analyze(ok, "search").codes, [])
        self.assertEqual(analyze("src_host: @host", "search").codes, ["exabeam_foreach_reference"])

    def test_highlight_examples(self) -> None:
        def caps(query: str, profile: str = "rule") -> list[tuple[str, str]]:
            return [(query[t.start : t.end], t.capture) for t in analyze(query, profile).tokens]

        self.assertEqual(
            caps('src_ip:[10.0.0.0/8]'),
            [("src_ip", "property"), (":", "operator"), ("[", "punctuation.bracket"), ("10.0.0.0/8", "constant"), ("]", "punctuation.bracket")],
        )
        self.assertEqual(
            caps('user IN "Admins"."Name"'),
            [("user", "property"), ("IN", "keyword"), ('"Admins"', "type"), (".", "punctuation.delimiter"), ('"Name"', "type")],
        )
        self.assertIn(("!=", "error"), caps('user != "x"'))
        self.assertIn(("RGXi", "function.builtin"), caps('a:RGXi("x")'))
        self.assertIn(("true", "boolean"), caps("parsed:true"))
        self.assertIn(("null", "constant"), caps("dest_port:null"))


if __name__ == "__main__":
    unittest.main()
