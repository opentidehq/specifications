#!/usr/bin/env python3
"""Consistency tests for specs/languages/sigma-1.0.md and fixtures/languages/sigma/.

There is no reference checker here (opentide's `crates/opentide-sigma` runs these fixtures): the
tests tie the spec's diagnostics table, its catalogue counts, its examples, and its fixtures to
one another, and to the indexes. pySigma is the conformance reference. When it is installed
(`pip install pysigma`), the tests also load every fixture with it: each valid fixture loads,
each fixture of an error code is refused, and every other fixture loads, except the documented
exceptions below. The last run used pySigma 2.5.0.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "languages" / "sigma-1.0.md"
HARFANGLAB = ROOT / "specs" / "platforms" / "harfanglab-1.0.md"
LANG = ROOT / "fixtures" / "languages" / "sigma"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
DIALECTS = {"standard", "harfanglab"}
# Each code with the severity text of the spec's table (standard first, then harfanglab, when they differ).
CODES = {
    "sigma_parse_error": "error",
    "sigma_duplicate_key": "error",
    "sigma_missing_attribute": "error; warning for `correlation.group-by`",
    "sigma_attribute_type": "error; warning for a `YYYY/M/D` date and an over-long `description`, and under `harfanglab` for a tag with no namespace (HarfangLab's model takes free-form tags such as `ransomware`)",
    "sigma_unknown_identifier": "error",
    "sigma_pattern_matches_none": "error",
    "sigma_unknown_modifier": "error",
    "sigma_modifier_combination": "error; warning for a bare encoding, `all` on one value, and under `harfanglab` a misused `version` other than `version` alone",
    "sigma_invalid_regex": "error; warning for constructs outside the appendix",
    "sigma_invalid_cidr": "error",
    "sigma_comparison_decimal": "error (`harfanglab` only)",
    "sigma_aggregation": "error; warning under `harfanglab` for an aggregation other than `count()`",
    "sigma_modifier_unsupported": "error (`harfanglab` only)",
    "sigma_unknown_logsource": "hint / error; warning under `harfanglab` for a log source its tenant is not known to refuse",
    "sigma_unknown_field": "hint / error; warning under `harfanglab` for a field its tenant is not known to refuse",
    "sigma_unused_identifier": "warning",
    "sigma_all_of_them": "hint",
    "sigma_unknown_attribute": "hint",
}
# Codes whose severity differs by dialect need a fixture for each dialect.
BY_DIALECT = {"sigma_aggregation", "sigma_unknown_logsource", "sigma_unknown_field"}
HARFANGLAB_ONLY = {"sigma_modifier_unsupported", "sigma_comparison_decimal"}
# Codes with a warning form ("error; warning for ..."): a `.warning.sigma` fixture shows it.
WARNING_FORM = {
    "sigma_missing_attribute", "sigma_attribute_type", "sigma_modifier_combination", "sigma_invalid_regex",
    "sigma_aggregation", "sigma_unknown_logsource", "sigma_unknown_field",
}
# The pySigma exceptions: fixtures where the engine reports an error and pySigma loads, or the reverse.
# A modifier outside HarfangLab's list is an error because the tenant refuses the rule; pySigma has no dialect.
ORACLE_LOADS_BUT_ERROR = {
    "sigma_duplicate_key.standard.sigma",
    "sigma_modifier_unsupported.harfanglab.sigma",
    # pySigma reads a reserved word as the identifier it names where no operator fits.
    "sigma_parse_error.harfanglab.sigma",
    # A log source and a field the tenant refuses.
    "sigma_unknown_logsource.harfanglab.sigma",
    "sigma_unknown_field.harfanglab.sigma",
    # A search identifier with no value, and an IPv6 zone id in a network: under both dialects.
    "sigma_attribute_type.harfanglab.sigma",
    "sigma_invalid_cidr.harfanglab.sigma",
}
# An aggregation other than `count()` is a warning under `harfanglab`; pySigma refuses every aggregation.
ORACLE_REFUSES_BUT_NOT_ERROR = {
    "sigma_aggregation.harfanglab.warning.sigma",
    # A misused `version` is a warning under `harfanglab`; pySigma has no `version` modifier.
    "sigma_modifier_combination.harfanglab.warning.sigma",
}
# Valid fixtures of the `harfanglab` dialect that pySigma refuses: its upper-case `AND` and `OR`.
VALID_ORACLE_REFUSES = {"upper-case-keywords.harfanglab.sigma"}
# Error-severity codes whose first fixture is an error: pySigma must refuse it.
ERROR_CODES = {
    "sigma_parse_error", "sigma_duplicate_key", "sigma_missing_attribute", "sigma_attribute_type",
    "sigma_unknown_identifier", "sigma_pattern_matches_none", "sigma_unknown_modifier",
    "sigma_modifier_combination", "sigma_invalid_regex", "sigma_invalid_cidr", "sigma_aggregation",
    "sigma_modifier_unsupported",
}
# The HighlightSpec legend, opentide's highlights/spec.toml (0.3.3).
HIGHLIGHT_LEGEND = {
    "comment", "keyword", "operator", "operator.pipe", "function", "function.builtin", "type", "variable",
    "property", "string", "number", "boolean", "constant", "punctuation", "punctuation.bracket",
    "punctuation.delimiter", "error", "tide.keyword", "tide.property", "tide.uuid", "tide.schema",
    "markdown.heading", "markdown.emphasis", "markdown.strong", "markdown.code", "markdown.link",
    "markdown.list", "markdown.quote", "macro",
}
MODIFIERS_21 = [
    "all", "base64", "base64offset", "cased", "cidr", "contains", "endswith", "exists", "expand", "fieldref",
    "gt", "gte", "lt", "lte", "re", "startswith", "utf16", "utf16le", "utf16be", "wide", "windash",
]
# The documented modifiers a HarfangLab 6.3.25 tenant refuses as unknown (opentide#4196).
REFUSED_6 = ["exists", "cased", "windash", "wide", "utf16", "expand"]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _section(text: str, start: str, end: str) -> str:
    return text[text.index(start) : text.index(end, text.index(start))]


def _fixtures(kind: str) -> list[Path]:
    return sorted((LANG / kind).glob("*.sigma"))


def _parts(path: Path) -> tuple[str, str, bool]:
    """(code or name, dialect, is a warning-form fixture) of `<name>.<dialect>[.warning].sigma`."""
    parts = path.name.split(".")
    assert parts[-1] == "sigma"
    warning = parts[-2] == "warning"
    if warning:
        parts = parts[:-1]
    return parts[0], parts[1], warning


def _diagnostic_rows() -> list[list[str]]:
    section = _section(_read(SPEC), "### Diagnostics", "### The pySigma oracle")
    rows = []
    for line in section.splitlines():
        if re.match(r"^\| `sigma_", line):
            rows.append([cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]])
    return rows


class SpecShapeTests(unittest.TestCase):
    def test_frontmatter(self) -> None:
        front = _read(SPEC).split("---", 2)[1]
        for line in ("spec: language-sigma", 'version: "1.15"', "schema_id: null", "status: normative", "supersedes: null"):
            self.assertIn(f"\n{line}\n", front)

    def test_sections_in_order(self) -> None:
        self.assertEqual(re.findall(r"^## (.+)$", _read(SPEC), flags=re.MULTILINE), SECTIONS)

    def test_language_identity(self) -> None:
        text = _read(SPEC)
        self.assertIn("The opentide language id is **`sigma`**, a Sigma file ends in **`.sigma`**", text)
        for dialect in DIALECTS:
            self.assertIn(f"| `{dialect}` |", _section(text, "### Dialects", "### Lexical structure"))

    def test_mdx_safe_prose(self) -> None:
        """Outside code, a bare `<`, `>`, `{` or `}` breaks the site's MDX; a `|` in a table's code span splits the cell."""
        for path in (SPEC, HARFANGLAB, ROOT / "rfcs" / "0036-sigma-language.md"):
            lines = _read(path).splitlines()
            body = lines.index("---", 1) + 1 if lines[0] == "---" else 0
            in_code = False
            for number, line in enumerate(lines[body:], body + 1):
                if line.startswith("```"):
                    in_code = not in_code
                    continue
                if in_code:
                    continue
                prose = re.sub(r"(`+).+?\1", "", line)
                prose = re.sub(r"\]\([^)]*\)", "]", prose)
                with self.subTest(path=path.name, line=number):
                    self.assertNotRegex(prose, r"[<>{}]")
                    if line.startswith("|"):
                        for span in re.finditer(r"(`+)(.+?)\1", line):
                            self.assertNotRegex(span.group(2), r"(?<!\\)\|")

    def test_highlight_captures_exist(self) -> None:
        section = _section(_read(SPEC), "### Highlighting", "### Diagnostics")
        captures = set(re.findall(r"\| `([a-z.]+)` \|$", section, flags=re.MULTILINE))
        self.assertTrue(captures)
        self.assertLessEqual(captures, HIGHLIGHT_LEGEND)

    def test_condition_keywords_match_the_grammar(self) -> None:
        grammar = _section(_read(SPEC), "```ebnf", "Binding, from least")
        for word in ('"or"', '"and"', '"not"', '"of"', '"1"', '"any"', '"all"', '"them"'):
            self.assertIn(word, grammar)


class DiagnosticsTests(unittest.TestCase):
    def test_table_lists_every_code_once_with_its_severity(self) -> None:
        rows = _diagnostic_rows()
        codes = [row[0].strip("`") for row in rows]
        self.assertEqual(sorted(codes), sorted(CODES))
        self.assertEqual(len(codes), len(set(codes)))
        for row in rows:
            with self.subTest(code=row[0]):
                self.assertEqual(len(row), 4, "code, severity, trigger, example")
                self.assertEqual(row[1], CODES[row[0].strip("`")])
                self.assertTrue(row[2] and row[3])

    def test_every_code_has_an_invalid_fixture_per_dialect(self) -> None:
        found: dict[str, set[str]] = {}
        for path in _fixtures("invalid"):
            code, dialect, _ = _parts(path)
            found.setdefault(code, set()).add(dialect)
        self.assertEqual(set(found), set(CODES))
        for code, dialects in found.items():
            with self.subTest(code=code):
                if code in BY_DIALECT:
                    self.assertEqual(dialects, DIALECTS)
                elif code in HARFANGLAB_ONLY:
                    self.assertEqual(dialects, {"harfanglab"})
                else:
                    self.assertIn("standard", dialects)

    def test_warning_form_fixtures(self) -> None:
        with_warning = {_parts(p)[0] for p in _fixtures("invalid") if _parts(p)[2]}
        self.assertEqual(with_warning, WARNING_FORM)

    def test_every_invalid_fixture_names_a_code_and_a_dialect(self) -> None:
        paths = _fixtures("invalid")
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.name):
                code, dialect, _ = _parts(path)
                self.assertIn(code, CODES)
                self.assertIn(dialect, DIALECTS)
                self.assertTrue(_read(path).strip())

    def test_valid_fixtures_exist(self) -> None:
        paths = _fixtures("valid")
        self.assertGreaterEqual(len(paths), 8)
        self.assertEqual({_parts(path)[1] for path in paths}, DIALECTS)
        for path in paths:
            with self.subTest(path=path.name):
                self.assertFalse(_parts(path)[2])
                self.assertTrue(_read(path).strip())

    def test_spec_examples_are_fixtures(self) -> None:
        examples = _read(SPEC).split("## Examples", 1)[1]
        blocks = re.findall(r"```yaml\n(.*?)\n```", examples, flags=re.DOTALL)
        fixtures = {_read(path).rstrip("\n"): path.name for path in _fixtures("valid")}
        self.assertEqual(
            [fixtures.get(block) for block in blocks],
            [
                "whoami-execution.standard.sigma",
                "encoded-powershell-office.standard.sigma",
                "whoami-parent-cmd.harfanglab.sigma",
                "failed-logins-then-success.standard.sigma",
                "filter-administrator.standard.sigma",
            ],
        )


class OracleExceptionTests(unittest.TestCase):
    """The spec's exceptions table covers every fixture on which pySigma and the severities disagree."""

    def test_the_fixtures_that_differ_are_listed(self) -> None:
        section = _section(_read(SPEC), "### The pySigma oracle", "## Relationships")
        rows = "\n".join(re.findall(r"^\| (`sigma_.+?) \|", section, flags=re.MULTILINE))
        differing = ORACLE_LOADS_BUT_ERROR | ORACLE_REFUSES_BUT_NOT_ERROR | {"sigma_comparison_decimal.harfanglab.sigma"}
        for name in differing:
            with self.subTest(fixture=name):
                self.assertIn(f"`{name.split('.')[0]}`", rows)
        # `upper-case-keywords.harfanglab.sigma`: pySigma's refusal is the parse error the dialect does not report.
        self.assertIn("An upper-case `AND` or `OR` between two operands is a keyword", section)

    def test_the_rfc_counts_the_codes_and_the_fixtures(self) -> None:
        rfc = _read(ROOT / "rfcs" / "0036-sigma-language.md")
        self.assertIn(f"{len(CODES)} codes, in [sigma-1.0]", rfc)
        # The RFC counts the files at acceptance (1.6); today's are pinned, so that none is lost unseen.
        self.assertIn("11 valid and 27 invalid conformance files at acceptance", rfc)
        self.assertEqual(len(_fixtures("valid")), 11)
        self.assertEqual(len(_fixtures("invalid")), 33)


class HarfangLabCatalogueTests(unittest.TestCase):
    """The platform spec's catalogue holds what the language spec says it holds."""

    def _families(self) -> dict[str, list[str]]:
        section = _section(_read(HARFANGLAB), "#### Field families", "#### Windows")
        rows = re.findall(r"^\| `(\w+)` \| [^|]+ \| (.+) \|$", section, flags=re.MULTILINE)
        families = {name: re.findall(r"`(\w+)`", members) for name, members in rows}
        # The eventlog family's members are listed in their own section.
        families["eventlog"] = self._eventlog_family()
        return families

    def _catalogue(self) -> dict[tuple[str, str], list[str]]:
        """Each pair's fields: its row's, then its families' members it does not list."""
        text = _read(HARFANGLAB)
        section = _section(text, "### Sigma catalogue", "### `yara` (HarfangLabYara)")
        families = self._families()
        pairs: dict[tuple[str, str], list[str]] = {}
        product = ""
        for line in section.splitlines():
            heading = re.match(r"^#### .*\(`product: (\w+)`\)", line)
            if heading:
                product = heading.group(1)
            row = re.match(r"^\| `(\w+)`(?: \(\*undocumented\*\))? \| (.+) \| (.*) \|$", line)
            if row and product:
                fields = re.findall(r"`(\w+)`", row.group(2))
                for family in re.findall(r"`(\w+)`", row.group(3)):
                    fields += [f for f in families[family] if f not in fields]
                pairs[(product, row.group(1))] = fields
        return pairs

    def test_counts(self) -> None:
        pairs = self._catalogue()
        by_product = {p: sum(1 for (q, _) in pairs if q == p) for p in ("windows", "linux", "macos")}
        self.assertEqual(by_product, {"windows": 70, "linux": 14, "macos": 9})
        self.assertEqual(len(pairs), 93)
        self.assertEqual(sum(len(v) for v in pairs.values()), 11127)
        self.assertEqual(len({f for v in pairs.values() for f in v}), 899)
        self.assertEqual(len(self._families()), 16)
        for key, fields in pairs.items():
            with self.subTest(pair=key):
                # Every category has fields, and the agent family's.
                self.assertIn("AgentHostname", fields)
        # A row lists no field twice (a member of its families may be one of its own).
        section = _section(_read(HARFANGLAB), "#### Windows", "### Exclusions")
        families = self._families()
        for row in re.findall(r"^\| `\w+`.* \| (.+) \| (.*) \|$", section, flags=re.MULTILINE):
            own = re.findall(r"`(\w+)`", row[0])
            self.assertEqual(len(own), len(set(own)), row[0][:60])
            for family in re.findall(r"`(\w+)`", row[1]):
                self.assertIn(family, families)
        # The seven event log fields the tenant refuses are not fields (#4199).
        for name in ("Computer", "Keywords", "Level", "Message", "Opcode", "Provider", "Task"):
            self.assertNotIn(name, pairs[("windows", "eventlog")])

    def test_the_spec_names_the_counts(self) -> None:
        text = _read(HARFANGLAB)
        self.assertIn("93 pairs, 11,127 field entries, and 16 [field families](#field-families)", text)
        self.assertIn("3 products, 93 (product, category) pairs, 11,127 field entries, and 16 field families.", text)
        spec = _read(SPEC)
        self.assertIn("93 (product, category) pairs, 11,127 field entries across them, 16 field families with listed members, and 16 modifiers", spec)

    def test_modifiers(self) -> None:
        text = _read(HARFANGLAB)
        section = _section(text, "#### Modifiers", "### Sigma catalogue")
        listed = re.findall(r"`(\w+)`", section.split("\n\n")[2])
        self.assertEqual(listed, MODIFIERS_21)
        # HarfangLab's own modifier, outside the specification's table.
        self.assertIn("HarfangLab 6.3 adds its own `version`", section)
        # The documented modifiers a 6.3.25 tenant refuses (opentide#4196), and the dialect's count.
        refused = re.findall(r"`(\w+)`", section.split("A 6.3.25 tenant refuses six of the documented modifiers as unknown, with HTTP 400: ", 1)[1].split(" (", 1)[0])
        self.assertEqual(sorted(refused), sorted(REFUSED_6))
        self.assertTrue(set(REFUSED_6) < set(MODIFIERS_21))
        self.assertIn("and `version`: 16 modifiers.", section)
        self.assertEqual(len(MODIFIERS_21) - len(REFUSED_6) + 1, 16)
        outside = {"neq", "i", "m", "s", "minute", "hour", "day", "week", "month", "year"}
        for name in outside:
            self.assertIn(f"`{name}`", section)
        spec_modifiers = set(re.findall(r"^\| `(\w+)`", _section(_read(SPEC), "### Value modifiers", "### Condition grammar"), flags=re.MULTILINE))
        self.assertTrue(set(MODIFIERS_21) <= spec_modifiers | {"startswith", "endswith", "contains", "utf16le", "utf16be", "utf16", "wide", "base64", "base64offset", "lt", "lte", "gt", "gte"})

    def test_fixtures_of_the_harfanglab_dialect_use_catalogue_fields(self) -> None:
        pairs = self._catalogue()
        for path in _fixtures("valid"):
            if _parts(path)[1] != "harfanglab":
                continue
            text = _read(path)
            product = re.search(r"product: (\w+)", text).group(1)  # type: ignore[union-attr]
            category = re.search(r"category: (\w+)", text)
            service = re.search(r"service: ([\w-]+)", text)
            fields = re.findall(r"^        ([\w.]+)(?:\|[\w|]+)?:", text, flags=re.MULTILINE)
            with self.subTest(path=path.name):
                if service:
                    self.assertIn(service.group(1), self._services())
                # language-sigma 1.11: a service with no category has the `eventlog` family.
                if category is None:
                    self.assertIsNotNone(service)
                    known = self._eventlog_family()
                else:
                    self.assertIn((product, category.group(1)), pairs)
                    known = pairs[(product, category.group(1))]
                for field in fields:
                    if field.startswith(("event_data.", "user_data.")):
                        continue
                    self.assertIn(field, known)

    def _eventlog_family(self) -> list[str]:
        section = _section(_read(HARFANGLAB), "#### The eventlog family", "#### Event data fields")
        (line,) = re.findall(r"^`\w+`(?:, `\w+`)*\.$", section, flags=re.MULTILINE)
        return re.findall(r"`(\w+)`", line)

    def test_the_eventlog_family_is_the_recorded_one(self) -> None:
        family = self._eventlog_family()
        self.assertEqual(len(family), 87)
        self.assertTrue({"EventID", "LogName", "TargetUserName", "LogonType", "Channel"} <= set(family))
        refused = {"Computer", "Keywords", "Level", "Message", "Opcode", "Provider", "Task"}
        self.assertFalse(refused & set(family))
        self.assertFalse(refused & set(self._catalogue()[("windows", "eventlog")]))

    def _services(self) -> set[str]:
        section = _section(_read(HARFANGLAB), "#### Services", "#### The eventlog family")
        (line,) = re.findall(r"^`[\w-]+`(?:, `[\w-]+`)*\.$", section, flags=re.MULTILINE)
        return set(re.findall(r"`([\w-]+)`", line))

    def test_the_dialect_takes_a_service(self) -> None:
        """language-sigma 1.4: a service with or without a category, the services warning, the event log prefixes."""
        text = _read(SPEC)
        self.assertNotIn("A `product` and a `category` are required", text)
        self.assertIn("A `product` is required, with a `category`, a `service`, or both", text)
        self.assertIn("neither a `category` nor a `service`", text)
        self.assertIn("is never reported under a `service` or `eventlog`, and is an error elsewhere", text)
        # harfanglab-1.0 1.32 (opentide#4205): the eight a HarfangLab 6.3.25 tenant accepts.
        self.assertEqual(
            self._services(),
            {
                "application", "security", "system", "powershell", "powershell-classic", "defender",
                "terminalservices-remoteconnectionmanager", "terminalservices-localsessionmanager",
            },
        )
        self.assertTrue((ROOT / "fixtures/languages/sigma/valid/service-event-data.harfanglab.sigma").is_file())


class IndexTests(unittest.TestCase):
    def test_spec_index_llms_site_and_rfcs(self) -> None:
        self.assertIn("| Sigma language | 1.15 | — | normative | [specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md) |", _read(ROOT / "SPECS.md"))
        self.assertIn("| HarfangLab platform | 1.47 |", _read(ROOT / "SPECS.md"))
        self.assertIn("specs/languages/sigma-1.0.md", _read(ROOT / "llms.txt"))
        self.assertIn("specs/languages/sigma-1.0", json.loads(_read(ROOT / "site" / "meta.json"))["pages"])
        self.assertIn("| [0036](0036-sigma-language.md) | Sigma language and its HarfangLab dialect | accepted |", _read(ROOT / "rfcs" / "README.md"))
        self.assertIn('version: "1.47"', _read(HARFANGLAB))
        self.assertIn("| 1.10 | 2026-12-19 |", _read(HARFANGLAB))
        self.assertNotIn("Sigma: not checked.", _read(HARFANGLAB))

    def test_rfc_header(self) -> None:
        head = _read(ROOT / "rfcs" / "0036-sigma-language.md").split("\n## ", 1)[0]
        self.assertTrue(head.startswith("# RFC 0036: Sigma language and its HarfangLab dialect\n\n- **RFC:** 0036\n"))
        self.assertIn("- **Status:** accepted", head)
        self.assertIn("\n- **Accepted:** 2026-12-23", head)
        self.assertIsNone(re.search(r"^- \*\*Type:\*\* platform$", head, flags=re.MULTILINE))


def _pysigma_verdict(path: Path) -> str | None:
    """None when pySigma loads the file, else the error's class name."""
    from sigma.collection import SigmaCollection  # type: ignore[import-not-found]

    try:
        collection = SigmaCollection.from_yaml(_read(path))
        for rule in collection.rules:
            if hasattr(rule, "detection"):
                for condition in rule.detection.parsed_condition:
                    condition.parse()
    except Exception as error:  # noqa: BLE001 - any refusal is a verdict
        return type(error).__name__
    return None


try:
    import sigma  # type: ignore[import-not-found]  # noqa: F401

    HAVE_PYSIGMA = True
except ImportError:
    HAVE_PYSIGMA = False


@unittest.skipUnless(HAVE_PYSIGMA, "install pysigma to run the oracle on the fixtures")
class OracleTests(unittest.TestCase):
    """pySigma loads a file exactly when the engine reports no error, except the documented exceptions."""

    def test_valid_fixtures_load(self) -> None:
        for path in _fixtures("valid"):
            with self.subTest(path=path.name):
                verdict = _pysigma_verdict(path)
                if path.name in VALID_ORACLE_REFUSES:
                    self.assertIsNotNone(verdict)
                else:
                    self.assertIsNone(verdict)

    def test_invalid_fixtures(self) -> None:
        for path in _fixtures("invalid"):
            code, _, warning = _parts(path)
            is_error = code in ERROR_CODES and not warning
            if path.name in ORACLE_LOADS_BUT_ERROR:
                expected_refused = False
            elif path.name in ORACLE_REFUSES_BUT_NOT_ERROR:
                expected_refused = True
            else:
                expected_refused = is_error
            with self.subTest(path=path.name):
                self.assertEqual(_pysigma_verdict(path) is not None, expected_refused)


if __name__ == "__main__":
    unittest.main()
