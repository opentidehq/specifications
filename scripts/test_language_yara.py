#!/usr/bin/env python3
"""Consistency tests for specs/languages/yara-1.0.md, harfanglab-1.0 and bitdefender-1.0, their fixtures, and the specs that list them."""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import Any

from object_fixtures import (
    EXPECTED_INVALID_CODES,
    load_vocabularies,
    validate_fixture_file,
    validate_harfanglab_block,
    validate_yara_signature,
)
from object_fixtures import YARA_MODULES

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "languages" / "yara-1.0.md"
HARFANGLAB = ROOT / "specs" / "platforms" / "harfanglab-1.0.md"
BITDEFENDER = ROOT / "specs" / "platforms" / "bitdefender-1.0.md"
FIXTURES = ROOT / "fixtures"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]

ERRORS = [
    "yara_parse_error",
    "yara_include",
    "yara_signature_alias",
    "yara_empty_signature",
    "yara_duplicate_rule",
    "yara_duplicate_string",
    "yara_duplicate_tag",
    "yara_undefined_string",
    "yara_unreferenced_string",
    "yara_undefined_identifier",
    "yara_rule_identifier_conflict",
    "yara_unknown_module",
    "yara_module_not_imported",
    "yara_unknown_module_member",
    "yara_type",
    "yara_regexp",
    "yara_hex_string",
    "yara_string_modifier",
    "yara_number_out_of_range",
    "yara_x_only_syntax",
]
WARNINGS = [
    "yara_slow_pattern",
    "yara_entrypoint_deprecated",
    "yara_suspicious_expression",
    "yara_engine_version",
    "yara_module_unconfirmed",
    "yara_meta_missing",
]
# YARA-X 1.23.0's default modules, less `vt` (RFC 0020).
MODULES = ["console", "crx", "cuckoo", "dex", "dotnet", "elf", "hash", "lnk", "macho", "math", "pe", "string", "time", "zip"]
REFUSED_MODULES = ["magic", "vt", "msi", "olecf", "vba"]
RETIRED = ["yara_x_incompatible"]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _codes(errors: list[Any]) -> set[str]:
    return {error.code for error in errors}


def _table_codes(text: str, start: str, end: str) -> list[str]:
    section = text[text.index(start) : text.index(end)]
    return re.findall(r"^\| `([a-z_]+)` \|", section, flags=re.MULTILINE)


RULE = 'rule A {\n  meta:\n    context = "file"\n  strings:\n    $a = "x"\n  condition:\n    $a\n}\n'


class SpecShapeTests(unittest.TestCase):
    def test_frontmatter_and_sections(self) -> None:
        text = _read(SPEC)
        self.assertIn("spec: language-yara", text)
        self.assertIn('version: "1.7"', text)
        self.assertIn("status: normative", text)
        self.assertEqual(re.findall(r"^## (.+)$", text, flags=re.MULTILINE), SECTIONS)

    def test_yara_x_is_the_reference_language(self) -> None:
        text = _read(SPEC)
        language = text.split("### Language", 1)[1].split("### Modules", 1)[0]
        self.assertIn("**YARA as YARA-X 1.x compiles it**", language)
        self.assertIn("Identifiers have no length limit.", language)
        self.assertNotIn("libyara 4.5 compiles it", text)
        self.assertNotIn("libyara4", text)
        for heading in ("#### Stricter than libyara", "#### YARA-X-only syntax", "#### Matching differences"):
            self.assertIn(heading, language)

    def test_retired_codes(self) -> None:
        text = _read(SPEC)
        self.assertEqual(_table_codes(text, "#### Retired codes", "### Platform profiles"), RETIRED)
        self.assertIn("MUST NOT report the retired code `yara_x_incompatible`", text)

    def test_diagnostics_tables(self) -> None:
        text = _read(SPEC)
        self.assertEqual(_table_codes(text, "#### Errors", "#### Warnings"), ERRORS)
        self.assertEqual(_table_codes(text, "#### Warnings", "#### Retired codes"), WARNINGS)

    def test_validation_lists_the_warnings(self) -> None:
        text = _read(ROOT / "specs" / "validation.md")
        section = text.split("### Language diagnostics", 1)[1].split("###", 1)[0]
        for code in WARNINGS:
            self.assertIn(f"`{code}`", section)
        self.assertIn("`yara_x_incompatible` is retired and never reported", section)
        self.assertIn("| `harfanglab_yara_context` | warning |", text)

    def test_modules_and_dialect(self) -> None:
        text = _read(SPEC)
        modules = text.split("### Modules", 1)[1].split("###", 1)[0]
        for module in MODULES + REFUSED_MODULES:
            self.assertIn(f"`{module}`", modules)
        self.assertIn("`console`, `crx`, `cuckoo`, `dex`, `dotnet`, `elf`, `hash`, `lnk`, `macho`, `math`, `pe`, `string`, `time`, and `zip`", modules)
        self.assertEqual(sorted(YARA_MODULES), MODULES)
        self.assertIn("| `yara_x_syntax` | `refused` | `refused` |", text)
        self.assertIn("| Confirmed modules | `pe`, `elf`, `math`, `hash`, `time` | `pe`, `elf`, `math`, `hash`, `time`, `dotnet`, `string`, `macho` |", text)


class HarfangLabSpecTests(unittest.TestCase):
    def test_request_bodies_and_the_writes_answer(self) -> None:
        text = _read(HARFANGLAB)
        bodies = text.split("#### Request bodies", 1)[1].split("#### The write's answer", 1)[0]
        # opentide#4192: a create with `overwrite` ignored the requested settings.
        self.assertIn("A body MUST NOT carry `overwrite`.", bodies)
        # opentide#4195: a YARA file sends the agent flags; opentide#4297: an unset override is
        # sent `null`, which clears it, never `""`.
        self.assertIn("| `global_state`, `block_on_agent`, `quarantine_on_agent` | ✓ | ✓ |", bodies)
        self.assertIn("| `rule_confidence_override` | ✓ | ✓ | The block's `confidence`, else `null` |", bodies)
        self.assertIn("| `rule_level_override` | ✓ | ✓ | The rule's `response.alert_severity`, else `null` |", bodies)
        self.assertIn("MUST NOT send an empty string", text)
        drift = text.split("### Drift read-back", 1)[1].split("#### Write-back", 1)[0]
        self.assertNotIn("never a difference when the body leaves them out", drift)
        self.assertIn("| `enabled` | ✓ | — |", bodies)
        self.assertIn("for a Sigma rule and a YARA file alike, `global_state: disabled` and both flags `false`", text)
        self.assertNotIn("does not consult the status strategy", text)
        answer = text.split("#### The write's answer", 1)[1].split("###", 1)[0]
        # opentide#4193: a 200 whose first status entry is false is not deployed.
        self.assertIn("An entry whose `status` is `false`, or no entry, fails the rule", answer)
        self.assertIn("| 1.14 | 2026-12-22 |", text)

    def test_a_word_deploy_does_not_know_is_an_advisory(self) -> None:
        # opentide#4824: `action: Block` deployed as an alert and nothing said so.
        text = _read(HARFANGLAB)
        for key, words, deployed in (
            ("action", "`Alert`, `Alert & Block`, or `Alert, Block & Quarantine`", "alert"),
            ("maturity", "`Stable`, `Testing`, or `Experimental`", "experimental"),
            ("confidence", "`Weak`, `Moderate`, or `Strong`", "moderate"),
        ):
            self.assertRegex(text, rf"- `{key}` SHOULD be {re.escape(words)}\. Any other string deploys as `{deployed}` and is .*advisory")
        advisories = text.split("### Advisories", 1)[1].split("\n### ", 1)[0]
        self.assertIn("| `harfanglab_unknown_setting` |", advisories)
        self.assertIn("| `harfanglab_unknown_setting` | warning |", _read(ROOT / "specs" / "validation.md"))

    def test_version_and_constraints(self) -> None:
        text = _read(HARFANGLAB)
        self.assertIn('version: "1.48"', text)
        deploy = text.split("### Deploy\n", 1)[1].split("\n#### Request bodies", 1)[0]
        # A Sigma rule is written at its uuid (a PUT answered 404 is a POST); a YARA file is adopted (opentide#4194).
        self.assertIn("a `PUT` the tenant answers 404 is followed by a `POST` to `<endpoint>`", deploy)
        self.assertIn("Deploy MUST record the `id` the create answer gives", deploy)
        # opentide#4604: a HarfangLab 6.3.25 create answers its id at status[0].id, with no top-level id.
        self.assertIn("its id is `status[0].id`", deploy)
        # opentide#4598: the id holds the file's name, so retire-staging percent-encodes it.
        self.assertIn("written into the URL as one percent-encoded path segment", text)
        self.assertNotIn("tenant `type`", deploy)
        self.assertIn("A HarfangLab tenant takes both kinds of rule", deploy)
        profile = text.split("### YARA profile", 1)[1].split("###", 1)[0]
        self.assertIn("`yara_x_syntax: refused`", profile)
        self.assertNotIn("libyara4", profile)
        self.assertEqual(
            _table_codes(text, "### Constraints", "### YARA profile"),
            [
                "harfanglab_rule_kind",
                "harfanglab_yara_form",
                "harfanglab_yara_section_header",
                "harfanglab_yara_import",
                "harfanglab_sigma_name",
                "harfanglab_sigma_group_mixed",
                "harfanglab_sigma_empty",
                "harfanglab_yara_os",
                "harfanglab_yara_score",
                "harfanglab_yara_rule_name",
            ],
        )
        self.assertNotIn("- When both are present, deploy MUST publish `sigma`", text)
        self.assertIn("| `signature` | string | yes |", text)

    def test_the_yara_questions_of_issue_68_are_answered(self) -> None:
        """One table answers the engine, the modules, and empty `strings`, and agrees with yara-1.0's profile."""
        profile = _read(HARFANGLAB).split("### YARA profile", 1)[1].split("\n### ", 1)[0]
        rows = dict(re.findall(r"^\| ([^|`]*(?:`\w+`[^|`]*)*) \| (.+) \|$", profile, flags=re.MULTILINE))
        engine = rows["The engine and version HarfangLab agents run"]
        modules = rows["The modules `imports` may take"]
        strings = rows["Whether `strings` may be empty"]
        for version in ("4.5", "4.3", "4.2"):
            self.assertIn(version, engine)
        self.assertIn("`yara_engine_version`", engine)
        self.assertIn("`yara_module_unconfirmed`", modules)
        self.assertIn("`harfanglab_yara_import`", modules)
        self.assertIn("`yara_parse_error`", strings)
        self.assertIn("HarfangLab has no tenant check of a YARA file", profile)
        self.assertNotIn("does not document its YARA engine", _read(HARFANGLAB))
        table = _read(SPEC).split("### Platform profiles", 1)[1]
        (cell,) = re.findall(r"^\| Confirmed modules \| [^|]+ \| ([^|]+) \|$", table, flags=re.MULTILINE)
        confirmed = re.findall(r"`(\w+)`", cell)
        self.assertLessEqual(set(confirmed), set(YARA_MODULES))
        for text, start, end in ((modules, "Eight are confirmed: ", ", the last three"), (profile, "and confirmed modules ", ".")):
            listed = text.split(start, 1)[1].split(end, 1)[0]
            self.assertEqual(re.findall(r"`(\w+)`", listed), confirmed)
        for module in set(YARA_MODULES) - set(confirmed):
            self.assertNotIn(f"`{module}`", modules)

    def test_contexts_agree(self) -> None:
        """validation's advisory lists the contexts the profile lists."""
        profile = _read(HARFANGLAB).split("### YARA profile", 1)[1].split("\n### ", 1)[0]
        listed = profile.split("a comma-joined list, without blanks, of ", 1)[1].split(" is the `harfanglab_yara_context`", 1)[0]
        (row,) = [line for line in _read(ROOT / "specs" / "validation.md").splitlines() if line.startswith("| `harfanglab_yara_context` |")]
        contexts = set(re.findall(r"`([\w.]+)`", listed))
        self.assertEqual(contexts, {"file", "memory", "process", "thread", "file.pe", "file.elf", "file.macho", "file.pdf"})
        self.assertEqual(set(re.findall(r"`([\w.]+)`", row.split("list of", 1)[1])), contexts)

    def test_platform_index(self) -> None:
        text = _read(ROOT / "specs" / "platforms" / "index.md")
        self.assertIn("| `harfanglab` | HarfangLab | yes* | yes§ | no | Sigma or YARA |", text)
        self.assertIn("At most one of `sigma` and `yara` (`harfanglab_rule_kind`)", text)

    def test_listings(self) -> None:
        self.assertIn("[specs/languages/yara-1.0.md](specs/languages/yara-1.0.md)", _read(ROOT / "SPECS.md"))
        self.assertIn("specs/languages/yara-1.0.md", _read(ROOT / "llms.txt"))
        self.assertIn("[0015](0015-yara-language.md)", _read(ROOT / "rfcs" / "README.md"))
        self.assertIn("## language-yara 1.0", _read(ROOT / "CHANGELOG.md"))
        self.assertIn("## language-yara 1.6", _read(ROOT / "CHANGELOG.md"))
        self.assertIn("[0020](0020-yara-x-reference-language.md)", _read(ROOT / "rfcs" / "README.md"))
        self.assertIn("| YARA language | 1.7 |", _read(ROOT / "SPECS.md"))

    def test_bitdefender_profile(self) -> None:
        text = _read(BITDEFENDER)
        self.assertIn('version: "1.10"', text)
        profile = text.split("### YARA profile", 1)[1].split("###", 1)[0]
        self.assertIn("`yara_x_syntax: refused`", profile)
        self.assertNotIn("libyara4", profile)


class CheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(ROOT / "vocabularies")

    def test_harfanglab_yara_os_values(self) -> None:
        """harfanglab-1.0 1.21 (opentidehq/opentide#4372): every `meta.os` value is one of the three."""

        def block(os_value: object) -> dict:
            return {"yara": {"meta": {"context": ["file"], "os": os_value}, "strings": "$a = \"x\"", "condition": "$a"}}

        for good in ["Windows", "MacOS", "Linux", ["Windows", "Linux"], ["MacOS", "Windows", "Linux"]]:
            self.assertEqual(validate_harfanglab_block(block(good)), [], good)
        for bad in ["Plan9", "", "windows", "WINDOWS", "macos", ["Windows", "Plan9"], [""]]:
            errors = validate_harfanglab_block(block(bad))
            self.assertEqual(_codes(errors), {"harfanglab_yara_os"}, bad)
            self.assertNotIn("no blanks", errors[0].message, bad)
        # harfanglab-1.0 1.33: the tenant reads a comma-joined value as the systems it joins.
        for good in ["Windows,Linux", "Linux,MacOS,Windows", ["Windows,Linux", "MacOS"]]:
            self.assertEqual(validate_harfanglab_block(block(good)), [], good)
        errors = validate_harfanglab_block(block("Windows,Plan9"))
        self.assertEqual([error.message for error in errors], ["meta.os 'Plan9' is not Windows, MacOS, or Linux"])
        errors = validate_harfanglab_block(block("Windows, Linux"))
        self.assertEqual(
            [error.message for error in errors],
            ["meta.os ' Linux' is not Windows, MacOS, or Linux: join systems with commas and no blanks"],
        )
        for bad in ["Windows,", ",Linux"]:
            self.assertEqual(_codes(validate_harfanglab_block(block(bad))), {"harfanglab_yara_os"}, bad)
        for twice in ["Windows,Windows", ["Windows,Linux", "Linux"]]:
            errors = validate_harfanglab_block(block(twice))
            self.assertEqual([error.message for error in errors], ["meta.os is empty or names an OS twice"], twice)
        # A repeated unknown value is reported for the repetition and for each unknown value.
        self.assertEqual(len(validate_harfanglab_block(block(["Plan9", "Plan9"]))), 3)

    def test_valid_fixtures_pass(self) -> None:
        for path in (
            FIXTURES / "platforms" / "harfanglab-yara-signature.yaml",
            FIXTURES / "platforms" / "harfanglab-yara.yaml",
            FIXTURES / "platforms" / "harfanglab-sigma.yaml",
        ):
            with self.subTest(path=path.name):
                self.assertEqual(validate_fixture_file(path, self.vocabs), [])

    def test_invalid_fixtures_report_their_code(self) -> None:
        for name in (
            "rule-harfanglab-sigma-and-yara.yaml",
            "rule-harfanglab-yara-both-forms.yaml",
            "rule-harfanglab-yara-include.yaml",
            "rule-yara-signature-alias.yaml",
            "rule-yara-unknown-module.yaml",
        ):
            with self.subTest(name=name):
                codes = _codes(validate_fixture_file(FIXTURES / "invalid" / name, self.vocabs))
                self.assertIn(EXPECTED_INVALID_CODES[name], codes)

    def test_signature_checks(self) -> None:
        self.assertEqual(validate_yara_signature(RULE, "s"), [])
        self.assertEqual(_codes(validate_yara_signature("private rule A { condition: true }\n", "s")), {"yara_empty_signature"})
        self.assertEqual(_codes(validate_yara_signature(RULE + RULE, "s")), {"yara_duplicate_rule"})
        self.assertEqual(_codes(validate_yara_signature('include "x.yar"\n' + RULE, "s")), {"yara_include"})
        self.assertEqual(_codes(validate_yara_signature("   ", "s")), {"yara_empty_signature"})

    def test_modules(self) -> None:
        for module in MODULES:
            with self.subTest(module=module):
                self.assertEqual(validate_yara_signature(f'import "{module}"\n' + RULE, "s"), [])
        for module in REFUSED_MODULES:
            with self.subTest(module=module):
                codes = _codes(validate_yara_signature(f'import "{module}"\n' + RULE, "s"))
                self.assertEqual(codes, {"yara_unknown_module"})

    def test_decomposed_section_header(self) -> None:
        block = {"yara": {"meta": {"context": ["file"], "os": "Windows"}, "strings": "strings:\n$a = \"x\"", "condition": "$a"}}
        self.assertEqual(_codes(validate_harfanglab_block(block)), {"harfanglab_yara_section_header"})
        block["yara"]["strings"] = '$a = "x"'
        self.assertEqual(validate_harfanglab_block(block), [])


if __name__ == "__main__":
    unittest.main()
