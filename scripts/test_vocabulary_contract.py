#!/usr/bin/env python3
"""Tests of RFC 0009's checks: each passes on the repository and fails on what it is there to catch."""

from __future__ import annotations

import copy
import io
import json
import shutil
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path
from unittest import mock

import validate
import vocabulary_index
from object_fixtures import load_vocabularies, load_yaml, validate_threat
from vocabulary_format import (
    CATALOG,
    FIXTURES,
    ROOT,
    VOCAB_DIR,
    check_catalog,
    check_vocabulary,
    check_vocabulary_fixtures,
    fields_in,
    past_sunset,
)
from vocabulary_index import PINS_DIR, build_index, check_index, render_index

SCHEMA = json.loads((ROOT / "schemas" / "vocabulary.schema.json").read_text(encoding="utf-8"))
SCOPED = {"actors", "chaining_relations", "signal.entities", "surface"}


def _doc(name: str) -> dict:
    return tomllib.loads((FIXTURES / "valid" / f"{name}.vocab.toml").read_text(encoding="utf-8"))


def _codes(doc: dict, stem: str) -> set[str]:
    return {problem.code for problem in check_vocabulary(doc, stem, SCHEMA, fields_in())}


class TreeCase(unittest.TestCase):
    """A small vocabulary and pin tree a test may break."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.vocab_dir = Path(tmp.name) / "vocabularies"
        self.pins_dir = Path(tmp.name) / "pins"
        self.vocab_dir.mkdir()
        self.pins_dir.mkdir()
        for field in ("tlp", "signal.entities", "chaining_relations", "killchain"):
            shutil.copy(VOCAB_DIR / f"{field}.vocab.toml", self.vocab_dir)
        (self.pins_dir / "demo.toml").write_text(
            '["demo::1.0"]\n"metadata.tlp" = "tlp::1.0"\n'
            '"demo.entities" = "signal.entities::1.0"\n',
            encoding="utf-8",
        )

    def edit(self, field: str, old: str, new: str) -> None:
        path = self.vocab_dir / f"{field}.vocab.toml"
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8")


class ScopingTests(unittest.TestCase):
    def test_the_four_scoped_vocabularies_say_so(self) -> None:
        declared = {
            field for field, vocab in load_vocabularies(VOCAB_DIR).items() if vocab.scoped
        }
        self.assertEqual(declared, SCOPED)

    def test_the_fixture_checker_reads_the_declaration_not_the_shape(self) -> None:
        vocabs = load_vocabularies(VOCAB_DIR)
        threat = load_yaml(FIXTURES / "valid" / "threat-1.1.yaml")
        self.assertEqual(validate_threat(threat, vocabs), [])
        vocabs["surface"].scoped = False
        self.assertEqual({e.code for e in validate_threat(threat, vocabs)}, {"unknown_vocab_value"})

    def test_resolving_a_contract_keeps_the_scoping(self) -> None:
        chaining = load_vocabularies(VOCAB_DIR)["chaining_relations"]
        self.assertTrue(chaining.resolve((2, 0)).has_scoped("sequence::precedes"))

    def test_a_scoped_value_that_is_no_boolean_is_refused(self) -> None:
        doc = _doc("vocabulary-scoped") | {"scoped": "yes"}
        self.assertEqual(_codes(doc, "vocabulary-scoped"), {"schema"})

    def test_stages_without_an_id_cannot_scope(self) -> None:
        doc = _doc("vocabulary-scoped")
        del doc["stages"][0]["id"]
        self.assertIn("scoped_without_stages", _codes(doc, "vocabulary-scoped"))
        doc["stages"] = []
        self.assertEqual(_codes(doc, "vocabulary-scoped"), {"scoped_without_stages"})

    def test_an_unscoped_vocabulary_may_leave_a_key_unstaged(self) -> None:
        doc = _doc("vocabulary-staged-unscoped")
        del doc["keys"][0]["tide.vocab.stages"]
        self.assertEqual(_codes(doc, "vocabulary-staged-unscoped"), set())


class FormatTests(unittest.TestCase):
    """The checks the vocabulary files had before RFC 0009 still hold."""

    def test_an_id_is_unique_unless_an_upstream_repeats_it(self) -> None:
        stem = "vocabulary-duplicate-id"
        path = FIXTURES / "invalid" / f"{stem}.vocab.toml"
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(_codes(doc, stem), {"duplicate_id"})
        self.assertEqual(_codes(doc | {"source": "mitre-attack"}, stem), set())
        self.assertEqual(_codes(doc | {"key": "id"}, stem), {"duplicate_key"})

    def test_each_defect_has_its_code(self) -> None:
        def broken(change) -> set[str]:
            doc = copy.deepcopy(_doc("vocabulary-scoped"))
            change(doc)
            return _codes(doc, "vocabulary-scoped")

        self.assertEqual(broken(lambda d: None), set())
        self.assertIn("file_version", broken(lambda d: d.update(version="1.0")))
        self.assertIn("field_mismatch", broken(lambda d: d.update(field="other")))
        self.assertIn("key_version_missing", broken(lambda d: d["keys"][0].pop("version")))
        self.assertIn("key_version_invalid", broken(lambda d: d["keys"][0].update(version="1")))
        self.assertIn("key_version_invalid", broken(lambda d: d["keys"][0].update(removed="2")))
        self.assertIn("key_identity_missing", broken(lambda d: d["keys"][0].pop("name")))


class DeprecationTests(unittest.TestCase):
    def _with(self, **changes: object) -> set[str]:
        doc = _doc("vocabulary-deprecated")
        doc["deprecated"] |= changes
        return _codes(doc, "vocabulary-deprecated")

    def test_the_sunset_is_at_least_180_days_away(self) -> None:
        self.assertEqual(self._with(since="2026-01-01", sunset="2026-06-30"), set())
        self.assertEqual(self._with(since="2026-01-01", sunset="2026-06-29"), {"sunset_too_soon"})

    def test_dates_are_real_dates(self) -> None:
        self.assertEqual(self._with(sunset="2027-02-30"), {"deprecated_date_invalid"})
        self.assertIn("schema", self._with(sunset="next year"))
        # A TOML date is not a string: opentide's ingest and its JSON values cannot carry one.
        self.assertIn("deprecated_date_invalid", self._with(sunset=date(2027, 4, 13)))

    def test_every_required_member_is_required(self) -> None:
        for member in ("since", "sunset", "reason"):
            doc = _doc("vocabulary-deprecated")
            del doc["deprecated"][member]
            with self.subTest(member=member):
                self.assertIn("schema", _codes(doc, "vocabulary-deprecated"))
        self.assertEqual(self._with(note="x"), {"schema"})

    def test_a_vocabulary_does_not_replace_itself(self) -> None:
        self.assertEqual(self._with(replacement="vocabulary-deprecated"), {"replacement_unknown"})

    def test_only_a_deprecated_vocabulary_may_be_empty(self) -> None:
        doc = _doc("vocabulary-deprecated")
        del doc["deprecated"]
        self.assertEqual(_codes(doc, "vocabulary-deprecated"), {"empty_keys"})
        del doc["keys"]
        self.assertEqual(_codes(doc, "vocabulary-deprecated"), {"empty_keys"})


class SunsetNoticeTests(TreeCase):
    def test_a_past_sunset_is_a_notice(self) -> None:
        self.edit(
            "tlp",
            "\n[[keys]]",
            '\n[deprecated]\nsince = "2026-01-01"\nsunset = "2026-07-01"\nreason = "x"\n\n[[keys]]',
        )
        self.assertEqual(past_sunset(date(2026, 6, 30), self.vocab_dir), [])
        notices = past_sunset(date(2026, 7, 1), self.vocab_dir)
        self.assertEqual(len(notices), 1)
        self.assertIn("tlp.vocab.toml is past its sunset (2026-07-01)", notices[0])


class VocabularyFixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fixtures = Path(tmp.name)
        for kind in ("valid", "invalid"):
            (self.fixtures / kind).mkdir()
            for path in (FIXTURES / kind).glob("*.vocab.toml"):
                shutil.copy(path, self.fixtures / kind)

    def errors(self) -> list[str]:
        return check_vocabulary_fixtures(SCHEMA, self.fixtures)

    def test_the_repository_fixtures_hold(self) -> None:
        self.assertEqual(check_vocabulary_fixtures(SCHEMA), [])

    def test_a_broken_valid_fixture_fails(self) -> None:
        path = self.fixtures / "valid" / "vocabulary-scoped.vocab.toml"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace('"tide.vocab.stages" = "Host"\n', ""), encoding="utf-8")
        self.assertEqual(len(self.errors()), 1)
        self.assertIn("scoped_key_unstaged", self.errors()[0])

    def test_a_repaired_invalid_fixture_fails(self) -> None:
        path = self.fixtures / "invalid" / "vocabulary-deprecated-short-sunset.vocab.toml"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("2026-11-13", "2027-11-13"), encoding="utf-8")
        self.assertEqual(
            self.errors(),
            [f"fixtures/invalid/{path.name}: expected only 'sunset_too_soon', got none"],
        )

    def test_a_missing_or_unlisted_fixture_fails(self) -> None:
        path = self.fixtures / "invalid" / "vocabulary-empty-keys.vocab.toml"
        path.rename(path.with_name("vocabulary-new.vocab.toml"))
        (self.fixtures / "valid" / "vocabulary-scoped.vocab.toml").unlink()
        self.assertEqual(
            self.errors(),
            [
                "missing required fixture: fixtures/valid/vocabulary-scoped.vocab.toml",
                "missing required fixture: fixtures/invalid/vocabulary-empty-keys.vocab.toml",
                "fixtures/invalid/vocabulary-new.vocab.toml: no expected code in vocabulary_format.py",
            ],
        )


class CatalogTests(unittest.TestCase):
    ROW = "| `tlp.vocab.toml` | Traffic Light Protocol | `tlp` |\n"

    def setUp(self) -> None:
        self.text = CATALOG.read_text(encoding="utf-8")
        self.assertIn(self.ROW, self.text)

    def one(self, text: str) -> str:
        errors = check_catalog(text)
        self.assertEqual(len(errors), 1, errors)
        return errors[0]

    def test_the_catalogue_matches_the_directory(self) -> None:
        self.assertEqual(check_catalog(self.text), [])

    def test_a_vocabulary_that_is_not_listed_fails(self) -> None:
        self.assertIn(
            "vocabularies/tlp.vocab.toml is not listed", self.one(self.text.replace(self.ROW, ""))
        )

    def test_a_listed_file_that_does_not_exist_fails(self) -> None:
        ghost = "| `responders.vocab.toml` | Responders | `responders` |\n"
        self.assertIn(
            "lists responders.vocab.toml", self.one(self.text.replace(self.ROW, self.ROW + ghost))
        )

    def test_a_wrong_field_name_or_duplicate_fails(self) -> None:
        self.assertIn("field 'pap'", self.one(self.text.replace("Protocol | `tlp`", "Protocol | `pap`", 1)))
        self.assertIn("'Traffic Lights'", self.one(self.text.replace("Traffic Light Protocol |", "Traffic Lights |", 1)))
        self.assertIn("listed twice", self.one(self.text.replace(self.ROW, self.ROW * 2)))

    def test_an_unreadable_row_fails(self) -> None:
        errors = check_catalog(self.text.replace(self.ROW, "| tlp.vocab.toml | TLP | tlp |\n"))
        self.assertTrue(any("unreadable row" in error for error in errors), errors)

    def test_a_wrong_or_missing_total_fails(self) -> None:
        count = len(fields_in())
        self.assertIn("Total line says 1,", self.one(self.text.replace(f"** {count} ", "** 1 ")))
        self.assertIn("Total line says nothing", self.one(self.text.replace("**Total:**", "Total:")))

    def test_a_deprecation_mark_without_a_deprecation_fails(self) -> None:
        marked = self.ROW.replace("Protocol |", "Protocol (deprecated, sunset 2027-04-13) |")
        self.assertIn("needs no deprecation mark", self.one(self.text.replace(self.ROW, marked)))


class CatalogDeprecationTests(TreeCase):
    def test_a_deprecated_vocabulary_is_marked_with_its_sunset(self) -> None:
        for path in self.vocab_dir.iterdir():
            if path.name != "tlp.vocab.toml":
                path.unlink()
        self.edit(
            "tlp",
            "\n[[keys]]",
            '\n[deprecated]\nsince = "2026-10-13"\nsunset = "2027-04-13"\nreason = "x"\n\n[[keys]]',
        )
        text = (
            "\n## Definition\n\n| `tlp.vocab.toml` | Traffic Light Protocol{} | `tlp` |\n\n"
            "**Total:** 1 vocabulary files.\n"
        )
        mark = " (deprecated, sunset 2027-04-13)"
        self.assertEqual(check_catalog(text.format(mark), self.vocab_dir), [])
        for wrong in ("", " (deprecated, sunset 2028-01-01)"):
            with self.subTest(mark=wrong):
                errors = check_catalog(text.format(wrong), self.vocab_dir)
                self.assertEqual(len(errors), 1)
                self.assertIn("needs '(deprecated, sunset 2027-04-13)'", errors[0])


class IndexTests(TreeCase):
    def test_the_committed_index_is_current(self) -> None:
        self.assertEqual(check_index(), [])

    def test_a_vocabulary_row(self) -> None:
        rows = {row["field"]: row for row in build_index(self.vocab_dir, self.pins_dir)["vocabularies"]}
        self.assertEqual(
            rows["signal.entities"],
            {
                "field": "signal.entities",
                "file": "signal.entities.vocab.toml",
                "name": "Signal Entities",
                "key": "name",
                "scoped": True,
                "stages": ["Host", "Network", "Cloud"],
                "contracts": ["1.0"],
                "key_count": 28,
                "value_count": 35,
                "deprecated": None,
            },
        )
        # Stages that only classify: bare values, one per key.
        self.assertEqual(rows["killchain"]["scoped"], False)
        self.assertEqual(rows["killchain"]["key_count"], rows["killchain"]["value_count"])
        self.assertEqual(len(rows["killchain"]["stages"]), 3)
        self.assertEqual(rows["chaining_relations"]["contracts"], ["1.0", "2.0"])

    def test_contract_lines_sort_as_numbers(self) -> None:
        self.edit("tlp", 'version = "1.0"', 'version = "1.10"')
        self.edit("tlp", 'version = "1.0"', 'version = "1.9"')
        rows = {row["field"]: row for row in build_index(self.vocab_dir, self.pins_dir)["vocabularies"]}
        self.assertEqual(rows["tlp"]["contracts"], ["1.0", "1.9", "1.10"])

    def test_every_pin_is_a_binding_with_its_vocabulary_s_scoping(self) -> None:
        bindings = build_index()["bindings"]
        pins = {
            revision: table
            for path in PINS_DIR.glob("*.toml")
            for revision, table in tomllib.loads(path.read_text(encoding="utf-8")).items()
        }
        self.assertEqual(
            {rev: {f: b["contract"] for f, b in fields.items()} for rev, fields in bindings.items()},
            pins,
        )
        scoped = {f for fields in bindings.values() for f, b in fields.items() if b["scoped"]}
        self.assertEqual(
            scoped,
            {
                "threat.actors.name",
                "threat.chaining",
                "threat.surface",
                "objective.signals.entities",
                "objective.requirements.signal.entities",
                "rule.analysis.steps.searches.parameters.*",
            },
        )

    def test_a_missing_or_stale_index_fails(self) -> None:
        def errors() -> list[str]:
            return check_index(self.vocab_dir, self.pins_dir)

        self.assertIn("is missing", errors()[0])
        index = self.vocab_dir / "index.json"
        index.write_text(render_index(build_index(self.vocab_dir, self.pins_dir)), encoding="utf-8")
        self.assertEqual(errors(), [])

        self.edit("tlp", 'name = "clear"', 'name = "white"')
        self.assertEqual(errors(), [], "the index holds no keys")
        self.edit("signal.entities", "scoped = true\n", "")
        self.assertIn("is stale", errors()[0])
        index.write_text(render_index(build_index(self.vocab_dir, self.pins_dir)), encoding="utf-8")
        (self.pins_dir / "demo.toml").write_text(
            '["demo::1.0"]\n"metadata.tlp" = "tlp::1.1"\n', encoding="utf-8"
        )
        self.assertIn("is stale", errors()[0])

    def test_a_pin_to_a_missing_vocabulary_is_reported(self) -> None:
        (self.vocab_dir / "tlp.vocab.toml").unlink()
        errors = check_index(self.vocab_dir, self.pins_dir)
        self.assertEqual(len(errors), 1)
        self.assertIn("cannot be generated (KeyError: 'tlp')", errors[0])

    def test_check_flag(self) -> None:
        with redirect_stderr(io.StringIO()):
            self.assertEqual(vocabulary_index.main(["--check"]), 0)
            with mock.patch.object(vocabulary_index, "check_index", return_value=["stale"]):
                self.assertEqual(vocabulary_index.main(["--check"]), 1)


class ValidateWiringTests(TreeCase):
    """`python scripts/validate.py`, the command CI runs, runs each check."""

    def run_validate(self) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = validate.main()
        return code, out.getvalue()

    def test_each_check_fails_the_command(self) -> None:
        for name in (
            "check_vocabulary_file",
            "check_catalog",
            "check_index",
            "check_vocabulary_fixtures",
        ):
            with self.subTest(check=name), mock.patch.object(validate, name, return_value=["planted"]):
                code, out = self.run_validate()
                self.assertEqual(code, 1)
                self.assertIn("planted", out)

    def test_a_past_sunset_does_not_fail_the_command(self) -> None:
        with mock.patch.object(validate, "past_sunset", return_value=["planted"]):
            code, out = self.run_validate()
        self.assertEqual(code, 0, out)
        self.assertIn("notice: planted", out)


if __name__ == "__main__":
    unittest.main()
