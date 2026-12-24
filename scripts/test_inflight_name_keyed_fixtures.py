#!/usr/bin/env python3
"""Tests for sysdig.falco.inflight::1.0 and splunk.macros.inflight::1.0 (RFC 0041)."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from deployment_state_fixtures import render
from inflight_name_keyed_fixtures import (
    EXPECTED_INVALID,
    PLATFORMS,
    check_inflight_name_keyed_fixtures,
    record_codes,
    writer_problems,
)

ROOT = Path(__file__).resolve().parents[1]
SHAPE = {"deployment_state_shape"}


def _change(number: int, platform: str = "github") -> dict:
    return {"number": number, "platform": platform, "recorded_at": "2026-12-21T10:15:00+00:00", "url": f"https://example.test/{number}"}


def _sysdig(entries: list | None = None, **extra: object) -> dict:
    if entries is None:
        entries = [{"append": False, "changes": [_change(1)], "id": "7311", "kind": "list", "name": "a"}]
    return {"schema": "sysdig.falco.inflight::1.0", "tenant": "t", "entries": entries, **extra}


def _splunk(entries: list | None = None, **extra: object) -> dict:
    if entries is None:
        entries = [{"app": "search", "arity": 0, "changes": [_change(1)], "name": "m", "owner": "nobody", "sharing": "app"}]
    return {"schema": "splunk.macros.inflight::1.0", "tenant": "t", "entries": entries, **extra}


def _codes(platform: str, doc: dict, filename: str = "t.json") -> set[str]:
    return set(record_codes(platform, filename, render(doc)))


class FixtureTests(unittest.TestCase):
    def test_checker_passes_on_repository_fixtures(self) -> None:
        self.assertEqual(check_inflight_name_keyed_fixtures(), [])

    def test_every_invalid_fixture_has_an_expectation(self) -> None:
        for platform, config in PLATFORMS.items():
            names = {p.name for p in (config["dir"] / "invalid").iterdir()}
            self.assertEqual(names, set(EXPECTED_INVALID[platform]), platform)

    def test_valid_fixtures_are_writer_output(self) -> None:
        for platform, config in PLATFORMS.items():
            path = config["dir"] / "valid" / config["valid"]
            text = path.read_text(encoding="utf-8")
            self.assertEqual(record_codes(platform, path.name, text), [])
            self.assertEqual(writer_problems(text), [])

    def test_valid_fixtures_show_a_merged_change(self) -> None:
        for platform, config in PLATFORMS.items():
            doc = json.loads((config["dir"] / "valid" / config["valid"]).read_text(encoding="utf-8"))
            self.assertTrue(any(c.get("merged") is True for e in doc["entries"] for c in e["changes"]), platform)

    def test_sysdig_valid_fixture_shows_duplicates_displaced_and_an_entry_without_version(self) -> None:
        config = PLATFORMS["sysdig-falco"]
        doc = json.loads((config["dir"] / "valid" / config["valid"]).read_text(encoding="utf-8"))
        self.assertTrue(doc["duplicates"])
        self.assertTrue(doc["displaced"])
        self.assertTrue(any("version" not in e for e in doc["entries"]))


class SpecTests(unittest.TestCase):
    SPECS = {
        "sysdig-falco": ROOT / "specs" / "platforms" / "sysdig-falco-1.0.md",
        "splunk-macros": ROOT / "specs" / "platforms" / "splunk-macros-1.0.md",
    }

    def test_spec_example_is_a_valid_record(self) -> None:
        import re

        for platform, path in self.SPECS.items():
            section = path.read_text(encoding="utf-8").split("#### The inflight record", 1)[1].split("\n####", 1)[0]
            (block,) = re.findall(r"```json\n(.*?)```", section, flags=re.S)
            self.assertEqual(record_codes(platform, "%s.json" % json.loads(block)["tenant"], block), [], platform)

    def test_specs_name_the_schema_fixtures_and_checker(self) -> None:
        for platform, path in self.SPECS.items():
            text = path.read_text(encoding="utf-8")
            config = PLATFORMS[platform]
            self.assertIn(config["schema"].name, text)
            self.assertIn(f"fixtures/inflight/{platform}/", text)
            self.assertIn("scripts/inflight_name_keyed_fixtures.py", text)
            self.assertIn("A change item has no `version`", text)

    def test_specs_list_the_new_schema_ids(self) -> None:
        specs = (ROOT / "SPECS.md").read_text(encoding="utf-8")
        for schema_id in ("sysdig.falco.inflight::1.0", "splunk.macros.inflight::1.0"):
            self.assertIn(f"`{schema_id}`", specs)


class SharedRuleTests(unittest.TestCase):
    def _both(self) -> list[tuple[str, dict]]:
        return [("sysdig-falco", _sysdig()), ("splunk-macros", _splunk())]

    def test_valid_minimal(self) -> None:
        for platform, doc in self._both():
            self.assertEqual(_codes(platform, doc), set(), platform)

    def test_empty_change_list_is_invalid(self) -> None:
        for platform, doc in self._both():
            doc = copy.deepcopy(doc)
            doc["entries"][0]["changes"] = []
            self.assertEqual(_codes(platform, doc), SHAPE, platform)

    def test_merged_flag_is_only_true(self) -> None:
        for platform, doc in self._both():
            doc = copy.deepcopy(doc)
            doc["entries"][0]["changes"][0]["merged"] = True
            self.assertEqual(_codes(platform, doc), set(), platform)
            for bad in (False, "true", 1):
                doc["entries"][0]["changes"][0]["merged"] = bad
                self.assertEqual(_codes(platform, doc), SHAPE, (platform, bad))

    def test_changes_member_is_required(self) -> None:
        for platform, doc in self._both():
            doc = copy.deepcopy(doc)
            del doc["entries"][0]["changes"]
            self.assertEqual(_codes(platform, doc), SHAPE, platform)

    def test_a_change_item_has_no_version(self) -> None:
        for platform, doc in self._both():
            doc = copy.deepcopy(doc)
            doc["entries"][0]["changes"][0]["version"] = 1
            self.assertEqual(_codes(platform, doc), SHAPE, platform)

    def test_changes_sorted_and_distinct(self) -> None:
        for platform, doc in self._both():
            ok = copy.deepcopy(doc)
            ok["entries"][0]["changes"] = [_change(4), _change(9), _change(2, "gitlab")]
            self.assertEqual(_codes(platform, ok), set(), platform)
            bad = copy.deepcopy(doc)
            bad["entries"][0]["changes"] = [_change(9), _change(4)]
            self.assertEqual(_codes(platform, bad), SHAPE, platform)
            twice = copy.deepcopy(doc)
            twice["entries"][0]["changes"] = [_change(4), _change(4)]
            self.assertEqual(_codes(platform, twice), SHAPE, platform)

    def test_change_fields(self) -> None:
        for platform, doc in self._both():
            for field, value in (("platform", "bitbucket"), ("number", 0)):
                bad = copy.deepcopy(doc)
                bad["entries"][0]["changes"][0][field] = value
                self.assertEqual(_codes(platform, bad), SHAPE, (platform, field))
            for field in ("url", "recorded_at", "number", "platform"):
                bad = copy.deepcopy(doc)
                del bad["entries"][0]["changes"][0][field]
                self.assertEqual(_codes(platform, bad), SHAPE, (platform, field))

    def test_filename_must_equal_tenant(self) -> None:
        for platform, doc in self._both():
            self.assertEqual(_codes(platform, doc, "other.json"), SHAPE, platform)

    def test_schema_id_is_its_own(self) -> None:
        for platform, doc in self._both():
            doc = dict(doc, schema=doc["schema"].replace("inflight", "state"))
            self.assertEqual(_codes(platform, doc), SHAPE, platform)

    def test_not_json(self) -> None:
        for platform in PLATFORMS:
            self.assertEqual(record_codes(platform, "t.json", "{"), ["deployment_state_shape"])
            self.assertEqual(record_codes(platform, "t.json", "[]"), ["deployment_state_shape"])


class SysdigTests(unittest.TestCase):
    def _entry(self, kind: str, name: str, append: bool, id: str = "1") -> dict:
        return {"append": append, "changes": [_change(1)], "id": id, "kind": kind, "name": name}

    def test_entries_sorted_by_kind_name_append(self) -> None:
        ordered = [self._entry("list", "b", False, "1"), self._entry("macro", "a", False, "3"), self._entry("macro", "a", True, "2")]
        self.assertEqual(_codes("sysdig-falco", _sysdig(ordered)), set())
        self.assertEqual(_codes("sysdig-falco", _sysdig(list(reversed(ordered)))), SHAPE)

    def test_a_key_appears_once(self) -> None:
        twice = [self._entry("list", "b", False), self._entry("list", "b", False, "2")]
        self.assertEqual(_codes("sysdig-falco", _sysdig(twice)), SHAPE)

    def test_one_id_under_two_keys_is_refused(self) -> None:
        """sysdig-falco 1.2: one id bound twice would make the fold and staging_cleanup ambiguous."""
        twice = [self._entry("list", "b", False, "9"), self._entry("macro", "a", False, "9")]
        self.assertEqual(_codes("sysdig-falco", _sysdig(twice)), SHAPE)

    def test_entry_needs_a_canonical_id(self) -> None:
        for bad in ("07", 7, "x"):
            entry = self._entry("list", "b", False)
            entry["id"] = bad
            self.assertEqual(_codes("sysdig-falco", _sysdig([entry])), SHAPE, bad)
        entry = self._entry("list", "b", False)
        del entry["id"]
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry])), SHAPE)

    def test_entry_version_stays(self) -> None:
        entry = self._entry("list", "b", False)
        entry["version"] = 3
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry])), set())
        entry["version"] = 0
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry])), SHAPE)

    def test_duplicates(self) -> None:
        entry = self._entry("list", "b", False, "10")
        first = {"append": False, "id": "9", "kind": "list", "name": "b"}
        second = {"append": False, "id": "11", "kind": "macro", "name": "a"}
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], duplicates=[first, second])), set())
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], duplicates=[second, first])), SHAPE)
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], duplicates=[first, first])), SHAPE)
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], duplicates=[])), SHAPE)
        held = dict(first, id="10")
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], duplicates=[held])), SHAPE)

    def test_displaced_has_the_shape_of_duplicates(self) -> None:
        entry = self._entry("list", "b", False, "10")
        first = {"append": False, "id": "9", "kind": "list", "name": "b"}
        second = {"append": False, "id": "11", "kind": "macro", "name": "a"}
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], displaced=[first, second])), set())
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], displaced=[second, first])), SHAPE)
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], displaced=[first, first])), SHAPE)
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], displaced=[])), SHAPE)
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], displaced=[dict(first, id="10")])), SHAPE)
        self.assertEqual(_codes("sysdig-falco", _sysdig([entry], duplicates=[first], displaced=[second])), set())

    def test_a_record_may_hold_only_displaced(self) -> None:
        doc = _sysdig([], displaced=[{"append": False, "id": "9", "kind": "list", "name": "b"}])
        self.assertEqual(_codes("sysdig-falco", doc), set())
        self.assertEqual(writer_problems(render(doc)), [])

    def test_a_record_may_hold_only_duplicates(self) -> None:
        dup = {"append": False, "id": "9", "kind": "list", "name": "b"}
        doc = _sysdig([], duplicates=[dup])
        self.assertEqual(_codes("sysdig-falco", doc), set())
        self.assertEqual(writer_problems(render(doc)), [])
        self.assertIn("a record with no entry, no duplicate and no displaced id must be deleted, not written", writer_problems(render(_sysdig([]))))


class SplunkTests(unittest.TestCase):
    def _entry(self, app: str, name: str, arity: int) -> dict:
        return {"app": app, "arity": arity, "changes": [_change(1)], "name": name, "owner": "nobody", "sharing": "app"}

    def test_entries_sorted_by_app_name_arity(self) -> None:
        ordered = [self._entry("a", "m", 0), self._entry("a", "m", 2), self._entry("b", "a", 0)]
        self.assertEqual(_codes("splunk-macros", _splunk(ordered)), set())
        self.assertEqual(_codes("splunk-macros", _splunk(list(reversed(ordered)))), SHAPE)

    def test_an_identity_appears_once(self) -> None:
        twice = [self._entry("a", "m", 0), self._entry("a", "m", 0)]
        self.assertEqual(_codes("splunk-macros", _splunk(twice)), SHAPE)

    def test_owner_and_sharing(self) -> None:
        entry = self._entry("a", "m", 0)
        entry["owner"] = "admin"
        self.assertEqual(_codes("splunk-macros", _splunk([entry])), SHAPE)
        entry = self._entry("a", "m", 0)
        entry["sharing"] = "user"
        self.assertEqual(_codes("splunk-macros", _splunk([entry])), SHAPE)

    def test_updated_stays(self) -> None:
        entry = self._entry("a", "m", 0)
        entry["updated"] = "2026-12-16T14:02:09+00:00"
        self.assertEqual(_codes("splunk-macros", _splunk([entry])), set())

    def test_no_duplicates_list(self) -> None:
        self.assertEqual(_codes("splunk-macros", _splunk(duplicates=[])), SHAPE)


if __name__ == "__main__":
    unittest.main()
