#!/usr/bin/env python3
"""Tests for inflight.deployment::1.0, the inflight id record (RFC 0041)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from deployment_state_fixtures import render
from inflight_deployment_fixtures import (
    EXPECTED_INVALID_RECORDS,
    RECORD_PLATFORMS,
    check_inflight_deployment_fixtures,
    record_codes,
    writer_problems,
)

ROOT = Path(__file__).resolve().parents[1]
RECORDS = ROOT / "fixtures" / "inflight" / "deployment"
UUID = "00000000-0000-4000-8003-000000000041"
NAME = f"{UUID}.json"


def _change(number: int, platform: str = "github", version: int = 1) -> dict:
    return {
        "number": number,
        "platform": platform,
        "recorded_at": "2026-12-21T10:15:00+00:00",
        "url": f"https://example.test/{number}",
        "version": version,
    }


def _record(platforms: dict, changes: dict | None = None, **extra: object) -> dict:
    if changes is None:
        changes = {p: {t: [_change(1)] for t in tenants} for p, tenants in platforms.items()}
    return {"schema": "inflight.deployment::1.0", "object_uuid": UUID, "platforms": platforms, "changes": changes, **extra}


def _codes(doc: dict, filename: str = NAME) -> set[str]:
    return set(record_codes(filename, render(doc)))


class InflightRecordFixtureTests(unittest.TestCase):
    def test_checker_passes_on_repository_fixtures(self) -> None:
        self.assertEqual(check_inflight_deployment_fixtures(), [])

    def test_every_invalid_fixture_has_an_expectation(self) -> None:
        names = {p.name for p in (RECORDS / "invalid").iterdir()}
        self.assertEqual(names, set(EXPECTED_INVALID_RECORDS))

    def test_valid_fixture_is_writer_output_and_binds_every_platform(self) -> None:
        text = (RECORDS / "valid" / NAME).read_text(encoding="utf-8")
        self.assertEqual(record_codes(NAME, text), [])
        self.assertEqual(writer_problems(text), [])
        self.assertEqual(tuple(sorted(json.loads(text)["platforms"])), RECORD_PLATFORMS)

    def test_the_record_is_not_read_as_a_shard(self) -> None:
        # A shard path never holds a record, and the record's schema string is its own.
        doc = _record({"sentinel_one": {"s1": "1"}}, schema="deployment.state::1.0")
        self.assertEqual(_codes(doc), {"deployment_state_shape"})


class InflightRecordReaderTests(unittest.TestCase):
    def test_one_binding_one_change(self) -> None:
        self.assertEqual(_codes(_record({"sentinel_one": {"s1-staging": "4241"}})), set())

    def test_bindings_use_the_shard_patterns(self) -> None:
        self.assertEqual(_codes(_record({"sentinel_one": {"s1": "04241"}})), {"deployment_state_shape"})
        self.assertEqual(_codes(_record({"graylog": {"g": "65F1C0DE2A3B4C5D6E7F8041"}})), {"deployment_state_shape"})
        self.assertEqual(_codes(_record({"sysdig": {"s": "20541"}})), {"deployment_state_shape"})
        self.assertEqual(_codes(_record({"sysdig": {"s": {"id": "20541", "name": "r", "policies": [3]}}})), set())

    def test_derived_platforms_take_a_non_blank_address(self) -> None:
        self.assertEqual(_codes(_record({"splunk": {"sp": "Saved search"}})), set())
        self.assertEqual(_codes(_record({"sentinel": {"az": " "}})), {"deployment_state_shape"})

    def test_unknown_platform_is_a_platform_error(self) -> None:
        self.assertEqual(_codes(_record({"defender_for_endpoint": {"m": "1"}, "sentinel_one": {"s1": "1"}})), {"deployment_state_platform"})

    def test_platforms_and_changes_hold_the_same_keys(self) -> None:
        platforms = {"datadog": {"dd": "a-b-c"}}
        self.assertEqual(_codes(_record(platforms, {})), {"deployment_state_shape"})
        extra = {"datadog": {"dd": [_change(1)], "dd2": [_change(1)]}}
        self.assertEqual(_codes(_record(platforms, extra)), {"deployment_state_shape"})

    def test_an_empty_change_list_is_invalid(self) -> None:
        """V1: a binding no open or merged change holds is deleted by retire, never kept."""
        self.assertEqual(_codes(_record({"datadog": {"dd": "x"}}, {"datadog": {"dd": []}})), {"deployment_state_shape"})

    def test_merged_is_only_true(self) -> None:
        merged = _change(1)
        merged["merged"] = True
        self.assertEqual(_codes(_record({"datadog": {"dd": "x"}}, {"datadog": {"dd": [merged]}})), set())
        merged["merged"] = False
        self.assertEqual(_codes(_record({"datadog": {"dd": "x"}}, {"datadog": {"dd": [merged]}})), {"deployment_state_shape"})

    def test_duplicates_are_bindings_sorted_by_id(self) -> None:
        record = _record({"sentinel_one": {"s1": "42"}}, {"sentinel_one": {"s1": [_change(1)]}})
        record["duplicates"] = {"sentinel_one": {"s1": ["10", "9"]}}
        self.assertEqual(_codes(record), set())  # "10" < "9" as text
        record["duplicates"] = {"sentinel_one": {"s1": ["9", "10"]}}
        self.assertEqual(_codes(record), {"deployment_state_shape"})
        record["duplicates"] = {"sentinel_one": {"s1": ["01"]}}
        self.assertEqual(_codes(record), {"deployment_state_shape"})
        record["duplicates"] = {"sentinel": {"s": ["x"]}}
        self.assertEqual(_codes(record), set())  # 1.25: a replaced derived address
        del record["duplicates"]
        record["displaced"] = {"sentinel": {"s": ["x"]}}
        self.assertEqual(_codes(record), {"deployment_state_shape"})  # the fold displaces only ids

    def test_displaced_has_the_duplicates_shape(self) -> None:
        """R3: the fold's displaced shard bindings sit under their own key."""
        record = _record({"sentinel_one": {"s1": "42"}}, {"sentinel_one": {"s1": [_change(1)]}})
        record["displaced"] = {"sentinel_one": {"s1": ["17"]}}
        self.assertEqual(_codes(record), set())
        record["displaced"] = {"sentinel_one": {"s1": []}}
        self.assertEqual(_codes(record), {"deployment_state_shape"})
        record["displaced"] = {"sentinel_one": {"s1": ["9", "10"]}}
        self.assertEqual(_codes(record), {"deployment_state_shape"})

    def test_changes_are_sorted_and_distinct(self) -> None:
        platforms = {"exabeam": {"ex": "2a7c0f8e-61d4-4b9e-a0c3-5f1e7d2b9c41"}}
        ordered = {"exabeam": {"ex": [_change(4, "github"), _change(9, "github"), _change(2, "gitlab")]}}
        self.assertEqual(_codes(_record(platforms, ordered)), set())
        unsorted = {"exabeam": {"ex": [_change(9), _change(4)]}}
        self.assertEqual(_codes(_record(platforms, unsorted)), {"deployment_state_shape"})
        twice = {"exabeam": {"ex": [_change(4, version=1), _change(4, version=2)]}}
        self.assertEqual(_codes(_record(platforms, twice)), {"deployment_state_shape"})

    def test_change_fields(self) -> None:
        platforms = {"crowdstrike": {"cs": "abc"}}
        bad = _change(1)
        bad["platform"] = "bitbucket"
        self.assertEqual(_codes(_record(platforms, {"crowdstrike": {"cs": [bad]}})), {"deployment_state_shape"})
        missing = _change(1)
        del missing["version"]
        self.assertEqual(_codes(_record(platforms, {"crowdstrike": {"cs": [missing]}})), {"deployment_state_shape"})
        zero = _change(0)
        self.assertEqual(_codes(_record(platforms, {"crowdstrike": {"cs": [zero]}})), {"deployment_state_shape"})

    def test_filename_must_equal_object_uuid(self) -> None:
        doc = _record({"sentinel_one": {"s1": "1"}})
        self.assertEqual(_codes(doc, "00000000-0000-4000-8003-000000000042.json"), {"deployment_state_uuid_mismatch"})
        self.assertEqual(_codes(doc, NAME.upper()), {"deployment_state_uuid_mismatch"})

    def test_unknown_root_keys_are_preserved(self) -> None:
        self.assertEqual(_codes(_record({"sentinel_one": {"s1": "1"}}, future=1)), set())

    def test_not_json(self) -> None:
        self.assertEqual(record_codes(NAME, "{"), ["deployment_state_shape"])
        self.assertEqual(record_codes(NAME, "[]"), ["deployment_state_shape"])

    def test_writer_deletes_an_empty_record(self) -> None:
        self.assertIn("a record with no binding, displaced, duplicate or joined entry must be deleted, not written", writer_problems(render(_record({}, {}))))

    def test_a_record_may_hold_only_displaced_or_duplicates(self) -> None:
        """1.23: after a fold moves the last binding into the shard, the record keeps its displaced ids."""
        for key in ("displaced", "duplicates"):
            record = _record({}, {})
            record[key] = {"sentinel_one": {"s1": ["17"]}}
            self.assertEqual(_codes(record), set())
            self.assertEqual(writer_problems(render(record)), [])
        self.assertEqual(_codes(_record({}, {})), {"deployment_state_shape"})

    def test_a_replaced_derived_address_goes_to_duplicates(self) -> None:
        """1.25: a Splunk rename in a pull request keeps the former saved-search name for staging_cleanup."""
        record = _record({"splunk": {"sp": "opentide new name"}}, {"splunk": {"sp": [_change(1)]}})
        record["duplicates"] = {"splunk": {"sp": ["opentide old name"]}}
        self.assertEqual(_codes(record), set())
        record["duplicates"] = {"splunk": {"sp": [" "]}}
        self.assertEqual(_codes(record), {"deployment_state_shape"})
        record["duplicates"] = {"splunk": {"sp": ["b", "a"]}}
        self.assertEqual(_codes(record), {"deployment_state_shape"})
        record["duplicates"] = {"splunk": {"sp": ["opentide new name"]}}
        self.assertEqual(_codes(record), {"deployment_state_shape"})  # never the binding
        record["duplicates"] = {"splunk": {"sp": ["a"]}}
        record["displaced"] = {"splunk": {"sp": ["a"]}}
        self.assertEqual(_codes(record), {"deployment_state_shape"})

    def test_empty_displaced_and_duplicates_maps_are_refused(self) -> None:
        for key in ("displaced", "duplicates"):
            for value in ({}, {"sentinel_one": {}}, {"sentinel_one": {"s1": []}}):
                record = _record({"sentinel_one": {"s1": "42"}}, {"sentinel_one": {"s1": [_change(1)]}})
                record[key] = value
                self.assertEqual(_codes(record), {"deployment_state_shape"}, (key, value))


if __name__ == "__main__":
    unittest.main()
