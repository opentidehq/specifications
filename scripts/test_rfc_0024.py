#!/usr/bin/env python3
"""Consistency tests for RFC 0024 (drift detection) and the specs it accepted."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

import drift_fixtures

ROOT = Path(__file__).resolve().parents[1]
RFC = ROOT / "rfcs" / "0024-drift-detection.md"
DRIFT = ROOT / "specs" / "drift.md"
FIXTURES = ROOT / "fixtures" / "drift"

BUMPED = {
    "specs/drift.md": "1.0",
    "specs/platforms/index.md": "1.16",
    "specs/workspace.md": "1.8",
    "specs/deployment-state.md": "1.15",
    "specs/configuration.md": "1.2",
}
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
STATES = [
    "in_sync",
    "inflight",
    "drifted",
    "missing",
    "lingering",
    "not_deployed",
    "unreadable",
    "not_reached",
    "unsupported",
]
READ_BACKS = {"datadog", "sentinel", "elastic"}
PLATFORMS = [
    "sentinel",
    "microsoft_defender",
    "splunk",
    "sentinel_one",
    "carbon_black_cloud",
    "crowdstrike",
    "harfanglab",
    "elastic",
    "sysdig",
    "bitdefender",
    "graylog",
    "exabeam",
    "google_secops",
    "datadog",
]
KINDS = {"changed", "missing", "added"}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _frontmatter(text: str) -> dict[str, str]:
    block = text.split("---", 2)[1]
    pairs = (line.split(":", 1) for line in block.strip().splitlines())
    return {key.strip(): value.strip().strip('"') for key, value in pairs}


class Rfc0024HeaderTests(unittest.TestCase):
    def test_accepted(self) -> None:
        text = _read(RFC)
        self.assertTrue(text.startswith("# RFC 0024: Drift detection\n"))
        self.assertIn("- **Status:** accepted\n", text)
        self.assertNotIn("This RFC is a **draft**", text)
        for path in BUMPED:
            self.assertIn(f"`{path}`", text, path)


class SpecTests(unittest.TestCase):
    def test_versions(self) -> None:
        for path, version in BUMPED.items():
            meta = _frontmatter(_read(ROOT / path))
            self.assertEqual(meta["version"], version, path)
            self.assertIn(f"| {version} | 2026-12-11 |", _read(ROOT / path), path)

    def test_drift_spec_shape(self) -> None:
        text = _read(DRIFT)
        meta = _frontmatter(text)
        self.assertEqual(meta["spec"], "drift")
        self.assertEqual(meta["status"], "normative")
        headings = re.findall(r"^## (.+)$", text, flags=re.MULTILINE)
        self.assertEqual(headings, SECTIONS)

    def test_every_state_is_specified(self) -> None:
        text = _read(DRIFT)
        for state in STATES:
            self.assertRegex(text, rf"\| `{state}` \|", state)
            self.assertIn(f'"{state}"', text, f"{state} is counted in the report's summary")

    def test_exit_codes(self) -> None:
        text = _read(DRIFT)
        for code in ("drift_found", "drift_incomplete", "--allow-drift"):
            self.assertIn(code, text)

    def test_read_only_and_reuse_are_normative(self) -> None:
        text = _read(DRIFT)
        self.assertIn("MUST NOT create, update, enable, disable or delete anything on a tenant", text)
        self.assertIn("MUST be that platform's deploy unchanged check", text)
        self.assertIn("MUST NOT keep a second record of remote ids", text)
        self.assertIn("240 characters", text)

    def test_capability_column(self) -> None:
        text = _read(ROOT / "specs" / "platforms" / "index.md")
        self.assertIn("| Identifier | Display name | Deploy | Query validate | Detection language | Schema spec | Drift |", text)
        for platform in PLATFORMS:
            row = next(line for line in text.splitlines() if line.startswith(f"| `{platform}` | ") and "|--" not in line and "yes" in line)
            cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", row)[1:-1]]
            self.assertEqual(cells[-1], "yes" if platform in READ_BACKS else "**no**", platform)

    def test_specs_index(self) -> None:
        text = _read(ROOT / "SPECS.md")
        self.assertIn("| Drift detection | 1.0 | — | normative | [specs/drift.md](specs/drift.md) |", text)
        for path, version in BUMPED.items():
            row = next(line for line in text.splitlines() if f"[{path}]({path})" in line and "#" not in line.split("](")[1].split(")")[0])
            self.assertIn(f"| {version} |", row, path)

    def test_changelog(self) -> None:
        text = _read(ROOT / "CHANGELOG.md")
        for heading in ("## drift 1.0", "## platforms 1.16", "## workspace 1.8", "## deployment-state 1.15", "## configuration 1.2"):
            self.assertIn(heading + "\n", text)


class FixtureTests(unittest.TestCase):
    def test_a_directory_per_read_back(self) -> None:
        self.assertEqual({path.name for path in FIXTURES.iterdir() if path.is_dir()}, READ_BACKS)

    def test_each_held_body_yields_its_differences(self) -> None:
        for platform in sorted(READ_BACKS):
            compiled, cases = drift_fixtures.load(platform)
            for case in cases:
                with self.subTest(platform=platform, case=case["name"]):
                    state, found = drift_fixtures.verdict(platform, compiled, case["held_body"], case["action"])
                    self.assertEqual(state, case["state"])
                    self.assertEqual(found, [(d["path"], d["kind"]) for d in case["differences"]])

    def test_every_class_is_covered(self) -> None:
        for platform in sorted(READ_BACKS):
            _, cases = drift_fixtures.load(platform)
            states = {case["state"] for case in cases}
            self.assertLessEqual({"in_sync", "drifted", "missing", "lingering"}, states, platform)
            kinds = {d["kind"] for case in cases for d in case["differences"]}
            self.assertLessEqual(kinds, KINDS, platform)
            self.assertIn("changed", kinds, platform)
            self.assertIn("missing", kinds, platform)
            if platform != "datadog":
                self.assertIn("added", kinds, f"{platform}'s deploy replaces the whole rule")
            for case in cases:
                self.assertIn(case["action"], {"update", "disable", "delete"})
                self.assertTrue(case["about"].strip(), case["name"])

    def test_held_files_are_listed(self) -> None:
        for platform in sorted(READ_BACKS):
            listed = {
                case["held"]
                for case in json.loads(_read(FIXTURES / platform / "expected.json"))["cases"]
                if case["held"]
            }
            on_disk = {f"held/{path.name}" for path in (FIXTURES / platform / "held").iterdir()}
            self.assertEqual(listed, on_disk, platform)

    def test_a_raw_diff_would_flag_every_held_body(self) -> None:
        # Section 4.2: the held body is never the sent body, so a raw diff is not the comparison.
        for platform in sorted(READ_BACKS):
            compiled, cases = drift_fixtures.load(platform)
            for case in cases:
                if case["held_body"] is not None:
                    self.assertNotEqual(case["held_body"], compiled, (platform, case["name"]))


if __name__ == "__main__":
    unittest.main()
