#!/usr/bin/env python3
"""RFC 0041: every platform says how it deploys from a pull or merge request.

Checks the "Pull-request staging" sections the RFC names, so a later edit
cannot drop a code, the fail-closed page cap, or the retire behaviour:

- each adopting platform names `<platform>_rule_adopted`, `_duplicated`,
  `_lookup_failed`, its marker, a cap or end-of-listing rule that fails the
  lookup, `retire-staging`, and the record's `duplicates`;
- each derived-address platform has a section saying what retire deletes;
- deployment-state carries the review-round rules (row 3c, retire never
  folds, the exact match rule) and their codes.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPECS = ROOT / "specs"
PLATFORMS = SPECS / "platforms"
RFC = ROOT / "rfcs" / "0041-pull-request-staging.md"

ADOPTING = {
    "sentinel_one": "sentinel-one-1.0.md",
    "crowdstrike": "crowdstrike-1.0.md",
    "sysdig": "sysdig-1.1.md",
    "bitdefender": "bitdefender-1.0.md",
    "graylog": "graylog-1.0.md",
    "exabeam": "exabeam-1.0.md",
    "google_secops": "google-secops-1.0.md",
    "datadog": "datadog-1.0.md",
}
DERIVED = (
    "sentinel-1.0.md",
    "microsoft-defender-1.0.md",
    "splunk-1.0.md",
    "harfanglab-1.0.md",
    "carbon-black-cloud-1.0.md",
    "elastic-1.0.md",
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def staging_section(text: str) -> str | None:
    """The body of the "Pull-request staging" heading, up to the next heading of its level or higher."""
    match = re.search(r"^(#{2,4}) Pull-request staging\s*$", text, flags=re.MULTILINE)
    if match is None:
        return None
    level = len(match.group(1))
    rest = text[match.end():]
    stop = re.search(rf"^#{{1,{level}}} ", rest, flags=re.MULTILINE)
    return rest[: stop.start()] if stop else rest


class AdoptingPlatformTests(unittest.TestCase):
    def test_each_section_names_codes_cap_and_retire(self) -> None:
        for platform, name in ADOPTING.items():
            with self.subTest(platform=platform):
                section = staging_section(_read(PLATFORMS / name))
                self.assertIsNotNone(section, f"{name} has no Pull-request staging section")
                for suffix in ("adopted", "duplicated", "lookup_failed"):
                    self.assertIn(f"`{platform}_rule_{suffix}`", section)
                self.assertIn("retire-staging", section)
                self.assertIn("duplicates", section)
                self.assertRegex(section, r"(?i)opentide[_:. ]")

    def test_no_marker_is_case_folded(self) -> None:
        for name in ADOPTING.values():
            with self.subTest(spec=name):
                section = staging_section(_read(PLATFORMS / name)) or ""
                for phrase in ("ignoring case", "case-insensitive", "compared in lowercase", "case-folded matches"):
                    self.assertNotIn(phrase, section.lower(), phrase)


class DerivedPlatformTests(unittest.TestCase):
    def test_each_section_says_what_retire_deletes(self) -> None:
        for name in DERIVED:
            with self.subTest(spec=name):
                section = staging_section(_read(PLATFORMS / name))
                self.assertIsNotNone(section, f"{name} has no Pull-request staging section")
                self.assertIn("retire-staging", section)
                self.assertIn("staging_retire_failed", section)


class DeploymentStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _read(SPECS / "deployment-state.md")

    def test_review_rules_are_normative(self) -> None:
        self.assertIn("| 3c |", self.text)
        self.assertIn("Retire never folds and never writes a shard", self.text)
        self.assertIn("in the case deploy writes", self.text)
        self.assertIn("A name is never a marker", self.text)
        self.assertIn("MUST NOT be read as a complete listing or as \"none found\"", self.text)
        for code in ("deployment_state_shard_kept", "staging_record_unpublished", "inflight_record_ignored"):
            self.assertIn(f"| `{code}` |", self.text)

    def test_second_review_rules_are_normative(self) -> None:
        """The organising rule, the merged flag, no fold for PREVIEW-only tenants, duplicates excluded."""
        self.assertIn("**The shard is the state of the tenants production deploys; the record is the state of the tenants only `PREVIEW` reaches.**", self.text)
        self.assertIn("| `changes…[].merged` | boolean | no |", self.text)
        self.assertIn("A binding on a `PREVIEW`-only tenant is never folded", self.text)
        self.assertIn("whether or not the default branch holds the rule: after the [ownership check]", self.text)
        self.assertIn("##### The ownership check", self.text)
        self.assertIn("or listed under any record's `displaced` or `duplicates`, is not a candidate", self.text)
        self.assertIn("never from the pull request's merge ref", self.text)
        self.assertIn("**Production reads the records for ownership.**", self.text)
        self.assertIn("Binding from the shard on a tenant that accepts `RELEASE`", self.text)

    def test_third_review_rules_are_normative(self) -> None:
        """The RELEASE-tenant guard, leave-not-fail, `displaced`, no displacement without the forge."""
        self.assertIn("##### The `RELEASE`-tenant guard", self.text)
        self.assertIn("retire MUST NOT delete what the fetched default-branch tip would deploy there", self.text)
        self.assertIn("it is never `staging_retire_failed`", self.text)
        self.assertIn("| `displaced` | object | no |", self.text)
        self.assertIn("A `displaced` id skips this", self.text)
        self.assertIn("**Except without the forge:**", self.text)
        self.assertIn("writes it into the state file (it can persist state)", self.text)
        self.assertIn("`deploy_staging` and `staging_cleanup` MUST hold the same single queued lock", self.text)

    def test_rows_are_in_order(self) -> None:
        rows = re.findall(r"^\| (\d+[a-c]?) \|", self.text, flags=re.MULTILINE)
        decisions = rows[: rows.index("7b") + 1]
        self.assertEqual(decisions, sorted(decisions, key=lambda r: (int(r[:-1] if r[-1].isalpha() else r), r)))

    def test_rfc_is_cross_cutting_not_platform(self) -> None:
        rfc = _read(RFC)
        self.assertNotIn("- **Type:** platform", rfc)
        self.assertIn("cross-cutting", rfc)


if __name__ == "__main__":
    unittest.main()
