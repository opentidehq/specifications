#!/usr/bin/env python3
"""Consistency tests for RFC 0043, the HarfangLab request goldens, and specs/platforms/harfanglab-1.0.md.

The request bodies under fixtures/platforms/harfanglab/ are the goldens implementations compare against.
These tests derive each body from its rule fixture and the fixture tenant by the spec's rules (the action,
maturity, confidence and severity tables, the selection grouping, the logsource keys, the YARA meta the
decomposed form writes), so a golden cannot drift from the text. The goldens were written by hand from
the spec and from opentide's compiler at `development` dbc45c0: opentide's compile tests hold the bytes.
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "platforms" / "harfanglab-1.0.md"
RFC = ROOT / "rfcs" / "0043-harfanglab-rule-block-corrections.md"
PLATFORMS = ROOT / "fixtures" / "platforms"
GOLDEN = PLATFORMS / "harfanglab"
ADOPTION_RFC = ROOT / "rfcs" / "0042-harfanglab-sources-and-yara-ids.md"

SIGMA_UPDATE = "rule-harfanglab-sigma-groups.update.api.json"
SIGMA_CREATE = "rule-harfanglab-sigma-groups.create.api.json"
YARA_UPDATE = "rule-harfanglab-yara-multi-os.update.api.json"

# harfanglab-1.0, "Action, maturity, and confidence".
GLOBAL_STATE = {"Alert": "alert", "Alert & Block": "block", "Alert, Block & Quarantine": "quarantine"}
HL_STATUS = {"Stable": "stable", "Testing": "testing", "Experimental": "experimental"}
CONFIDENCE = {"Weak": "weak", "Moderate": "moderate", "Strong": "strong"}
LEVEL = {"Informational": "informational", "Low": "low", "Medium": "medium", "High": "high", "Critical": "critical"}
SCORE = {"Informational": 10, "Low": 30, "Medium": 50, "High": 70, "Critical": 90}
OS_CONTEXT = {"Windows": "file.pe", "MacOS": "file.macho", "Linux": "file.elf"}
# The members of each body, in the order opentide's compiler writes them.
SIGMA_MEMBERS = [
    "name", "content", "source_id", "enabled", "global_state", "hl_status",
    "block_on_agent", "quarantine_on_agent", "rule_confidence_override", "rule_level_override",
]
YARA_MEMBERS = [
    "id", "name", "content", "source_id", "global_state", "hl_status",
    "block_on_agent", "quarantine_on_agent", "rule_confidence_override", "rule_level_override",
]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _rule(name: str) -> dict[str, Any]:
    return yaml.safe_load(_read(PLATFORMS / name))


def _golden(name: str) -> dict[str, Any]:
    return json.loads(_read(GOLDEN / name))


def _setup() -> dict[str, Any]:
    return tomllib.loads(_read(GOLDEN / "tenant.toml"))["tenants"][0]["setup"]


def _section(text: str, start: str, end: str) -> str:
    return text.split(start, 1)[1].split(end, 1)[0]


def detection(selections: list[dict[str, Any]], condition: str) -> dict[str, Any]:
    """The Sigma detection of a block's selections, as harfanglab-1.0 (1.14) groups them."""
    names: dict[str, list[dict[str, Any]]] = {}
    for entry in selections:
        names.setdefault(entry["name"], []).append(entry)
    out: dict[str, Any] = {}
    for name, entries in names.items():
        grouped = ["group" in entry for entry in entries]
        if any(grouped) and not all(grouped):
            raise ValueError(f"harfanglab_sigma_group_mixed: {name}")
        groups: dict[str | None, dict[str, Any]] = {}
        for entry in entries:
            key = "|".join([entry["field"], *entry.get("modifiers", [])])
            group = groups.setdefault(entry.get("group"), {})
            if key in group:
                raise ValueError(f"sigma_duplicate_key: {name} {key}")
            group[key] = entry["value"]
        out[name] = list(groups.values()) if all(grouped) else groups[None]
    out["condition"] = condition
    return out


class GroupingTests(unittest.TestCase):
    def test_no_group_is_one_map(self) -> None:
        got = detection([{"name": "s", "field": "A", "value": 1}, {"name": "s", "field": "B", "value": 2}], "s")
        self.assertEqual(got, {"s": {"A": 1, "B": 2}, "condition": "s"})

    def test_groups_are_maps_in_first_seen_order(self) -> None:
        entries = [
            {"name": "s", "group": "b", "field": "A", "value": 1},
            {"name": "s", "group": "a", "field": "A", "value": 2},
            {"name": "s", "group": "b", "field": "B", "value": 3},
        ]
        self.assertEqual(detection(entries, "s")["s"], [{"A": 1, "B": 3}, {"A": 2}])

    def test_mixed_and_duplicate_are_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "harfanglab_sigma_group_mixed"):
            detection([{"name": "s", "field": "A", "value": 1}, {"name": "s", "group": "g", "field": "B", "value": 2}], "s")
        with self.assertRaisesRegex(ValueError, "sigma_duplicate_key"):
            detection([{"name": "s", "group": "g", "field": "A", "value": 1}, {"name": "s", "group": "g", "field": "A", "value": 2}], "s")
        # The same field in two groups, or with other modifiers, is two keys.
        detection([{"name": "s", "group": "g", "field": "A", "value": 1}, {"name": "s", "group": "h", "field": "A", "value": 2}], "s")
        detection([{"name": "s", "field": "A", "value": 1}, {"name": "s", "field": "A", "modifiers": ["contains"], "value": 2}], "s")


class GoldenTests(unittest.TestCase):
    def _settings(self, rule: dict[str, Any]) -> dict[str, Any]:
        block = rule["configurations"]["harfanglab"]
        state = GLOBAL_STATE.get(block.get("action", "Alert"), "alert")
        return {
            "global_state": state,
            "hl_status": HL_STATUS.get(block.get("maturity", "Experimental"), "experimental"),
            "block_on_agent": state in ("block", "quarantine"),
            "quarantine_on_agent": state == "quarantine",
            "rule_confidence_override": CONFIDENCE.get(block["confidence"], "moderate"),
            "rule_level_override": LEVEL[rule["response"]["alert_severity"]],
        }

    def test_sigma_update(self) -> None:
        rule = _rule("harfanglab-sigma-groups.yaml")
        block = rule["configurations"]["harfanglab"]
        sigma = block["sigma"]
        golden = _golden(SIGMA_UPDATE)
        uuid = rule["metadata"]["uuid"]
        self.assertEqual(golden["method"], "PUT")
        self.assertEqual(golden["path"], f"/api/data/threat_intelligence/SigmaRule/{uuid}/")
        body = golden["body"]
        self.assertEqual(list(body), SIGMA_MEMBERS)
        self.assertEqual(body["name"], rule["name"])
        self.assertLessEqual(len(body["name"]), 100)
        self.assertEqual(body["source_id"], _setup()["sigma_source_id"])
        self.assertIs(body["enabled"], True)
        for key, value in self._settings(rule).items():
            self.assertEqual(body[key], value, key)
        document = yaml.safe_load(body["content"])
        self.assertEqual(
            list(document),
            ["title", "id", "description", "date", "modified", "status", "tags", "logsource", "detection", "falsepositives", "level"],
        )
        self.assertEqual(document["title"], rule["name"])
        self.assertEqual(document["id"], uuid)
        # A block scalar keeps its final line break: deploy writes `description: |`, never `|-`.
        self.assertEqual(document["description"], rule["description"])
        self.assertIn("\ndescription: |\n", body["content"])
        # date and modified: metadata.created and metadata.modified, each a quoted day (1.13, opentide#4218).
        self.assertEqual(document["date"], rule["metadata"]["created"])
        self.assertEqual(document["modified"], rule["metadata"]["modified"])
        self.assertIn(f'\ndate: "{rule["metadata"]["created"]}"\nmodified: "{rule["metadata"]["modified"]}"\n', body["content"])
        self.assertEqual(document["status"], body["hl_status"])
        self.assertEqual(document["tags"], block["tags"])
        # category, product, service, each when set; this block has no category.
        self.assertEqual(list(document["logsource"]), ["product", "service"])
        self.assertEqual(document["logsource"], sigma["logsource"])
        self.assertEqual(document["detection"], detection(sigma["selections"], sigma["condition"]))
        self.assertEqual(document["falsepositives"], sigma["false_positives"])
        self.assertEqual(document["level"], body["rule_level_override"])
        # The group names are not written.
        for entry in sigma["selections"]:
            if "group" in entry:
                self.assertNotIn(entry["group"], body["content"])

    def test_sigma_create_after_a_404(self) -> None:
        update, create = _golden(SIGMA_UPDATE), _golden(SIGMA_CREATE)
        self.assertEqual(create["method"], "POST")
        self.assertEqual(create["path"], "/api/data/threat_intelligence/SigmaRule/")
        self.assertEqual(create["body"], {"id": update["path"].split("/")[-2], **update["body"]})

    def test_yara_update(self) -> None:
        rule = _rule("harfanglab-yara-multi-os.yaml")
        block = rule["configurations"]["harfanglab"]
        yara = block["yara"]
        meta = yara["meta"]
        golden = _golden(YARA_UPDATE)
        uuid = rule["metadata"]["uuid"]
        self.assertEqual(golden["method"], "PUT")
        self.assertEqual(golden["path"], "/api/data/threat_intelligence/YaraFile/yara-file-a1/")  # the recorded id (RFC 0042)
        body = golden["body"]
        self.assertEqual(list(body), YARA_MEMBERS)
        self.assertEqual(body["id"], uuid)
        self.assertEqual(body["name"], rule["name"])
        self.assertEqual(body["source_id"], _setup()["yara_source_id"])
        for key, value in self._settings(rule).items():
            self.assertEqual(body[key], value, key)
        lines = body["content"].split("\n")
        self.assertEqual(lines[: 2], [f'import "{module}"' for module in yara["imports"]] + [""])
        self.assertEqual(lines[2], "rule harfanglab_yara_rule_on_two_systems {")
        contexts = [c for value in meta["context"] for c in ([OS_CONTEXT[os] for os in meta["os"]] if value == "file" else [value])]
        score = meta["score"] if isinstance(meta["score"], int) else SCORE[meta["score"]]
        expected_meta = [
            f'        id = "{uuid}"',
            f'        tags = "{";".join(block["tags"])}"',
            f'        context = "{",".join(contexts)}"',
            f'        os = "{",".join(meta["os"])}"',
            f'        arch = "{",".join(meta["arch"])}"',
            f'        classification = "{meta["classification"]}"',
            f"        score = {score}",
            f'        confidence = "{body["rule_confidence_override"]}"',
        ]
        positions = [lines.index(line) for line in expected_meta]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(contexts, ["file.pe", "file.elf", "memory"])
        # No `strings` in the block: no `strings:` section.
        self.assertNotIn("    strings:", lines)
        self.assertEqual(lines[-3:], ["    condition:", f"        {yara['condition'].strip()}", "}"])

    def test_tenant_keeps_one_source_per_kind(self) -> None:
        setup = _setup()
        self.assertEqual(set(setup), {"ssl", "url", "api_token", "sigma_source_id", "yara_source_id"})
        self.assertNotEqual(setup["sigma_source_id"], setup["yara_source_id"])


def _source(setup: dict[str, Any], kind: str) -> str | None:
    """RFC 0042: the source a rule of `kind` writes to, its own key, else the deprecated `source_id`."""
    return setup.get(f"{kind}_source_id") or setup.get("source_id")


class SourceTests(unittest.TestCase):
    def _other(self, name: str) -> dict[str, Any]:
        return tomllib.loads(_read(GOLDEN / name))["tenants"][0]["setup"]

    def test_the_other_kinds_source_never_counts(self) -> None:
        setup = self._other("tenant-no-yara-source.toml")
        self.assertIsNotNone(_source(setup, "sigma"))
        self.assertIsNone(_source(setup, "yara"))

    def test_the_deprecated_key_stands_for_both_kinds(self) -> None:
        setup = self._other("tenant-deprecated-source-id.toml")
        self.assertEqual(_source(setup, "sigma"), _source(setup, "yara"))

    def test_the_spec_names_the_codes(self) -> None:
        for code in ("compile_missing_field", "harfanglab_source_id_deprecated"):
            self.assertIn(f"`{code}`", _read(SPEC))


class RfcTests(unittest.TestCase):
    def test_complete_blocks_are_the_fixtures(self) -> None:
        text = _section(_read(RFC), "### 2. Complete block", "### 3. Minimal block")
        blocks = [yaml.safe_load(block) for block in re.findall(r"```yaml\n(.*?)```", text, flags=re.S)]
        sigma, yara, *alternatives = blocks
        self.assertEqual(sigma, {"configurations": _rule("harfanglab-sigma-groups.yaml")["configurations"]})
        self.assertEqual(yara, {"configurations": _rule("harfanglab-yara-multi-os.yaml")["configurations"]})
        # The exclusive and alternative forms, each a part of a fixture.
        category, strings, signature = alternatives
        self.assertEqual(category["sigma"]["logsource"], _rule("harfanglab-sigma.yaml")["configurations"]["harfanglab"]["sigma"]["logsource"])
        self.assertIn("category", category["sigma"]["logsource"])
        self.assertEqual(strings["yara"]["strings"], _rule("harfanglab-yara.yaml")["configurations"]["harfanglab"]["yara"]["strings"])
        self.assertEqual(signature["yara"]["signature"], _rule("harfanglab-yara-signature.yaml")["configurations"]["harfanglab"]["yara"]["signature"])

    def test_requests_are_the_goldens(self) -> None:
        text = _section(_read(RFC), "### 7. Request", "### 8. Tenant setup")
        bodies = [json.loads(block) for block in re.findall(r"```json\n(.*?)```", text, flags=re.S)]
        self.assertEqual(bodies, [_golden(SIGMA_UPDATE), _golden(SIGMA_CREATE), _golden(YARA_UPDATE)])

    def test_tenant_setup_is_the_fixture(self) -> None:
        text = _section(_read(RFC), "### 8. Tenant setup", "### 9. Deploy lifecycle")
        (block,) = re.findall(r"```toml\n(.*?)```", text, flags=re.S)
        self.assertEqual(tomllib.loads(block)["tenants"][0]["setup"], _setup())

    def test_versions(self) -> None:
        rfc = _read(RFC)
        self.assertIn("[specs/platforms/harfanglab-1.0.md](../specs/platforms/harfanglab-1.0.md) 1.14", rfc)
        self.assertIn("[specs/validation.md](../specs/validation.md) 1.41", rfc)
        self.assertIn("[specs/platforms/index.md](../specs/platforms/index.md) 1.27", rfc)
        self.assertIn("[specs/languages/sigma-1.0.md](../specs/languages/sigma-1.0.md) 1.4", rfc)
        self.assertIn("\n| 1.14 |", _read(SPEC))


class SpecTests(unittest.TestCase):
    def test_unconfirmed_facts_are_marked(self) -> None:
        text = _read(SPEC)
        self.assertIn("**Unverified:** the unit HarfangLab counts in", text)
        # 1.32 (opentide#4205): the tenant settles the services' spellings, so they are no longer unverified.
        self.assertNotIn("**Unverified:** that HarfangLab spells PowerShell", text)
        self.assertIn("spelled as a HarfangLab 6.3.25 tenant accepts them", text)
        self.assertNotIn("**Unverified:** that HarfangLab reads a comma-joined `os` as several systems", text)
        self.assertIn("A HarfangLab 6.3.25 tenant reads a comma-joined meta `os` as several systems", text)
        self.assertIn("**Confirmed** on a HarfangLab 6.3.25 tenant: the final newline is stripped from `content` for a Sigma rule and a YARA file alike", text)
        self.assertNotIn("four confirmed", text)

    def test_drift_keeps_a_promotion(self) -> None:
        text = _section(_read(SPEC), "### Drift read-back", "## Relationships")
        self.assertIn("MUST NOT be a difference", text)
        drift = ROOT / "fixtures" / "drift" / "harfanglab"
        compiled = json.loads(_read(drift / "compiled.json"))[0]["body"]
        promoted = json.loads(_read(drift / "held" / "sigma_hl_status_promoted_to_stable.json"))
        self.assertEqual((compiled["hl_status"], promoted["hl_status"]), ("testing", "stable"))
        self.assertEqual(json.loads(_read(drift / "expected" / "sigma_hl_status_promoted_to_stable.json"))["state"], "in_sync")
        stable = json.loads(_read(drift / "compiled" / "sigma-stable.json"))[0]["body"]
        demoted = json.loads(_read(drift / "held" / "sigma_hl_status_demoted_to_testing.json"))
        self.assertEqual((stable["hl_status"], demoted["hl_status"]), ("stable", "testing"))
        self.assertEqual(json.loads(_read(drift / "expected" / "sigma_hl_status_demoted_to_testing.json"))["state"], "drifted")
        self.assertEqual(json.loads(_read(drift / "cases.json"))["sigma_hl_status_demoted_to_testing"], {"compiled": "sigma-stable"})


def _marker(content: str, uuid: str) -> bool:
    """A meta entry `id` equal to the uuid. A reduced reading, enough for these fixtures."""
    return any(
        re.search(rf'^\s*id\s*=\s*"{uuid}"\s*$', meta, flags=re.MULTILINE)
        for meta in re.findall(r"\bmeta:(.*?)(?:\bstrings:|\bcondition:)", content, flags=re.S)
    )


def _lookup(pages: list[dict], uuid: str, source: str, recorded: str | None = None) -> tuple[str, list[str]]:
    failed = ("harfanglab_rule_lookup_failed", [])
    items: list[dict] = []
    for page in pages:
        if page["status"] != 200:
            return failed
        items += page["results"]
    if pages[-1]["next"] is not None or len(items) < pages[-1]["count"]:
        return failed
    if any(key not in item for item in items for key in ("id", "content", "source_id")):
        return failed
    if recorded is not None and any(item["id"] == recorded for item in items):
        return failed
    ids = [item["id"] for item in items if item["source_id"] == source and _marker(item["content"], uuid)]
    if not ids:
        return "create", []
    return ("adopt" if len(ids) == 1 else "harfanglab_rule_duplicated"), ids


class AdoptionTests(unittest.TestCase):
    """RFC 0042: YARA files are adopted by marker; the requests and lookup cases are synthetic."""

    def test_rfc_blocks_and_requests_are_the_fixtures(self) -> None:
        rfc = _read(ADOPTION_RFC)
        for name in ("complete-yara-signature.yaml", "minimal.yaml"):
            self.assertIn(f"```yaml\n{_read(GOLDEN / name)}```", rfc, name)
        for rule in ("harfanglab-sigma-groups.yaml", "harfanglab-yara-multi-os.yaml"):
            blocks = [yaml.safe_load(b) for b in re.findall(r"```yaml\n(.*?)```", rfc, flags=re.S)]
            self.assertIn({"configurations": _rule(rule)["configurations"]}, blocks, rule)
        for name in ("create", "update", "disable", "delete"):
            golden = _read(GOLDEN / f"yara-signature.{name}.api.json")
            self.assertIn(f"```json\n{golden}```", rfc, name)

    def test_a_disabled_yara_body_blocks_nothing(self) -> None:
        body = _golden("yara-signature.disable.api.json")["body"]
        self.assertEqual(body["global_state"], "disabled")
        self.assertFalse(body["block_on_agent"] or body["quarantine_on_agent"])
        self.assertNotIn("enabled", body)

    def test_lookup_cases(self) -> None:
        data = json.loads(_read(GOLDEN / "lookup.json"))
        for case in data["cases"]:
            with self.subTest(case["name"]):
                found = _lookup(case["pages"], data["uuid"], data["yara_source_id"], case.get("recorded_id"))
                self.assertEqual(found, (case["outcome"], case["ids"]))

    def test_no_yara_source_means_no_delete(self) -> None:
        self.assertIn("sends no `DELETE`", _read(SPEC))

    def test_the_spec_names_the_lookup_codes(self) -> None:
        for code in ("adopted", "duplicated", "lookup_failed"):
            self.assertIn(f"`harfanglab_rule_{code}`", _read(SPEC))
class LeftoverTests(unittest.TestCase):
    """harfanglab-1.0 1.20: a rule of the other kind left on the tenant, and two rules with one name."""

    @staticmethod
    def finding(status: int, body: object, sigma_source: str) -> dict[str, str] | None:
        """The finding of the read of `SigmaRule/{uuid}/` after a YARA write, by the spec's table."""
        if status != 200 or not isinstance(body, dict):
            return None
        severity = "warning" if body.get("source_id") == sigma_source else "information"
        return {"code": "harfanglab_rule_leftover", "severity": severity}

    def test_each_answer_gives_the_spec_s_finding(self) -> None:
        cases = _golden("leftover.json")
        rule = _rule(cases["rule"])
        self.assertIn("yara", rule["configurations"]["harfanglab"])
        uuid = rule["metadata"]["uuid"]
        self.assertTrue(cases["read"].endswith(f"/api/data/threat_intelligence/SigmaRule/{uuid}/"))
        self.assertTrue(cases["read"].startswith(f"GET {_setup()['url']}/"))
        seen = set()
        for case in cases["cases"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(self.finding(case["status"], case["body"], _setup()["sigma_source_id"]), case["finding"])
                seen.add(json.dumps(case["finding"], sort_keys=True))
        # Every row of the table is held by a case: the warning, the note, and nothing.
        self.assertEqual(len(seen), 3)

    def test_the_spec_names_the_leftover(self) -> None:
        text = _section(_read(SPEC), "#### A rule of the other kind left on the tenant", "#### Request bodies")
        for phrase in ("`harfanglab_rule_leftover`", "**warning**", "**information**", "MUST NOT delete", "A dry run"):
            self.assertIn(phrase, text)
        drift = _section(_read(SPEC), "### Drift read-back", "#### Write-back")
        self.assertIn("`harfanglab_rule_leftover`", drift)
        self.assertIn("| `harfanglab_rule_leftover` | finding note |", _read(ROOT / "specs" / "drift.md"))

    @staticmethod
    def yara_findings(listing: dict | None, uuid: str, yara_source: str) -> list[dict[str, str]]:
        """The findings after a Sigma write, from the run's listing, by the spec's table (1.23)."""
        if listing is None or not listing["complete"]:
            return []
        return [
            {
                "code": "harfanglab_rule_leftover",
                "severity": "warning" if item["source_id"] == yara_source else "information",
                "id": item["id"],
            }
            for item in listing["items"]
            if _marker(item["content"], uuid)
        ]

    def test_a_yara_file_left_by_a_sigma_rule(self) -> None:
        cases = _golden("leftover-yara.json")
        rule = _rule(cases["rule"])
        self.assertIn("sigma", rule["configurations"]["harfanglab"])
        uuid = rule["metadata"]["uuid"]
        severities = set()
        for case in cases["cases"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(self.yara_findings(case["listing"], uuid, _setup()["yara_source_id"]), case["findings"])
                severities |= {f["severity"] for f in case["findings"]}
        self.assertEqual(severities, {"warning", "information"})
        names = {case["name"] for case in cases["cases"] if not case["findings"]}
        self.assertIn("no listing in the run", names)
        self.assertIn("an incomplete listing", names)
        text = _section(_read(SPEC), "#### A rule of the other kind left on the tenant", "#### Request bodies")
        for phrase in ("MUST NOT make a listing", "After it writes a Sigma rule", "no check and no finding"):
            self.assertIn(phrase, text)
        self.assertNotIn("Not specified yet", text)

    def test_name_duplicates_are_the_expected_findings(self) -> None:
        workspace = ROOT / "fixtures" / "cross-object" / "harfanglab-name-duplicate"
        first: dict[tuple[str, str], str] = {}
        found = []
        for path in sorted((workspace / "rules").glob("*.yaml")):
            rule = yaml.safe_load(_read(path))
            block = rule["configurations"]["harfanglab"]
            kind = "sigma" if "sigma" in block else "yara"
            rel = path.relative_to(workspace).as_posix()
            key = (kind, rule["name"])
            if key in first:
                found.append({"file": rel, "path": "name", "code": "harfanglab_rule_name_duplicate",
                              "severity": "warning", "earlier": first[key]})
            else:
                first[key] = rel
        self.assertEqual(found, json.loads(_read(workspace / "expected.json")))
        self.assertIn("| `harfanglab_rule_name_duplicate` | warning |", _read(ROOT / "specs" / "validation.md"))
        self.assertIn("| `harfanglab_rule_name_duplicate` |", _section(_read(SPEC), "### Advisories", "### Tenant setup"))


if __name__ == "__main__":
    unittest.main()
