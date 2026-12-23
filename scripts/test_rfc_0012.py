#!/usr/bin/env python3
"""Consistency tests for RFC 0012 (the shape of a rule document) and specs/objects/rule-2.0.md.

`migrate`, `render_analysis`, `resolved_techniques`, `coverage` and `workspace_diagnostics` are a
reference reading of the spec, not the opentide implementation. They must reproduce the
hand-written goldens in fixtures/migration/rule-2.0, fixtures/rendering and
fixtures/cross-object/rule-2.0-requirements.
"""

from __future__ import annotations

import copy
import json
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

import yaml

import rule_2_0 as reference
from object_fixtures import load_vocabularies, validate_document, validate_fixture_file, validate_platform_blocks
from test_rfc_0011 import Workspace

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "objects" / "rule-2.0.md"
RFC = ROOT / "rfcs" / "0012-rule-document-shape.md"
FIXTURES = ROOT / "fixtures"
REQUIREMENTS = FIXTURES / "cross-object" / "rule-2.0-requirements"
MIGRATION = FIXTURES / "migration" / "rule-2.0"
VOCABS = load_vocabularies(ROOT / "vocabularies")
SEVERITIES = ("Informational", "Low", "Medium", "High", "Critical")

CONSTRAINTS = {
    "rule-1.1-rule-body.yaml": [("rule_body_requires_2_0", "rule")],
    "rule-2.0-analysis.yaml": [
        ("empty_analysis_step", "rule.analysis.steps[0]"),
        ("analysis_question_duplicate", "rule.analysis.steps[1].question"),
        ("empty_verdicts", "rule.analysis.steps[1].verdicts"),
        ("unknown_false_positive", "rule.analysis.steps[2].false_positive"),
    ],
    "rule-2.0-block-contributors.yaml": [("rule_legacy_key", "rule.detection.sentinel.contributors")],
    "rule-2.0-block-no-alert-severity.yaml": [("missing_field", "rule.detection.bitdefender.alert_severity")],
    "rule-2.0-block-no-status.yaml": [("missing_field", "rule.detection.sentinel.status")],
    "rule-2.0-block-schema.yaml": [("rule_block_schema", "rule.detection.sentinel.schema")],
    "rule-2.0-configurations.yaml": [("rule_legacy_key", "configurations")],
    "rule-2.0-contract.yaml": [
        ("unknown_key", "rule.contract"),
        ("unknown_key", "rule.detection.sentinel.contract"),
        ("unknown_key", "rule.detection.sentinel.release"),
        ("unknown_key", "rule.detection.sentinel.active"),
    ],
    "rule-2.0-empty-analysis.yaml": [("empty_analysis", "rule.analysis")],
    "rule-2.0-fidelity.yaml": [
        ("invalid_value", "rule.fidelity.false_positives[0].frequency"),
        ("false_positive_duplicate", "rule.fidelity.false_positives[1].name"),
        ("invalid_value", "rule.fidelity.blind_spots[0].kind"),
        ("blind_spot_duplicate", "rule.fidelity.blind_spots[1].name"),
        ("unknown_vocab_value", "rule.fidelity.blind_spots[1].mitigations[0]"),
    ],
    "rule-2.0-legacy-body.yaml": [
        ("rule_legacy_key", "rule.techniques"),
        ("rule_legacy_key", "rule.detection_model"),
        ("rule_legacy_key", "rule.status"),
        ("rule_legacy_key", "rule.configurations"),
    ],
    "rule-2.0-missing-body.yaml": [("missing_field", "rule")],
    "rule-2.0-platform-on-rule.yaml": [("unknown_key", "rule.sentinel")],
    "rule-2.0-platform-unknown.yaml": [
        ("rule_platform_unknown", "rule.fidelity.false_positives[0].platforms[0]"),
        ("rule_platform_unknown", "rule.detection.defender_for_endpoint"),
    ],
    "rule-2.0-platforms.yaml": [("rule_legacy_key", "platforms")],
    "rule-2.0-root-keys.yaml": [
        ("rule_legacy_key", key)
        for key in ("description", "status", "severity", "techniques", "detection_model", "response", "file")
    ],
    "rule-2.0-search-query.yaml": [("exabeam_parse_error", "rule.analysis.steps[0].searches[0].query")],
    "rule-2.0-searches.yaml": [
        (code, f"rule.analysis.steps[0].searches[{path}")
        for code, path in (
            ("search_language", "0]"),
            ("search_language", "1].language"),
            ("rule_platform_unknown", "2].platform"),
            ("search_name_duplicate", "3].name"),
            ("search_parameter_name", "4].parameters.Account"),
            ("unknown_vocab_value", "4].parameters.host"),
            ("search_parameter_undeclared", "5].query"),
            ("search_placeholder_position", "6].query"),
            ("search_placeholder_position", "7].query"),
            ("search_window", "8].window"),
            ("search_window", "9].window.before"),
            ("search_window", "9].window.after"),
        )
    ],
    "rule-2.0-requirements.yaml": [("rule_requirement_duplicate", "rule.requirements[1]"), ("invalid_uuid", "rule.requirements[2]")],
}


def load(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def section(path: Path, heading: str) -> str:
    match = re.search(rf"^(#+) {re.escape(heading)}\n(.*?)(?=^#{{1,4}} |\Z)", path.read_text(encoding="utf-8"), re.M | re.S)
    if not match:
        raise AssertionError(f"{path.name} has no section {heading!r}")
    return match.group(2)


def table_codes(text: str) -> set[str]:
    """Every code in the first column of the tables of `text`."""
    return {code for cell in re.findall(r"^\| ([^|]+) \|", text, re.M) for code in re.findall(r"`([a-z0-9_]+)`", cell)}


def body(**rule: Any) -> dict[str, Any]:
    doc = load(FIXTURES / "valid" / "rule-2.0-minimal.yaml")
    doc["rule"].update(rule)
    return doc


def codes(doc: Any) -> list[str]:
    return [issue.code for issue in validate_document(doc, VOCABS)]


# --- the reference migration ----------------------------------------------------------------------


class NeedsPerson(Exception):
    """The 1.x path a person has to look at."""


def default_severity(platform: str, response: bool) -> str:
    if not response and platform in ("carbon_black_cloud", "sysdig"):
        return "Low" if platform == "carbon_black_cloud" else "Medium"
    medium = ("microsoft_defender", "harfanglab", "bitdefender", "graylog", "exabeam", "google_secops")
    return "Medium" if platform in medium else "Informational"


def derived_severity(rule: dict[str, Any]) -> str:
    levels = [b["alert_severity"] for b in (rule.get("detection") or {}).values() if b and b.get("enabled")]
    return max(levels, key=SEVERITIES.index, default="Informational")


def migrate(old: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """The rule::2.0 document of a valid rule::1.x one, and the 1.x paths to report."""
    old = copy.deepcopy(old)
    if old["metadata"]["schema"] == "rule::2.0":
        return old, []
    reported: list[str] = []
    new: dict[str, Any] = {"name": old["name"], "metadata": {**old["metadata"], "schema": "rule::2.0"}}
    if "references" in old:
        new["references"] = old["references"]
    rule: dict[str, Any] = {"description": old["description"]}
    new["rule"] = rule
    if old.get("detection_model"):
        rule["requirements"] = [old["detection_model"]]
    if old.get("techniques"):
        rule["mitre_attack"] = old["techniques"]
    if "file" in old:
        reported.append("file")

    response = old.get("response") or {}
    procedure = response.get("procedure") or {}
    analysis: dict[str, Any] = {key: response[key] for key in ("responders", "playbook") if response.get(key)}
    summary = procedure.get("analysis") or ""
    if procedure.get("containment"):
        parts = [summary.strip("\n")] if summary.strip() else []
        summary = "\n\n".join([*parts, "## Containment", procedure["containment"].strip("\n")]) + "\n"
        reported.append("response.procedure.containment")
    if summary:
        analysis["summary"] = summary
    questions: dict[str, int] = {}
    for index, search in enumerate(procedure.get("searches") or []):
        at = f"response.procedure.searches[{index}]"
        if search["system"] not in reference.platforms():
            raise NeedsPerson(f"{at}.system")
        if search["system"] == "elastic" and not search.get("language"):
            raise NeedsPerson(f"{at}.language")
        if reference.placeholders(search["query"]):
            raise NeedsPerson(f"{at}.query")
        purpose = " ".join(search["purpose"].split())
        questions[purpose] = count = questions.get(purpose, 0) + 1
        question = purpose if count == 1 else f"{purpose} ({count})"
        entry = {"name": question, "platform": search["system"]}
        if search.get("language"):
            entry["language"] = search["language"]
        analysis.setdefault("steps", []).append({"question": question, "searches": [{**entry, "query": search["query"]}]})
    if analysis:
        rule["analysis"] = analysis

    detection: dict[str, Any] = {}
    contributors = list(old["metadata"].get("contributors") or [])
    for wrapper in ("configurations", "platforms"):
        for platform, block in (old.get(wrapper) or {}).items():
            if platform in detection:
                raise NeedsPerson(f"{wrapper}.{platform}")
            if block is None:
                detection[platform] = None
                continue
            moved = dict(block)
            if "contributors" in moved:
                contributors += [name for name in moved.pop("contributors") or [] if name not in contributors]
                reported.append(f"{wrapper}.{platform}.contributors")
            known = reference.platforms()[platform]
            if moved.get("schema") and moved["schema"] not in known:
                moved["schema"] = max(known)
            moved["alert_severity"] = response.get("alert_severity") or default_severity(platform, bool(old.get("response")))
            detection[platform] = moved
    if contributors:
        new["metadata"]["contributors"] = contributors
    if detection:
        rule["detection"] = detection
    if old.get("severity") and old["severity"] != derived_severity(rule):
        reported.append("severity")
    if old.get("status") and not any(b and b.get("enabled") for b in detection.values()):
        reported.append("status")
    return new, sorted(reported)


# --- the reference rendering ----------------------------------------------------------------------


def render_analysis(analysis: dict[str, Any]) -> str:
    """specs/objects/rule-2.0.md#rendering-the-analysis."""
    parts: list[str] = [analysis["summary"].strip("\n")] if analysis.get("summary") else []
    for number, step in enumerate(analysis.get("steps") or [], 1):
        parts.append(f"### {number}. {step['question']}")
        if step.get("guide"):
            parts.append(step["guide"].strip("\n"))
        for search in step.get("searches") or []:
            language = f", {search['language']}" if search.get("language") else ""
            parts.append(f"**{search['name']}** ({search['platform']}{language})")
            if search.get("description"):
                parts.append(search["description"].strip("\n"))
            query = search["query"].strip("\n")
            fence = "`" * max(3, 1 + max((len(run) for run in re.findall("`+", query)), default=0))
            parts.append(f"{fence}\n{query}\n{fence}")
        verdicts = step.get("verdicts") or {}
        lines = [
            f"- {name.capitalize()}: " + verdicts[name].strip("\n").replace("\n", "\n  ")
            for name in ("benign", "suspicious", "malicious")
            if verdicts.get(name)
        ]
        if lines:
            parts.append("\n".join(lines))
    return "\n\n".join(parts)


# --- the reference workspace ----------------------------------------------------------------------


class RuleWorkspace(Workspace):
    """RFC 0011's reference reading, with the references of rule::2.0."""

    def mitre(self, doc: dict[str, Any]) -> list[str]:
        found = list(doc["objective"].get("mitre_attack") or [])
        for uuid in doc["objective"].get("threats") or []:
            for _, threat in self.docs:
                if self.family(threat) == "threat" and threat["metadata"]["uuid"].lower() == uuid.lower():
                    found += threat["threat"]["mitre_attack"]
        return found

    def resolved_techniques(self, rule: dict[str, Any]) -> list[str]:
        if rule["rule"].get("mitre_attack"):
            return rule["rule"]["mitre_attack"]
        found: list[str] = []
        for uuid in rule["rule"].get("requirements") or []:
            target = self.resolve(uuid.lower())
            found += self.mitre(target[1]) if target else []
        return list(dict.fromkeys(found))

    def cover(self, rule: dict[str, Any]) -> dict[str, Any]:
        direct: dict[str, list[str] | None] = {}
        reached: set[str] = set()
        for uuid in rule["rule"].get("requirements") or []:
            target = self.resolve(uuid.lower())
            if target is None:
                continue
            kind, doc = target
            objective = doc["metadata"]["uuid"].lower()
            if kind == "objective":
                direct[objective] = None
                reached |= set(self.effective_entries(doc))
            else:
                reached.add(uuid.lower())
                if direct.get(objective, []) is not None:
                    direct[objective] = sorted({*(direct.get(objective) or []), uuid.lower()})
        indirect = []
        for _, doc in sorted(self.objectives(), key=lambda pair: pair[1]["metadata"]["uuid"].lower()):
            objective = doc["metadata"]["uuid"].lower()
            via = sorted(reached & set(self.effective_entries(doc)))
            if via and objective not in direct:
                owns = any(self.library[uuid].owner == objective for uuid in reached)
                indirect.append({"objective": objective, "reason": "owns" if owns else "shares", "via": via})
        return {"direct": [{"objective": o, "requirements": s} for o, s in sorted(direct.items())], "indirect": indirect}

    def rule_diagnostics(self, enabled: list[str]) -> list[dict[str, str]]:
        found = []
        rules = {doc["metadata"]["uuid"].lower() for doc in self.rules()}
        for rel, doc in self.docs:
            if self.family(doc) != "rule":
                continue
            rule = doc["rule"]
            uuids = [uuid.lower() for uuid in rule.get("requirements") or []]
            held: set[str] = set()
            for uuid in uuids:
                target = self.resolve(uuid)
                if target and target[0] == "objective":
                    held |= set(self.effective_entries(target[1]))
            for index, uuid in enumerate(uuids):
                if self.resolve(uuid) is None:
                    found.append((rel, f"rule.requirements[{index}]", "invalid_ref"))
                elif uuid in held:
                    found.append((rel, f"rule.requirements[{index}]", "requirement_covered_by_objective"))
            for at, spot in enumerate((rule.get("fidelity") or {}).get("blind_spots") or []):
                for index, uuid in enumerate(spot.get("covered_by") or []):
                    if uuid.lower() not in (rules | set(self.library)) - {doc["metadata"]["uuid"].lower()}:
                        found.append((rel, f"rule.fidelity.blind_spots[{at}].covered_by[{index}]", "invalid_ref"))
            for at, step in enumerate((rule.get("analysis") or {}).get("steps") or []):
                for index, search in enumerate(step.get("searches") or []):
                    if search["platform"] not in enabled:
                        found.append((rel, f"rule.analysis.steps[{at}].searches[{index}].platform", "search_platform_not_enabled"))
        return [{"file": file, "path": path, "code": code} for file, path, code in sorted(found)]


class SpecText(unittest.TestCase):
    def test_example_is_the_fixture(self) -> None:
        example = re.search(r"```yaml\n(.*?)```", section(SPEC, "Examples"), re.S)
        assert example
        self.assertEqual(example.group(1), (FIXTURES / "valid" / "rule-2.0.yaml").read_text(encoding="utf-8"))

    def test_rfc_examples_are_valid(self) -> None:
        found = [yaml.safe_load(text) for text in re.findall(r"```yaml\n(.*?)```", RFC.read_text(encoding="utf-8"), re.S)]
        documents = [doc for doc in found if isinstance(doc, dict) and "metadata" in doc]
        self.assertTrue(documents)
        for doc in documents:
            self.assertEqual(codes(doc), [])

    def test_every_code_is_documented_and_reached(self) -> None:
        documented = table_codes(section(SPEC, "Validation codes"))
        self.assertLessEqual(documented, table_codes(section(ROOT / "specs" / "validation.md", "Rule document shape (`rule::2.0`)")))
        reached = {code for pairs in CONSTRAINTS.values() for code, _ in pairs}
        reached |= {entry["code"] for entry in json.loads((REQUIREMENTS / "expected.json").read_text())["invalid"]["diagnostics"]}
        reached |= {"search_not_runnable", "search_parameter_unused"}  # Searches.test_warnings
        # The model's own errors, the vocabulary's and a language engine's are not this spec's codes.
        self.assertEqual(reached - documented, {"missing_field", "unknown_key", "invalid_value", "unknown_vocab_value", "exabeam_parse_error"})
        self.assertEqual(documented - reached, set())

    def test_fixture_lists(self) -> None:
        for heading, directory in (("Valid fixtures", "valid"), ("Invalid fixtures", "invalid")):
            listed = set(re.findall(rf"fixtures/{directory}/([a-z0-9.\-]+\.yaml)\)", section(SPEC, heading)))
            on_disk = {path.name for path in (FIXTURES / directory).glob("rule-2.0*.yaml")}
            self.assertEqual(listed - {"rule-1.1-rule-body.yaml"}, on_disk)

    def test_search_languages_cover_every_platform(self) -> None:
        table = section(SPEC, "`searches[]` (AnalysisSearch)").split("| `platform` | Language |", 1)[1]
        cells = [re.findall(r"`([a-z_]+)`", row) for row in re.findall(r"^\| (`[^|]+) \|", table, re.M)]
        listed = [platform for row in cells for platform in row]
        self.assertEqual(sorted(listed), sorted(reference.platforms()))
        self.assertEqual(set(reference.SEARCH_LANGUAGE) | {"elastic", "sysdig", "bitdefender"}, set(reference.platforms()))

    def test_field_tables_match_the_checker(self) -> None:
        for heading, keys in (
            ("Top level (DetectionRule)", reference.ROOT_KEYS),
            ("`rule` (RuleBody)", reference.RULE_KEYS),
            ("`fidelity` (RuleFidelity)", reference.FIDELITY_KEYS),
            ("`false_positives[]` (FalsePositive)", reference.FALSE_POSITIVE_KEYS),
            ("`blind_spots[]` (BlindSpot)", reference.BLIND_SPOT_KEYS),
            ("`analysis` (RuleAnalysis)", reference.ANALYSIS_KEYS),
            ("`steps[]` (AnalysisStep)", reference.STEP_KEYS),
            ("`verdicts` (AnalysisVerdicts)", reference.VERDICT_KEYS),
            ("`window` (SearchWindow)", reference.WINDOW_KEYS),
        ):
            with self.subTest(heading):
                self.assertEqual(set(re.findall(r"^\| `([a-z_]+)` \|", section(SPEC, heading), re.M)), set(keys))
        searches = section(SPEC, "`searches[]` (AnalysisSearch)").split("The language follows", 1)[0]
        self.assertEqual(set(re.findall(r"^\| `([a-z_]+)` \|", searches, re.M)), set(reference.SEARCH_KEYS))
        legacy = section(SPEC, "Document").split("A root key of `rule::1.x` (", 1)[1].split(")", 1)[0]
        self.assertEqual(set(re.findall(r"`([a-z_]+)`", legacy)), set(reference.LEGACY_KEYS))

    def test_no_payload_defines_an_envelope_only_or_reserved_name(self) -> None:
        for path in sorted((ROOT / "specs" / "platforms").glob("*.md")):
            rows = re.findall(r"^\| `(alert_severity|contract|release|active)` \| (?:string|boolean|bool|\[)", path.read_text(encoding="utf-8"), re.M)
            self.assertEqual(rows, [], path.name)


class Pins(unittest.TestCase):
    PINS = tomllib.loads((ROOT / "schemas" / "pins" / "rule.toml").read_text(encoding="utf-8"))["rule::2.0"]

    def test_the_spec_lists_the_table(self) -> None:
        text = section(SPEC, "Vocabulary pins").split("rule.toml):", 1)[1]
        self.assertEqual(set(re.findall(r"`((?:metadata|rule)\.[a-z_.*]+)`", text)), set(self.PINS))

    def test_every_pinned_path_holds_values_of_its_vocabulary(self) -> None:
        def values(node: Any, parts: list[str]) -> list[Any]:
            if isinstance(node, list):
                return [value for item in node for value in values(item, parts)]
            if not parts:
                return [node]
            if not isinstance(node, dict):
                return []
            nodes = list(node.values()) if parts[0] == "*" else [node[parts[0]]] if parts[0] in node else []
            return [value for item in nodes for value in values(item, parts[1:])]

        doc = load(FIXTURES / "valid" / "rule-2.0.yaml")
        for path, pin in self.PINS.items():
            with self.subTest(path):
                vocab = VOCABS[pin.split("::")[0]].resolve(tuple(int(part) for part in pin.split("::")[1].split(".")))
                found = values(doc, path.split("."))
                self.assertTrue(found)
                self.assertTrue(all(vocab.has_unscoped(value) or vocab.has_scoped(value) for value in found), found)


class InvalidFixtures(unittest.TestCase):
    def test_each_gives_exactly_its_codes(self) -> None:
        on_disk = {path.name for path in (FIXTURES / "invalid").glob("rule-2.0*.yaml")} | {"rule-1.1-rule-body.yaml"}
        self.assertEqual(set(CONSTRAINTS), on_disk)
        for name, expected in CONSTRAINTS.items():
            with self.subTest(name):
                issues = validate_fixture_file(FIXTURES / "invalid" / name, VOCABS)
                self.assertEqual([(issue.code, issue.path) for issue in issues], expected)

    def test_wrappers_are_rejected_whatever_they_hold(self) -> None:
        for wrapper in ("configurations", "platforms"):
            for value in (None, {}, {"sentinel": {"status": "STAGING"}}, "text"):
                with self.subTest(wrapper=wrapper, value=value):
                    self.assertEqual(codes({**body(), wrapper: value}), ["rule_legacy_key"])
                    self.assertEqual(codes(body(**{wrapper: value})), ["rule_legacy_key"])

    def test_a_1_x_document_with_the_new_schema_is_rejected(self) -> None:
        for name in ("rule-1.0.yaml", "rule-1.1.yaml"):
            doc = load(FIXTURES / "valid" / name)
            doc["metadata"]["schema"] = "rule::2.0"
            self.assertIn("rule_legacy_key", codes(doc))
            self.assertIn("missing_field", codes(doc))

    def test_a_payload_fault_keeps_its_code_at_the_new_path(self) -> None:
        for path in sorted((FIXTURES / "invalid").glob("rule-*.yaml")):
            doc = load(path)
            blocks = doc.get("configurations") if isinstance(doc, dict) else None
            old = validate_platform_blocks(blocks)
            if not old or path.name.startswith("rule-2.0"):
                continue
            with self.subTest(path.name):
                moved = {k: {"status": "STAGING", "alert_severity": "Low", **v} for k, v in blocks.items()}
                new = {(issue.code, issue.path) for issue in validate_document(body(detection=moved), VOCABS)}
                self.assertLessEqual({(i.code, i.path.replace("configurations.", "rule.detection.", 1)) for i in old if i.code != "harfanglab_sigma_name"}, new)


class Searches(unittest.TestCase):
    def search(self, platform: str, query: str, **fields: Any) -> dict[str, Any]:
        search = {"name": "s", "platform": platform, "query": query, **fields}
        return body(analysis={"steps": [{"question": "q", "searches": [search]}]})

    def test_warnings(self) -> None:
        for platform in ("sysdig", "bitdefender"):
            self.assertEqual([i.code for i in reference.advisories(self.search(platform, "x"))], ["search_not_runnable"])
        unused = self.search("splunk", "index=main", parameters={"host": "Host::Hostname"})
        self.assertEqual([i.code for i in reference.advisories(unused)], ["search_parameter_unused"])
        self.assertEqual(codes(unused), [])
        for path in (FIXTURES / "valid").glob("rule-2.0*.yaml"):
            self.assertEqual(reference.advisories(load(path)), [], path.name)

    def test_placeholder_forms(self) -> None:
        for text, names in (
            ("{{a}}", ["a"]),
            ("{{ a_1 }} {{b}}", ["a_1", "b"]),
            ("{{A}} {{1a}} {{a-b}} {a} {{}} {{\ta}}", []),
            ("{{{a}}}", ["a"]),
        ):
            self.assertEqual([name for name, _ in reference.placeholders(text)], names, text)

    def test_placeholder_positions(self) -> None:
        for platform, query, bad in (
            ("sentinel", "T | where a == {{x}}", False),
            ("sentinel", "T | where a == '{{x}}'", True),
            ("sentinel", 'T | where p == @"C:\\" and a == {{x}}', False),
            ("sentinel", 'T | where p == "a\\"{{x}}"', True),
            ("sentinel", "T // {{x}}", True),
            ("splunk", 'index=a user={{x}} | rex "it\'s"', False),
            ("splunk", "index=a user={{x}} ``` {{x}} ```", True),
            ("google_secops", "principal.hostname = {{x}} /* {{x}} */", True),
            ("datadog", "@host:{{x}} path:a//b", False),
        ):
            with self.subTest(query):
                doc = self.search(platform, query, parameters={"x": "Host::Hostname"})
                self.assertEqual("search_placeholder_position" in codes(doc), bad)

    def test_windows(self) -> None:
        for value, seconds in (("PT15M", 900), ("P7D", 604800), ("P1DT6H", 108000), ("P2W", 1209600), ("PT1H30M10S", 5410)):
            self.assertEqual(reference.duration_seconds(value), seconds)
        for value in ("P1Y", "P1M", "PT0S", "P", "PT", "P1DT", "15m", "-PT1H", "PT1.5H", "pt1h", 900, ""):
            self.assertIsNone(reference.duration_seconds(value), value)


class Rendering(unittest.TestCase):
    def test_golden(self) -> None:
        for name in ("rule-2.0", "rule-2.0-searches"):
            golden = (FIXTURES / "rendering" / f"{name}.analysis.md").read_text(encoding="utf-8")
            self.assertEqual(render_analysis(load(FIXTURES / "valid" / f"{name}.yaml")["rule"]["analysis"]) + "\n", golden)

    def test_fence_is_longer_than_the_query_s_backticks(self) -> None:
        step = {"question": "q", "searches": [{"name": "s", "platform": "splunk", "query": "index=a ```note```"}]}
        self.assertIn("````\nindex=a ```note```\n````", render_analysis({"steps": [step]}))


class RequirementWorkspaces(unittest.TestCase):
    EXPECTED = json.loads((REQUIREMENTS / "expected.json").read_text(encoding="utf-8"))

    def test_expected(self) -> None:
        for name in ("valid", "invalid"):
            workspace = RuleWorkspace(REQUIREMENTS / name)
            self.assertEqual(workspace.diagnostics, [])
            self.assertEqual(workspace.rule_diagnostics(self.EXPECTED["enabled_platforms"]), self.EXPECTED[name]["diagnostics"])
        workspace = RuleWorkspace(REQUIREMENTS / "valid")
        found = {}
        for doc in workspace.rules():
            spots = (doc["rule"].get("fidelity") or {}).get("blind_spots") or []
            found[doc["metadata"]["uuid"].lower()] = {
                **workspace.cover(doc),
                "techniques": workspace.resolved_techniques(doc),
                "open_blind_spots": [s["name"] for s in spots if not s.get("covered_by") and not s.get("mitigations")],
            }
        self.assertEqual(found, self.EXPECTED["valid"]["rules"])

    def test_one_entry_covers_what_detection_model_covers(self) -> None:
        """Every rule of RFC 0011's workspace, migrated."""
        root = FIXTURES / "cross-object" / "signal-reuse" / "valid"
        workspace = RuleWorkspace(root)
        for doc in workspace.rules():
            before = workspace.coverage(doc)
            after = workspace.cover(migrate(doc)[0])
            assert before
            self.assertEqual(after["direct"], [{"objective": before["direct"], "requirements": [before["scope"]] if before["scope"] else None}])
            self.assertEqual(after["indirect"], [{k: v for k, v in entry.items() if k != "threats"} for entry in before["indirect"]])

    def test_documents_are_valid(self) -> None:
        for path in sorted(REQUIREMENTS.rglob("*.yaml")):
            self.assertEqual(validate_fixture_file(path, VOCABS), [], path.name)


class Migration(unittest.TestCase):
    EXPECTED = json.loads((MIGRATION / "expected.json").read_text(encoding="utf-8"))

    def test_goldens(self) -> None:
        names = {path.name for path in (MIGRATION / "before").glob("*.yaml")}
        self.assertEqual(names, set(self.EXPECTED["reported"]))
        for name in sorted(names):
            with self.subTest(name):
                before, after = MIGRATION / "before" / name, MIGRATION / "after" / name
                self.assertEqual(validate_fixture_file(before, VOCABS), [])
                self.assertEqual(validate_fixture_file(after, VOCABS), [])
                self.assertEqual(migrate(load(before)), (load(after), self.EXPECTED["reported"][name]))
                self.assertEqual(migrate(load(after)), (load(after), []))

    def test_needs_person(self) -> None:
        names = {path.name for path in (MIGRATION / "needs-person").glob("*.yaml")}
        self.assertEqual(names, set(self.EXPECTED["needs_person"]))
        for name in sorted(names):
            with self.subTest(name):
                path = MIGRATION / "needs-person" / name
                self.assertEqual(validate_fixture_file(path, VOCABS), [])
                with self.assertRaises(NeedsPerson) as raised:
                    migrate(load(path))
                self.assertEqual(str(raised.exception), self.EXPECTED["needs_person"][name])

    def test_every_valid_1_x_rule_moves_with_its_payload(self) -> None:
        platforms: set[str] = set()
        for path in sorted([*(FIXTURES / "valid").glob("*.yaml"), *(FIXTURES / "platforms").glob("*.yaml"), *(FIXTURES / "cross-object").rglob("*.yaml")]):
            doc = load(path)
            if not isinstance(doc, dict) or (doc.get("metadata") or {}).get("schema") not in ("rule::1.0", "rule::1.1"):
                continue
            with self.subTest(path.relative_to(FIXTURES).as_posix()):
                for block in (doc.get("configurations") or {}).values():
                    # The cross-object fixtures are about references and leave the required status out.
                    block.setdefault("status", "STAGING")
                try:
                    moved, _ = migrate(doc)
                except NeedsPerson:
                    continue
                found = [(i.code, i.path) for i in validate_document(moved, VOCABS)]
                if path.name == "splunk-2.0-complete.yaml":
                    # An action the workspace's splunk.toml declares; test_platform_splunk.py reads that file.
                    found.remove(("splunk_action_unknown", "rule.detection.splunk.actions.soar_ticket"))
                self.assertEqual(found, [])
                blocks = {**(doc.get("platforms") or {}), **(doc.get("configurations") or {})}
                self.assertEqual(set(moved["rule"].get("detection") or {}), set(blocks))
                for platform, block in blocks.items():
                    platforms.add(platform)
                    drop = ("contributors", "alert_severity", "schema")
                    after = moved["rule"]["detection"][platform]
                    self.assertEqual({k: v for k, v in after.items() if k not in drop}, {k: v for k, v in block.items() if k not in drop})
        self.assertEqual(platforms, set(reference.platforms()))


if __name__ == "__main__":
    unittest.main()
