#!/usr/bin/env python3
"""Unit and fixture tests for threat::1.0 field types and encoding rules."""

from __future__ import annotations

import copy
import unittest
from pathlib import Path

from object_fixtures import (
    EXPECTED_INVALID_CODES,
    CheckError,
    load_vocabularies,
    load_yaml,
    validate_document,
    validate_fixture_file,
    validate_objective,
    validate_elastic_block,
    validate_rule,
    validate_searches,
    _require_rule_uuid,
    _require_uuid_v4,
    validate_threat,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
VOCAB_DIR = ROOT / "vocabularies"


def _codes(errors: list[CheckError]) -> set[str]:
    return {item.code for item in errors}


class ThreatFixtureTests(unittest.TestCase):
    vocabs = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(VOCAB_DIR)
        cls.valid = load_yaml(FIXTURES / "valid" / "threat-1.0.yaml")

    def test_vocab_index_loads_required_fields(self) -> None:
        for field_name in (
            "impact",
            "leverage",
            "severity",
            "viability",
            "criticality",
            "surface",
            "att&ck",
            "actors",
            "tlp",
        ):
            self.assertIn(field_name, self.vocabs)

    def test_scoped_actor_tokens_exist(self) -> None:
        actors = self.vocabs["actors"]
        self.assertTrue(actors.has_scoped("att&ck::G0007"))
        self.assertTrue(actors.has_scoped("misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754"))
        self.assertFalse(actors.has_scoped("G0007"))
        self.assertFalse(actors.has_scoped("misp::G0007"))
        self.assertFalse(actors.has_unscoped("att&ck::G0007"))

    def test_valid_threat_fixture_passes(self) -> None:
        errors = validate_threat(self.valid, self.vocabs)
        self.assertEqual(errors, [], msg=[item.format() for item in errors])

    def test_valid_threat_uses_lists_and_actor_objects(self) -> None:
        body = self.valid["threat"]
        self.assertIsInstance(body["impact"], list)
        self.assertGreaterEqual(len(body["impact"]), 2)
        self.assertIsInstance(body["leverage"], list)
        self.assertGreaterEqual(len(body["leverage"]), 2)
        self.assertIsInstance(body["actors"], list)
        self.assertGreaterEqual(len(body["actors"]), 2)
        self.assertTrue(all(isinstance(item, dict) for item in body["actors"]))
        self.assertTrue(all("name" in item for item in body["actors"]))
        self.assertNotIn(";", "".join(body["impact"]))
        self.assertNotIn(";", "".join(body["leverage"]))

    def test_valid_threat_uses_real_vocab_tokens(self) -> None:
        body = self.valid["threat"]
        self.assertIn("Data Breach", body["impact"])
        self.assertIn("Identity Theft", body["impact"])
        self.assertIn("Elevation of privilege", body["leverage"])
        self.assertIn("Repudiation", body["leverage"])
        self.assertIn(body["severity"], self.vocabs["severity"].identities())
        self.assertIn(body["viability"], self.vocabs["viability"].identities())
        self.assertNotEqual(body["leverage"], ["High"])
        self.assertNotEqual(body["severity"], "High")
        self.assertNotEqual(body["viability"], "High")

    def test_impact_scalar_string_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["impact"] = "Data Breach"
        self.assertIn("field_not_list", _codes(validate_threat(doc, self.vocabs)))

    def test_leverage_scalar_without_semicolon_is_still_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["leverage"] = "Elevation of privilege"
        self.assertIn("field_not_list", _codes(validate_threat(doc, self.vocabs)))

    def test_semicolon_packed_string_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["leverage"] = "Elevation of privilege; Repudiation"
        self.assertIn("packed_vocab_string", _codes(validate_threat(doc, self.vocabs)))

    def test_semicolon_packed_list_item_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["impact"] = ["Data Breach; Identity Theft"]
        self.assertIn("packed_vocab_string", _codes(validate_threat(doc, self.vocabs)))

    def test_empty_impact_list_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["impact"] = []
        self.assertIn("empty_vocab_list", _codes(validate_threat(doc, self.vocabs)))

    def test_empty_leverage_list_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["leverage"] = []
        self.assertIn("empty_vocab_list", _codes(validate_threat(doc, self.vocabs)))

    def test_impact_semicolon_packed_scalar_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["impact"] = "Data Breach; Identity Theft"
        self.assertIn("packed_vocab_string", _codes(validate_threat(doc, self.vocabs)))

    def test_unknown_impact_token_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["impact"] = ["High"]
        self.assertIn("unknown_vocab_value", _codes(validate_threat(doc, self.vocabs)))

    def test_unknown_leverage_high_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["leverage"] = ["High"]
        self.assertIn("unknown_vocab_value", _codes(validate_threat(doc, self.vocabs)))

    def test_unknown_severity_high_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["severity"] = "High"
        self.assertIn("unknown_vocab_value", _codes(validate_threat(doc, self.vocabs)))

    def test_unknown_viability_high_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["viability"] = "High"
        self.assertIn("unknown_vocab_value", _codes(validate_threat(doc, self.vocabs)))

    def test_packed_string_is_not_the_split_token_list(self) -> None:
        """Packed catalogue strings MUST fail; first-token collapse is a different document."""
        packed = "Elevation of privilege; Repudiation; Tampering"
        split_tokens = [token.strip() for token in packed.split(";") if token.strip()]
        first_only = [split_tokens[0]]
        packed_doc = copy.deepcopy(self.valid)
        packed_doc["threat"]["leverage"] = packed
        self.assertIn("packed_vocab_string", _codes(validate_threat(packed_doc, self.vocabs)))

        collapsed_doc = copy.deepcopy(self.valid)
        collapsed_doc["threat"]["leverage"] = first_only
        self.assertEqual(validate_threat(collapsed_doc, self.vocabs), [])
        self.assertNotEqual(first_only, split_tokens)

        migrated_doc = copy.deepcopy(self.valid)
        migrated_doc["threat"]["leverage"] = split_tokens
        self.assertEqual(validate_threat(migrated_doc, self.vocabs), [])
        self.assertNotEqual(packed_doc["threat"]["leverage"], migrated_doc["threat"]["leverage"])

    def test_null_impact_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["impact"] = None
        self.assertIn("field_not_list", _codes(validate_threat(doc, self.vocabs)))

    def test_actors_mapping_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["actors"] = {"name": "att&ck::G0007"}
        self.assertIn("actors_not_objects", _codes(validate_threat(doc, self.vocabs)))

    def test_invalid_tlp_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["metadata"]["tlp"] = "not-a-tlp"
        self.assertIn("unknown_vocab_value", _codes(validate_threat(doc, self.vocabs)))

    def test_actors_string_list_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["actors"] = ["att&ck::G0007"]
        self.assertIn("actors_not_objects", _codes(validate_threat(doc, self.vocabs)))

    def test_actor_missing_name_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["actors"] = [{"sighting": "2024-11-02"}]
        self.assertIn("actor_missing_name", _codes(validate_threat(doc, self.vocabs)))

    def test_actor_unscoped_name_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["actors"] = [{"name": "G0007"}]
        self.assertIn("actor_unscoped", _codes(validate_threat(doc, self.vocabs)))

    def test_actor_wrong_stage_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["actors"] = [{"name": "misp::G0007"}]
        self.assertIn("actor_unknown", _codes(validate_threat(doc, self.vocabs)))

    def test_actor_unknown_id_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["actors"] = [{"name": "att&ck::G9999"}]
        self.assertIn("actor_unknown", _codes(validate_threat(doc, self.vocabs)))

    def test_empty_actors_list_is_allowed(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["actors"] = []
        self.assertEqual(validate_threat(doc, self.vocabs), [])

    def test_omitted_actors_is_allowed(self) -> None:
        doc = copy.deepcopy(self.valid)
        del doc["threat"]["actors"]
        self.assertEqual(validate_threat(doc, self.vocabs), [])

    def test_actor_optional_fields_types(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["actors"] = [
            {"name": "att&ck::G0007", "references": "https://example.invalid"}
        ]
        self.assertIn("invalid_actor_references", _codes(validate_threat(doc, self.vocabs)))
        doc["threat"]["actors"] = [{"name": "att&ck::G0007", "sighting": 2024}]
        self.assertIn("invalid_actor_sighting", _codes(validate_threat(doc, self.vocabs)))

    def test_missing_threat_body(self) -> None:
        doc = copy.deepcopy(self.valid)
        del doc["threat"]
        self.assertIn("missing_threat_body", _codes(validate_threat(doc, self.vocabs)))

    def test_unknown_attck_id(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["mitre_attack"] = ["not-a-technique"]
        self.assertIn("unknown_vocab_value", _codes(validate_threat(doc, self.vocabs)))

    def test_empty_surface_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["threat"]["surface"] = []
        self.assertIn("empty_vocab_list", _codes(validate_threat(doc, self.vocabs)))

    def test_bad_uuid_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["metadata"]["uuid"] = "not-a-valid-uuid"
        self.assertIn("invalid_uuid", _codes(validate_threat(doc, self.vocabs)))

    def test_reviewed_on_threat_is_rejected(self) -> None:
        doc = copy.deepcopy(self.valid)
        doc["metadata"]["reviewed"] = "2026-09-01"
        self.assertIn("reviewed_not_in_schema", _codes(validate_threat(doc, self.vocabs)))

    def test_non_mapping_document(self) -> None:
        errors = validate_document(["not", "an", "object"], self.vocabs)
        self.assertIn("invalid_yaml", _codes(errors))


class UuidCheckTests(unittest.TestCase):
    """The UUID checks read the whole value: `$` alone also matches before a trailing newline."""

    @staticmethod
    def _rule(value: str) -> set[str]:
        errors: list[CheckError] = []
        _require_rule_uuid(value, path="metadata.uuid", errors=errors)
        return _codes(errors)

    @staticmethod
    def _v4(value: str) -> set[str]:
        errors: list[CheckError] = []
        _require_uuid_v4(value, path="metadata.uuid", errors=errors)
        return _codes(errors)

    def test_rule_uuid_versions(self) -> None:
        for digit in "12345678":
            self.assertEqual(self._rule(f"6ba7b810-9dad-{digit}1d1-80b4-00c04fd430c8"), set())
        for value in (
            "6ba7b810-9dad-91d1-80b4-00c04fd430c8",
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "{6ba7b810-9dad-11d1-80b4-00c04fd430c8}",
            "6ba7b8109dad11d180b400c04fd430c8",
        ):
            self.assertEqual(self._rule(value), {"invalid_uuid"}, value)

    def test_a_trailing_newline_is_refused(self) -> None:
        self.assertEqual(self._rule("6ba7b810-9dad-11d1-80b4-00c04fd430c8\n"), {"invalid_uuid"})
        self.assertEqual(self._v4("1b4e28ba-2fa1-41d2-883f-0016d3cca427\n"), {"invalid_uuid"})
        self.assertEqual(self._v4("1b4e28ba-2fa1-41d2-883f-0016d3cca427"), set())


class RuleReviewedTests(unittest.TestCase):
    vocabs = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(VOCAB_DIR)
        cls.reviewed = load_yaml(FIXTURES / "valid" / "rule-1.1.yaml")
        cls.unreviewed = load_yaml(FIXTURES / "valid" / "rule-1.1-unreviewed.yaml")

    def test_reviewed_rule_passes(self) -> None:
        self.assertEqual(validate_rule(self.reviewed, self.vocabs), [])
        self.assertEqual(self.reviewed["metadata"]["schema"], "rule::1.1")
        self.assertEqual(self.reviewed["metadata"]["reviewed"], "2026-09-01")

    def test_omitted_reviewed_passes(self) -> None:
        self.assertNotIn("reviewed", self.unreviewed["metadata"])
        self.assertEqual(validate_rule(self.unreviewed, self.vocabs), [])

    def test_datetime_reviewed_passes(self) -> None:
        doc = copy.deepcopy(self.reviewed)
        doc["metadata"]["reviewed"] = "2026-09-01T12:30:00Z"
        self.assertEqual(validate_rule(doc, self.vocabs), [])

    def test_bad_reviewed_is_rejected(self) -> None:
        doc = copy.deepcopy(self.reviewed)
        doc["metadata"]["reviewed"] = "yesterday"
        self.assertIn("invalid_reviewed", _codes(validate_rule(doc, self.vocabs)))

    def test_reviewed_on_rule_1_0_is_rejected(self) -> None:
        doc = copy.deepcopy(self.reviewed)
        doc["metadata"]["schema"] = "rule::1.0"
        self.assertIn("reviewed_not_in_schema", _codes(validate_rule(doc, self.vocabs)))


class SearchLanguageTests(unittest.TestCase):
    """response.procedure.searches[].language (specifications#58)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(VOCAB_DIR)
        cls.valid = load_yaml(FIXTURES / "valid" / "rule-1.1-search-language.yaml")
        cls.invalid = load_yaml(FIXTURES / "invalid" / "rule-search-language.yaml")

    def _search(self, **search: object) -> dict:
        doc = copy.deepcopy(self.valid)
        doc["response"]["procedure"]["searches"] = [{"purpose": "p", "query": "q", **search}]
        return doc

    def test_valid_fixture_has_an_esql_hunt_and_passes(self) -> None:
        searches = self.valid["response"]["procedure"]["searches"]
        self.assertIn(("elastic", "esql"), {(s["system"], s.get("language")) for s in searches})
        self.assertEqual(validate_rule(self.valid, self.vocabs), [])

    def test_every_elastic_language_passes(self) -> None:
        for language in ("kuery", "lucene", "eql", "esql"):
            with self.subTest(language=language):
                self.assertEqual(validate_searches(self._search(system="elastic", language=language)), [])

    def test_omitted_language_passes_on_any_system(self) -> None:
        for system in ("elastic", "sentinel", "splunk", "velociraptor"):
            with self.subTest(system=system):
                self.assertEqual(validate_searches(self._search(system=system)), [])

    def test_valid_rule_1_0_fixture_passes(self) -> None:
        doc = load_yaml(FIXTURES / "valid" / "rule-1.0-search-language.yaml")
        self.assertEqual(doc["metadata"]["schema"], "rule::1.0")
        self.assertEqual(validate_rule(doc, self.vocabs), [])

    def test_single_language_hunts_are_in_the_fixtures_and_the_rule_specs(self) -> None:
        """A CrowdStrike and a Carbon Black Cloud hunt take no language (specifications#69, #70)."""
        for revision in ("1.0", "1.1"):
            doc = load_yaml(FIXTURES / "valid" / f"rule-{revision}-search-language.yaml")
            searches = {s["system"]: s for s in doc["response"]["procedure"]["searches"]}
            spec = (ROOT / "specs" / "objects" / f"rule-{revision}.md").read_text(encoding="utf-8")
            for system, language in (("crowdstrike", "CrowdStrike Query Language"), ("carbon_black_cloud", "Lucene")):
                with self.subTest(revision=revision, system=system):
                    self.assertTrue(searches[system]["query"].strip())
                    self.assertNotIn("language", searches[system])
                    self.assertRegex(spec, rf"`{system}` is (the )?{language}")

    def test_null_language_is_omitted(self) -> None:
        for system in ("elastic", "sentinel"):
            with self.subTest(system=system):
                self.assertEqual(validate_searches(self._search(system=system, language=None)), [])

    def test_non_string_language_is_rejected_not_a_crash(self) -> None:
        for language in (["kuery"], {"a": 1}, 1):
            with self.subTest(language=language):
                self.assertEqual(_codes(validate_searches(self._search(system="elastic", language=language))), {"search_language"})

    def test_unknown_elastic_language_is_rejected(self) -> None:
        for language in ("kql", "KUERY", "esql ", "sql", ""):
            with self.subTest(language=language):
                self.assertEqual(_codes(validate_searches(self._search(system="elastic", language=language))), {"search_language"})

    def test_language_on_another_system_is_rejected(self) -> None:
        for system in ("sentinel", "splunk", "crowdstrike", "carbon_black_cloud", "Elastic"):
            with self.subTest(system=system):
                self.assertEqual(_codes(validate_searches(self._search(system=system, language="kuery"))), {"search_language"})

    def test_invalid_fixture_reports_every_search(self) -> None:
        errors = validate_rule(self.invalid, self.vocabs)
        self.assertEqual([e.path for e in errors if e.code == "search_language"], [
            "response.procedure.searches[0].language",
            "response.procedure.searches[1].language",
            "response.procedure.searches[2].language",
            "response.procedure.searches[3].language",
        ])
        self.assertEqual(self.invalid["metadata"]["schema"], "rule::1.0")


class ObjectiveSignalBindingTests(unittest.TestCase):
    """objective::1.1 signal bindings (RFC 0011)."""

    vocabs = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(VOCAB_DIR)
        cls.owner = load_yaml(FIXTURES / "valid" / "objective-1.0.yaml")
        cls.consumer = load_yaml(FIXTURES / "cross-object" / "objective-reuses-signal.yaml")

    def test_consumer_binds_the_owner_fixture_signal(self) -> None:
        self.assertEqual(self.consumer["metadata"]["schema"], "objective::1.1")
        owner_uuids = {signal["uuid"] for signal in self.owner["objective"]["signals"]}
        bound = [signal["reuse"] for signal in self.consumer["objective"]["signals"] if "reuse" in signal]
        self.assertEqual(len(bound), 1)
        self.assertIn(bound[0], owner_uuids)
        self.assertEqual(validate_objective(self.consumer, self.vocabs), [])

    def test_binding_with_definition_field_is_mixed(self) -> None:
        doc = copy.deepcopy(self.consumer)
        doc["objective"]["signals"][0]["severity"] = "High"
        self.assertIn("signal_entry_mixed", _codes(validate_objective(doc, self.vocabs)))

    def test_binding_on_1_0_is_rejected(self) -> None:
        doc = copy.deepcopy(self.consumer)
        doc["metadata"]["schema"] = "objective::1.0"
        self.assertIn("binding_requires_1_1", _codes(validate_objective(doc, self.vocabs)))

    def test_binding_value_must_be_uuid_v4(self) -> None:
        doc = copy.deepcopy(self.consumer)
        doc["objective"]["signals"][0]["reuse"] = "00000000-0000-1000-8099-000000000001"
        self.assertIn("invalid_uuid", _codes(validate_objective(doc, self.vocabs)))

    def test_reviewed_on_objective_1_1_is_rejected(self) -> None:
        doc = copy.deepcopy(self.consumer)
        doc["metadata"]["reviewed"] = "2026-09-01"
        self.assertIn("reviewed_not_in_schema", _codes(validate_objective(doc, self.vocabs)))

    def test_definition_only_1_1_passes(self) -> None:
        doc = load_yaml(FIXTURES / "valid" / "objective-1.1.yaml")
        self.assertEqual(validate_objective(doc, self.vocabs), [])


class ElasticBlockTests(unittest.TestCase):
    """The platform::elastic::1.0 codes the fixture checker applies."""

    vocabs = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(VOCAB_DIR)

    def test_invalid_fixture_reports_exactly_its_three_codes(self) -> None:
        issues = validate_fixture_file(FIXTURES / "invalid" / "rule-elastic-esql-index.yaml", self.vocabs)
        self.assertEqual(_codes(issues), {"esql_source", "language", "suppression_shape"})

    def test_valid_elastic_fixtures_pass(self) -> None:
        for path in (FIXTURES / "valid" / "rule-elastic-1.0.yaml", FIXTURES / "platforms" / "elastic.yaml"):
            with self.subTest(path=path.name):
                self.assertEqual(validate_fixture_file(path, self.vocabs), [])

    def test_each_code_alone(self) -> None:
        probes = {
            "language": {"type": "eql", "query": "x", "language": "kuery"},
            "esql_source": {"type": "machine_learning", "data_view_id": "d"},
            "suppression_shape": {"type": "query", "query": "x", "suppression": {"group_by": ["a", "a"]}},
        }
        for code, block in probes.items():
            with self.subTest(code=code):
                self.assertEqual(_codes(validate_elastic_block(block)), {code})

    def test_suppression_shapes(self) -> None:
        ok = [
            {"type": "threshold", "suppression": {"duration": "1h"}},
            {"type": "query", "suppression": {"group_by": ["a", "b", "c"]}},
        ]
        bad = [
            {"type": "threshold", "suppression": {"duration": "1h", "group_by": ["a"]}},
            {"type": "threshold", "suppression": {"group_by": []}},
            {"type": "query", "suppression": {"duration": "1h"}},
            {"type": "query", "suppression": {"group_by": ["a", "b", "c", "d"]}},
            {"type": "query", "suppression": {"group_by": [""]}},
            {"type": "query", "suppression": "1h"},
        ]
        for block in ok:
            with self.subTest(block=block):
                self.assertEqual(validate_elastic_block(block), [])
        for block in bad:
            with self.subTest(block=block):
                self.assertEqual(_codes(validate_elastic_block(block)), {"suppression_shape"})

    def test_other_codes_are_left_to_opentide(self) -> None:
        block = {"type": "query", "query": "x", "index": "logs-*", "data_view_id": "d"}
        self.assertEqual(validate_elastic_block(block), [])

    def test_rule_without_elastic_block_is_unaffected(self) -> None:
        doc = load_yaml(FIXTURES / "valid" / "rule-1.0.yaml")
        self.assertEqual(validate_rule(doc, self.vocabs), [])


class InvalidFixtureRegistryTests(unittest.TestCase):
    vocabs = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(VOCAB_DIR)

    def test_every_invalid_yaml_has_an_expected_code(self) -> None:
        names = {path.name for path in (FIXTURES / "invalid").glob("*.yaml")}
        self.assertEqual(names, set(EXPECTED_INVALID_CODES))

    def test_invalid_fixtures_fail_with_expected_code(self) -> None:
        for name, expected in EXPECTED_INVALID_CODES.items():
            with self.subTest(name=name):
                issues = validate_fixture_file(FIXTURES / "invalid" / name, self.vocabs)
                self.assertTrue(issues, msg=f"{name} passed")
                self.assertIn(expected, _codes(issues), msg=[item.format() for item in issues])

    def test_valid_and_cross_object_fixtures_pass_structural_checks(self) -> None:
        for directory in (FIXTURES / "valid", FIXTURES / "cross-object"):
            for path in directory.glob("*.yaml"):
                with self.subTest(path=str(path.relative_to(ROOT))):
                    issues = validate_fixture_file(path, self.vocabs)
                    self.assertEqual(issues, [], msg=[item.format() for item in issues])

    def test_invalid_threat_yaml_covers_list_and_actor_encodings(self) -> None:
        required = {
            "threat-impact-as-string.yaml",
            "threat-impact-semicolon.yaml",
            "threat-leverage-semicolon.yaml",
            "threat-leverage-semicolon-list-item.yaml",
            "threat-impact-empty.yaml",
            "threat-leverage-empty.yaml",
            "threat-leverage-high.yaml",
            "threat-actors-string-list.yaml",
            "threat-actors-not-list.yaml",
            "threat-actor-missing-name.yaml",
            "threat-actor-unscoped.yaml",
            "threat-actor-wrong-stage.yaml",
        }
        present = {path.name for path in (FIXTURES / "invalid").glob("threat-*.yaml")}
        self.assertTrue(required.issubset(present), msg=sorted(required - present))


class ValidateScriptTests(unittest.TestCase):
    def test_repo_validate_script_passes(self) -> None:
        import validate as validate_script

        self.assertEqual(validate_script.main(), 0)


if __name__ == "__main__":
    unittest.main()
