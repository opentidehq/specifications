#!/usr/bin/env python3
"""Validate specifications repo: vocabulary TOML files and fixture layout."""

from __future__ import annotations

import json
import re
import sys
import tomllib
from datetime import date
from pathlib import Path

from object_fixtures import (
    EXPECTED_INVALID_CODES,
    load_vocabularies,
    validate_fixture_file,
)
from deployment_state_fixtures import check_deployment_fixtures
from exclusion_fixtures import check_exclusion_fixtures
from platform_config_keys import check_platform_config_keys
from sharing_fixtures import check_sharing_fixtures
from visibility_fixtures import check_visibility_fixtures
from vocabulary_format import (
    CATALOG,
    check_catalog,
    check_vocabulary_file,
    check_vocabulary_fixtures,
    fields_in,
    past_sunset,
)
from vocabulary_index import check_index

ROOT = Path(__file__).resolve().parents[1]
VOCAB_DIR = ROOT / "vocabularies"
VOCAB_SCHEMA = ROOT / "schemas" / "vocabulary.schema.json"
INFLIGHT_SHARD_SCHEMA = ROOT / "schemas" / "inflight.shard.1.0.schema.json"
PINS_DIR = ROOT / "schemas" / "pins"
FIXTURES = ROOT / "fixtures"
VOCAB_SUFFIX = ".vocab.toml"
CONTRACT_PATTERN = re.compile(r"^\d+\.\d+$")


def _load_json_schema() -> dict:
    return json.loads(VOCAB_SCHEMA.read_text(encoding="utf-8"))


def _version_sort_key(version: str) -> tuple[int, ...]:
    if CONTRACT_PATTERN.match(version):
        return tuple(int(part) for part in version.split("."))
    return ()


def _vocab_key_versions(field: str, vocab_dir: Path) -> set[str] | None:
    """Return the revisions where a key of *field* is introduced or removed.

    Returns None if the vocabulary is unreadable. Under RFC 0003 a removal
    opens a new major with no key introduced at it, so a ``removed``
    revision backs a pin just as a ``version`` does.
    """
    path = vocab_dir / f"{field}{VOCAB_SUFFIX}"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    return {
        str(entry[attr])
        for entry in doc.get("keys") or []
        for attr in ("version", "removed")
        if entry.get(attr)
    }


def _validate_pins_introduced(
    path: Path,
    doc: dict,
    vocab_dir: Path = VOCAB_DIR,
    cache: dict[str, set[str] | None] | None = None,
) -> list[str]:
    """Every pinned ``field::M.m`` must be a revision some key changes at.

    A key backs a revision when it is introduced there (``version``) or
    removed there (``removed``, which opens a major). A pin at a revision no
    key changes at resolves to the same set as the previous one, so the ingest
    that should back it is missing (opentide#568: ``att&ck::1.1`` was pinned
    while every canonical key was at ``1.0``).
    """
    errors: list[str] = []
    versions = cache if cache is not None else {}
    for section, pins in doc.items():
        if section == "extends" or not isinstance(pins, dict):
            continue
        for field_path, contract in pins.items():
            if field_path == "extends" or not isinstance(contract, str) or "::" not in contract:
                continue
            field, revision = contract.split("::", 1)
            if field not in versions:
                versions[field] = _vocab_key_versions(field, vocab_dir)
            known = versions[field]
            if known is None:
                errors.append(
                    f"{path}: [{section}] {field_path!r} pins {contract!r} but "
                    f"vocabularies/{field}{VOCAB_SUFFIX} is missing or unreadable"
                )
            elif revision not in known:
                listed = ", ".join(sorted(known, key=_version_sort_key)) or "none"
                errors.append(
                    f"{path}: [{section}] {field_path!r} pins {contract!r} but no "
                    f"{field} key is introduced or removed at {revision} "
                    f"(key revisions: {listed})"
                )
    return errors


def _validate_pin_files() -> list[str]:
    errors: list[str] = []
    key_versions: dict[str, set[str] | None] = {}
    required = ["threat.toml", "objective.toml", "rule.toml"]
    for name in required:
        path = PINS_DIR / name
        if not path.is_file():
            errors.append(f"missing required pin file: {path.relative_to(ROOT)}")
            continue
        try:
            doc = tomllib.loads(path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{path}: TOML parse error: {exc}")
            continue

        if not doc:
            errors.append(f"{path}: pin file is empty")
            continue

        for section, pins in doc.items():
            if not isinstance(pins, dict):
                errors.append(f"{path}: section {section!r} must be a table of field pins")
                continue
            if section == "extends":
                continue
            for field_path, contract in pins.items():
                if field_path == "extends":
                    continue
                if not isinstance(contract, str) or "::" not in contract:
                    errors.append(
                        f"{path}: [{section}] {field_path!r} must be a versioned contract (field::M.m)"
                    )
                    continue
                revision = contract.split("::", 1)[1]
                if not CONTRACT_PATTERN.match(revision):
                    errors.append(
                        f"{path}: [{section}] {field_path!r} contract revision invalid: {contract!r}"
                    )
        errors.extend(_validate_pins_introduced(path, doc, cache=key_versions))
        if path.name == "threat.toml":
            errors.extend(_validate_threat_pins(path, doc))
        elif path.name == "objective.toml":
            errors.extend(_validate_objective_pins(path, doc))
        elif path.name == "rule.toml":
            errors.extend(_validate_rule_pins(path, doc))

    return errors


def _check_fixtures() -> list[str]:
    errors: list[str] = []
    required = [
        FIXTURES / "valid" / "rule-1.0.yaml",
        FIXTURES / "valid" / "rule-1.1.yaml",
        FIXTURES / "valid" / "rule-1.1-unreviewed.yaml",
        FIXTURES / "valid" / "rule-2.0.yaml",
        FIXTURES / "valid" / "rule-2.0-minimal.yaml",
        FIXTURES / "valid" / "rule-2.0-draft.yaml",
        FIXTURES / "valid" / "rule-2.0-searches.yaml",
        FIXTURES / "valid" / "rule-2.0-payload-severity.yaml",
        FIXTURES / "cross-object" / "rule-2.0-requirements" / "expected.json",
        FIXTURES / "migration" / "rule-2.0" / "expected.json",
        FIXTURES / "rendering" / "rule-2.0.analysis.md",
        FIXTURES / "invalid" / "rule-reviewed-bad-date.yaml",
        FIXTURES / "invalid" / "rule-1.0-reviewed.yaml",
        FIXTURES / "valid" / "rule-elastic-1.0.yaml",
        FIXTURES / "invalid" / "rule-elastic-esql-index.yaml",
        FIXTURES / "valid" / "rule-sysdig-1.0.yaml",
        FIXTURES / "valid" / "rule-sysdig-tuning-1.0.yaml",
        FIXTURES / "invalid" / "rule-sysdig-tuning-output.yaml",
        FIXTURES / "valid" / "rule-sysdig-complete-1.1.yaml",
        FIXTURES / "valid" / "rule-sysdig-minimal-1.1.yaml",
        FIXTURES / "invalid" / "rule-sysdig-policy-name.yaml",
        FIXTURES / "invalid" / "rule-sysdig-policy-id.yaml",
        FIXTURES / "invalid" / "rule-sysdig-policies-empty.yaml",
        FIXTURES / "invalid" / "rule-sysdig-source-unknown.yaml",
        FIXTURES / "invalid" / "rule-sysdig-source-observation.yaml",
        FIXTURES / "platforms" / "sysdig" / "sysdig-falco-list.create.api.json",
        FIXTURES / "platforms" / "sysdig" / "sysdig-falco-list.update.api.json",
        FIXTURES / "platforms" / "sysdig" / "sysdig-falco-macro-append.create.api.json",
        FIXTURES / "platforms" / "sysdig-falco" / "valid" / "sysdig-falco.toml",
        FIXTURES / "platforms" / "sysdig-falco" / "valid" / "sysdig-falco-minimal.toml",
        FIXTURES / "platforms" / "sysdig-falco" / "valid" / "sysdig-falco-split.toml",
        FIXTURES / "platforms" / "sysdig-falco" / "valid" / "sysdig-falco-append-snapshot-base.toml",
        FIXTURES / "platforms" / "splunk" / "splunk-macro-global.create.api.json",
        FIXTURES / "platforms" / "splunk" / "splunk-macro-global.acl.api.json",
        FIXTURES / "platforms" / "splunk" / "splunk-macro-args.create.api.json",
        FIXTURES / "platforms" / "splunk" / "splunk-macro-args.update.api.json",
        FIXTURES / "platforms" / "splunk" / "splunk-macro-global.delete.api.json",
        FIXTURES / "platforms" / "splunk-macros" / "valid" / "splunk-macros.toml",
        FIXTURES / "platforms" / "splunk-macros" / "valid" / "splunk-macros-minimal.toml",
        FIXTURES / "platforms" / "splunk-macros" / "valid" / "splunk-macros-overload.toml",
        FIXTURES / "valid" / "rule-1.1-search-language.yaml",
        FIXTURES / "valid" / "rule-1.0-search-language.yaml",
        FIXTURES / "invalid" / "rule-search-language.yaml",
        FIXTURES / "valid" / "threat-1.0.yaml",
        FIXTURES / "valid" / "threat-1.1.yaml",
        FIXTURES / "valid" / "threat-chaining-bare.yaml",
        FIXTURES / "valid" / "threat-chaining-preceeds-1.0.yaml",
        FIXTURES / "invalid" / "threat-chaining-preceeds-1.1.yaml",
        FIXTURES / "invalid" / "threat-chaining-wrong-stage.yaml",
        FIXTURES / "valid" / "objective-1.0.yaml",
        FIXTURES / "valid" / "objective-1.1.yaml",
        FIXTURES / "valid" / "objective-2.0.yaml",
        FIXTURES / "migration" / "objective-2.0" / "expected.json",
        FIXTURES / "invalid" / "objective-2.0-no-requirements.yaml",
        FIXTURES / "invalid" / "objective-2.0-legacy-keys.yaml",
        FIXTURES / "invalid" / "objective-2.0-requirement-entry-mixed.yaml",
        FIXTURES / "cross-object" / "objective-reuses-signal.yaml",
        FIXTURES / "invalid" / "objective-signal-entry-mixed.yaml",
        FIXTURES / "invalid" / "objective-signal-bad-uuid.yaml",
        FIXTURES / "invalid" / "objective-1.0-signal-binding.yaml",
        FIXTURES / "invalid" / "rule-missing-metadata.yaml",
        FIXTURES / "invalid" / "threat-missing-body.yaml",
        FIXTURES / "invalid" / "threat-impact-as-string.yaml",
        FIXTURES / "invalid" / "threat-leverage-semicolon.yaml",
        FIXTURES / "invalid" / "threat-leverage-semicolon-list-item.yaml",
        FIXTURES / "invalid" / "threat-impact-empty.yaml",
        FIXTURES / "invalid" / "threat-leverage-empty.yaml",
        FIXTURES / "invalid" / "threat-impact-semicolon.yaml",
        FIXTURES / "invalid" / "threat-leverage-high.yaml",
        FIXTURES / "invalid" / "threat-actors-string-list.yaml",
        FIXTURES / "invalid" / "threat-actors-not-list.yaml",
        FIXTURES / "invalid" / "threat-actor-missing-name.yaml",
        FIXTURES / "invalid" / "threat-actor-unscoped.yaml",
        FIXTURES / "invalid" / "threat-actor-wrong-stage.yaml",
        FIXTURES / "invalid" / "threat-surface-unscoped.yaml",
        FIXTURES / "cross-object" / "rule-references-objective.yaml",
        FIXTURES / "cross-object" / "rule-references-signal.yaml",
        FIXTURES / "inflight" / "example-shard.json",
        FIXTURES / "deployment" / "valid" / "00000000-0000-4000-8003-000000000010.json",
        FIXTURES / "platforms" / "sentinel.yaml",
        FIXTURES / "invalid" / "rule-sentinel-entity-mappings.yaml",
        FIXTURES / "invalid" / "rule-sentinel-entity-identifiers.yaml",
        FIXTURES / "invalid" / "rule-sentinel-custom-details-limit.yaml",
        FIXTURES / "platforms" / "microsoft-defender.yaml",
        FIXTURES / "platforms" / "microsoft-defender-complete.yaml",
        FIXTURES / "platforms" / "microsoft-defender-minimal.yaml",
        FIXTURES / "platforms" / "microsoft-defender" / "rule-microsoft-defender.create.api.json",
        FIXTURES / "platforms" / "microsoft-defender" / "rule-microsoft-defender.update.api.json",
        FIXTURES / "platforms" / "microsoft-defender" / "rule-microsoft-defender.disable.api.json",
        FIXTURES / "platforms" / "microsoft-defender" / "rule-microsoft-defender-complete.create.api.json",
        FIXTURES / "platforms" / "microsoft-defender" / "rule-microsoft-defender-minimal.update.api.json",
        FIXTURES / "platforms" / "microsoft-defender" / "graph-beta-properties.json",
        FIXTURES / "invalid" / "rule-microsoft-defender-lookback-nrt.yaml",
        FIXTURES / "invalid" / "rule-microsoft-defender-entity-field.yaml",
        FIXTURES / "invalid" / "rule-microsoft-defender-action-target.yaml",
        FIXTURES / "invalid" / "rule-microsoft-defender-unknown-key.yaml",
        FIXTURES / "invalid" / "rule-microsoft-defender-entity-identifiers.yaml",
        FIXTURES / "invalid" / "rule-microsoft-defender-custom-details-limit.yaml",
        FIXTURES / "invalid" / "rule-microsoft-defender-placeholder-limit.yaml",
        FIXTURES / "invalid" / "rule-microsoft-defender-lookback-max.yaml",
        FIXTURES / "platforms" / "splunk.yaml",
        FIXTURES / "platforms" / "splunk-2.0-complete.yaml",
        FIXTURES / "platforms" / "splunk-2.0-minimal.yaml",
        FIXTURES / "platforms" / "splunk-2.0" / "catalog.json",
        FIXTURES / "platforms" / "splunk-2.0" / "tenant.toml",
        FIXTURES / "platforms" / "splunk-2.0" / "rule-splunk-2.0-complete.create.api.json",
        FIXTURES / "platforms" / "splunk-2.0" / "rule-splunk-2.0-complete.update.api.json",
        FIXTURES / "platforms" / "splunk-2.0" / "rule-splunk-2.0-complete.disable.api.json",
        FIXTURES / "platforms" / "splunk-2.0" / "rule-splunk-2.0-complete.delete.api.json",
        FIXTURES / "platforms" / "splunk-2.0" / "rule-splunk-2.0-minimal.create.api.json",
        FIXTURES / "platforms" / "splunk-2.0" / "rule-splunk-2.0-minimal.update.api.json",
        FIXTURES / "platforms" / "sentinel-one.yaml",
        FIXTURES / "platforms" / "crowdstrike.yaml",
        FIXTURES / "platforms" / "harfanglab-sigma.yaml",
        FIXTURES / "platforms" / "harfanglab-yara.yaml",
        FIXTURES / "platforms" / "harfanglab-yara-signature.yaml",
        FIXTURES / "invalid" / "rule-harfanglab-sigma-and-yara.yaml",
        FIXTURES / "invalid" / "rule-harfanglab-yara-both-forms.yaml",
        FIXTURES / "invalid" / "rule-harfanglab-yara-include.yaml",
        FIXTURES / "invalid" / "rule-yara-signature-alias.yaml",
        FIXTURES / "invalid" / "rule-yara-unknown-module.yaml",
        FIXTURES / "platforms" / "carbon-black-cloud.yaml",
        FIXTURES / "platforms" / "elastic.yaml",
        FIXTURES / "platforms" / "sysdig.yaml",
        FIXTURES / "platforms" / "sysdig" / "rule-sysdig-1.0.api.json",
        FIXTURES / "platforms" / "sysdig" / "rule-sysdig-tuning-1.0.api.json",
        FIXTURES / "platforms" / "sysdig" / "tenant.toml",
        FIXTURES / "platforms" / "sysdig" / "policy-103.get.json",
        FIXTURES / "platforms" / "sysdig" / "rule-sysdig-complete-1.1.get.json",
        FIXTURES / "platforms" / "sysdig" / "rule-sysdig-complete-1.1.create.api.json",
        FIXTURES / "platforms" / "sysdig" / "rule-sysdig-complete-1.1.update.api.json",
        FIXTURES / "platforms" / "sysdig" / "rule-sysdig-complete-1.1.join.api.json",
        FIXTURES / "platforms" / "sysdig" / "rule-sysdig-minimal-1.1.create.api.json",
        FIXTURES / "platforms" / "bitdefender.yaml",
        FIXTURES / "platforms" / "bitdefender" / "tenant.toml",
        FIXTURES / "platforms" / "bitdefender" / "rule-bitdefender-detection-1.0.create.api.json",
        FIXTURES / "platforms" / "bitdefender" / "rule-bitdefender-detection-1.0.update.api.json",
        FIXTURES / "platforms" / "bitdefender" / "rule-bitdefender-detection-1.0.disable.api.json",
        FIXTURES / "platforms" / "bitdefender" / "rule-bitdefender-yara-1.0.create.api.json",
        FIXTURES / "valid" / "rule-bitdefender-detection-1.0.yaml",
        FIXTURES / "valid" / "rule-bitdefender-yara-1.0.yaml",
        FIXTURES / "platforms" / "graylog.yaml",
        FIXTURES / "platforms" / "graylog" / "tenant.toml",
        FIXTURES / "valid" / "rule-graylog-aggregation-1.0.yaml",
        FIXTURES / "valid" / "rule-graylog-filter-1.1.yaml",
        FIXTURES / "platforms" / "exabeam.yaml",
        FIXTURES / "platforms" / "exabeam" / "tenant.toml",
        FIXTURES / "platforms" / "exabeam" / "rule-exabeam-threshold-1.0.create.api.json",
        FIXTURES / "platforms" / "exabeam" / "rule-exabeam-threshold-1.0.update.api.json",
        FIXTURES / "platforms" / "exabeam" / "rule-exabeam-threshold-1.0.disable.api.json",
        FIXTURES / "platforms" / "exabeam" / "rule-exabeam-threshold-1.0.validate.api.json",
        FIXTURES / "platforms" / "exabeam" / "rule-exabeam-sequence-1.0.create.api.json",
        FIXTURES / "valid" / "rule-exabeam-threshold-1.0.yaml",
        FIXTURES / "valid" / "rule-exabeam-sequence-1.0.yaml",
        FIXTURES / "platforms" / "datadog.yaml",
        FIXTURES / "platforms" / "datadog" / "tenant.toml",
        FIXTURES / "platforms" / "datadog" / "rule-datadog-threshold-1.0.create.api.json",
        FIXTURES / "platforms" / "datadog" / "rule-datadog-threshold-1.0.update.api.json",
        FIXTURES / "platforms" / "datadog" / "rule-datadog-threshold-1.0.disable.api.json",
        FIXTURES / "platforms" / "datadog" / "rule-datadog-threshold-1.0.validate.api.json",
        FIXTURES / "platforms" / "datadog" / "rule-datadog-threshold-1.0.search.api.json",
        FIXTURES / "platforms" / "datadog" / "rule-datadog-count-distinct-1.0.create.api.json",
        FIXTURES / "platforms" / "datadog" / "rule-datadog-new-value-1.0.create.api.json",
        FIXTURES / "platforms" / "datadog" / "rule-datadog-anomaly-1.0.create.api.json",
        FIXTURES / "platforms" / "datadog" / "rule-datadog-impossible-travel-1.0.create.api.json",
        FIXTURES / "valid" / "rule-datadog-threshold-1.0.yaml",
        FIXTURES / "valid" / "rule-datadog-count-distinct-1.0.yaml",
        FIXTURES / "valid" / "rule-datadog-new-value-1.0.yaml",
        FIXTURES / "valid" / "rule-datadog-anomaly-1.0.yaml",
        FIXTURES / "valid" / "rule-datadog-impossible-travel-1.0.yaml",
    ]
    for path in required:
        if not path.is_file():
            errors.append(f"missing required fixture: {path.relative_to(ROOT)}")
    return errors


def _validate_threat_pins(path: Path, doc: dict) -> list[str]:
    errors: list[str] = []
    if "threat::2.1" in doc:
        errors.append(f"{path}: [threat::2.1] is not a live schema and must not be pinned")
    for section in ("threat::1.0", "threat::1.1"):
        pins = doc.get(section)
        if section == "threat::1.1" and not isinstance(pins, dict):
            errors.append(f"{path}: missing pin section [{section}]")
        if isinstance(pins, dict):
            if "threat.actors" in pins:
                errors.append(
                    f"{path}: [{section}] pin 'threat.actors' is invalid; "
                    "actors are objects — pin 'threat.actors.name'"
                )
            if pins.get("threat.actors.name") != "actors::1.1":
                errors.append(
                    f"{path}: [{section}] must pin threat.actors.name = 'actors::1.1'"
                )
            if pins.get("threat.mitre_attack") != "att&ck::1.2":
                errors.append(f"{path}: [{section}] must pin threat.mitre_attack = 'att&ck::1.2'")
    # RFC 0003: a pin never moves inside a published schema revision. `preceeds` was renamed
    # `precedes` at chaining_relations::2.0, so only threat::1.1 pins it.
    chaining = {
        section: (doc.get(section) or {}).get("threat.chaining")
        for section in ("threat::1.0", "threat::1.1")
        if isinstance(doc.get(section), dict)
    }
    if chaining.get("threat::1.0") not in (None, "chaining_relations::1.0"):
        errors.append(f"{path}: [threat::1.0] must keep threat.chaining = 'chaining_relations::1.0'")
    if "threat::1.1" in chaining and chaining["threat::1.1"] != "chaining_relations::2.0":
        errors.append(f"{path}: [threat::1.1] must pin threat.chaining = 'chaining_relations::2.0'")
    return errors


def _validate_objective_pins(path: Path, doc: dict) -> list[str]:
    errors: list[str] = []
    # objective::2.0 calls the entries requirements, and holds the alert under `signal`.
    for section, entry, alert in (
        ("objective::1.0", "objective.signals", "objective.signals"),
        ("objective::1.1", "objective.signals", "objective.signals"),
        ("objective::2.0", "objective.requirements", "objective.requirements.signal"),
    ):
        pins = doc.get(section)
        if not isinstance(pins, dict):
            errors.append(f"{path}: missing [{section}]")
            continue
        if pins.get(f"{alert}.severity") != "alert_severity::1.0":
            errors.append(
                f"{path}: [{section}] must pin {alert}.severity = 'alert_severity::1.0'"
            )
        if pins.get("objective.mitre_attack") != "att&ck::1.2":
            errors.append(f"{path}: [{section}] must pin objective.mitre_attack = 'att&ck::1.2'")
        if f"{entry}.effort" in pins:
            errors.append(
                f"{path}: [{section}] must not pin {entry}.effort; "
                "effort is an integer score, not a vocabulary term (#42)"
            )
        if f"{entry}.data.logsources" in pins:
            errors.append(
                f"{path}: [{section}] must not pin {entry}.data.logsources; "
                "log sources are visibility names, not ATT&CK datasources"
            )
    return errors


def _validate_rule_pins(path: Path, doc: dict) -> list[str]:
    errors: list[str] = []
    for section in ("rule::1.0", "rule::1.1"):
        pins = doc.get(section)
        if not isinstance(pins, dict):
            errors.append(f"{path}: missing [{section}]")
            continue
        if pins.get("techniques") != "att&ck::1.2":
            errors.append(f"{path}: [{section}] must pin techniques = 'att&ck::1.2'")
    # rule::2.0 holds its content in `rule` (RFC 0012): the 1.x paths do not exist there.
    pins = doc.get("rule::2.0")
    if not isinstance(pins, dict):
        errors.append(f"{path}: missing [rule::2.0]")
        return errors
    if pins.get("rule.mitre_attack") != "att&ck::1.2":
        errors.append(f"{path}: [rule::2.0] must pin rule.mitre_attack = 'att&ck::1.2'")
    for key in pins:
        if not key.startswith(("metadata.", "rule.")):
            errors.append(f"{path}: [rule::2.0] pins {key!r}, which is not a path of a rule::2.0 document")
    return errors


def _validate_object_fixtures() -> list[str]:
    errors: list[str] = []
    try:
        vocabs = load_vocabularies(VOCAB_DIR)
    except Exception as exc:  # noqa: BLE001
        return [f"failed to load vocabularies for fixture checks: {exc}"]

    for directory, must_pass in (
        (FIXTURES / "valid", True),
        (FIXTURES / "cross-object", True),
    ):
        for path in sorted(directory.glob("*.yaml")):
            issues = validate_fixture_file(path, vocabs)
            if must_pass and issues:
                rel = path.relative_to(ROOT)
                for issue in issues:
                    errors.append(issue.format(str(rel)))

    invalid_dir = FIXTURES / "invalid"
    seen: set[str] = set()
    for path in sorted(invalid_dir.glob("*.yaml")):
        seen.add(path.name)
        issues = validate_fixture_file(path, vocabs)
        rel = path.relative_to(ROOT)
        if not issues:
            errors.append(f"{rel}: expected to fail but passed")
            continue
        expected = EXPECTED_INVALID_CODES.get(path.name)
        if expected and not any(issue.code == expected for issue in issues):
            codes = ", ".join(sorted({issue.code for issue in issues}))
            errors.append(
                f"{rel}: expected error code {expected!r}, got {codes or 'none'}"
            )

    missing_expectations = sorted(set(EXPECTED_INVALID_CODES) - seen)
    for name in missing_expectations:
        errors.append(f"missing invalid fixture for expected code: {name}")
    return errors


def _validate_inflight_fixture() -> list[str]:
    errors: list[str] = []
    fixture = FIXTURES / "inflight" / "example-shard.json"
    if not fixture.is_file() or not INFLIGHT_SHARD_SCHEMA.is_file():
        return errors
    try:
        import jsonschema

        doc = json.loads(fixture.read_text(encoding="utf-8"))
        schema = json.loads(INFLIGHT_SHARD_SCHEMA.read_text(encoding="utf-8"))
        jsonschema.validate(doc, schema)
    except ImportError:
        errors.append("jsonschema package required: pip install jsonschema")
    except json.JSONDecodeError as exc:
        errors.append(f"{fixture}: JSON parse error: {exc}")
    except jsonschema.ValidationError as exc:
        errors.append(f"{fixture}: schema validation failed: {exc.message}")
    return errors


def main() -> int:
    errors: list[str] = []

    if not VOCAB_SCHEMA.is_file():
        errors.append(f"missing {VOCAB_SCHEMA.relative_to(ROOT)}")
        print("\n".join(errors), file=sys.stderr)
        return 1

    schema = _load_json_schema()
    vocab_files = sorted(VOCAB_DIR.glob(f"*{VOCAB_SUFFIX}"))
    if not vocab_files:
        errors.append(f"no vocabulary files in {VOCAB_DIR.relative_to(ROOT)}/")

    known_fields = fields_in(VOCAB_DIR)
    for path in vocab_files:
        errors.extend(
            f"{path}: {problem}" for problem in check_vocabulary_file(path, schema, known_fields)
        )

    errors.extend(check_catalog(CATALOG.read_text(encoding="utf-8"), VOCAB_DIR))
    errors.extend(check_index(VOCAB_DIR, PINS_DIR))
    errors.extend(check_vocabulary_fixtures(schema, FIXTURES))
    errors.extend(_validate_pin_files())
    errors.extend(_check_fixtures())
    errors.extend(_validate_object_fixtures())
    errors.extend(_validate_inflight_fixture())
    errors.extend(check_sharing_fixtures())
    errors.extend(check_visibility_fixtures())
    errors.extend(check_deployment_fixtures())
    errors.extend(check_exclusion_fixtures())
    errors.extend(check_platform_config_keys())

    # A date passing is not a defect of the change under test, so it never fails a run.
    for notice in past_sunset(date.today(), VOCAB_DIR):
        print(f"notice: {notice}")

    if errors:
        print("validation failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    pin_count = len(list(PINS_DIR.glob("*.toml"))) if PINS_DIR.is_dir() else 0
    print(
        f"validation OK ({len(vocab_files)} vocabularies, {pin_count} pin files, fixtures present)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
