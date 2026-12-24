#!/usr/bin/env python3
"""Conformance checks for inflight.deployment::1.0, the inflight id record.

Proves the "Inflight id record" section of specs/deployment-state.md against
fixtures/inflight/deployment/: the JSON Schema, and the rules it cannot see
(filename and object_uuid, the same platform and tenant keys in `platforms`
and `changes`, one sorted entry per change).
"""

from __future__ import annotations

import json
from pathlib import Path

from deployment_state_fixtures import canonical_uuid, render

ROOT = Path(__file__).resolve().parents[1]
RECORDS = ROOT / "fixtures" / "inflight" / "deployment"
SCHEMA = ROOT / "schemas" / "inflight.deployment.1.0.schema.json"

STATE_PLATFORMS = ("bitdefender", "crowdstrike", "datadog", "exabeam", "google_secops", "graylog", "sentinel_one", "sysdig")
DERIVED_PLATFORMS = ("carbon_black_cloud", "elastic", "harfanglab", "microsoft_defender", "sentinel", "splunk")
RECORD_PLATFORMS = tuple(sorted(STATE_PLATFORMS + DERIVED_PLATFORMS))

_VALID_NAME = "00000000-0000-4000-8003-000000000041.json"
_DERIVED_NAME = "00000000-0000-4000-8003-000000000044.json"
# Invalid record fixture -> (filename it is checked under, expected code).
EXPECTED_INVALID_RECORDS = {
    "bad-schema.json": (_VALID_NAME, "deployment_state_shape"),
    "uuid-mismatch.json": ("00000000-0000-4000-8003-000000000042.json", "deployment_state_uuid_mismatch"),
    "unsupported-platform.json": (_VALID_NAME, "deployment_state_platform"),
    "sentinel-one-bad-id.json": (_VALID_NAME, "deployment_state_shape"),
    "binding-without-change.json": (_VALID_NAME, "deployment_state_shape"),
    "change-without-binding.json": (_VALID_NAME, "deployment_state_shape"),
    "empty-duplicates.json": (_VALID_NAME, "deployment_state_shape"),
    "unsorted-duplicates.json": (_VALID_NAME, "deployment_state_shape"),
    "duplicate-change.json": (_VALID_NAME, "deployment_state_shape"),
    "unsorted-changes.json": (_VALID_NAME, "deployment_state_shape"),
    "change-bad-platform.json": (_VALID_NAME, "deployment_state_shape"),
    "derived-blank-address.json": (_VALID_NAME, "deployment_state_shape"),
    "empty-changes.json": (_VALID_NAME, "deployment_state_shape"),
    "merged-false.json": (_VALID_NAME, "deployment_state_shape"),
    "empty-displaced.json": (_VALID_NAME, "deployment_state_shape"),
    "unsorted-displaced.json": (_VALID_NAME, "deployment_state_shape"),
    "all-empty.json": (_VALID_NAME, "deployment_state_shape"),
    "derived-duplicates-unsorted.json": (_DERIVED_NAME, "deployment_state_shape"),
    "derived-duplicates-bound.json": (_DERIVED_NAME, "deployment_state_shape"),
    "derived-displaced.json": (_DERIVED_NAME, "deployment_state_shape"),
    "empty-joined.json": (_VALID_NAME, "deployment_state_shape"),
    "joined-no-policy.json": (_VALID_NAME, "deployment_state_shape"),
    "joined-other-platform.json": (_VALID_NAME, "deployment_state_shape"),
    "unsorted-joined.json": (_VALID_NAME, "deployment_state_shape"),
}


def _schema() -> dict:
    return json.loads(SCHEMA.read_text(encoding="utf-8"))


def _keys(section: object) -> set[tuple[str, str]] | None:
    if not isinstance(section, dict):
        return None
    pairs: set[tuple[str, str]] = set()
    for platform, tenants in section.items():
        if not isinstance(tenants, dict):
            return None
        pairs.update((platform, tenant) for tenant in tenants)
    return pairs


def _changes_in_order(changes: object) -> bool:
    """Every change list is sorted by (platform, number) with one entry per change."""
    if not isinstance(changes, dict):
        return True  # the schema reports it
    for tenants in changes.values():
        if not isinstance(tenants, dict):
            continue
        for entries in tenants.values():
            if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
                continue
            keys = [(e.get("platform"), e.get("number")) for e in entries]
            if any(not isinstance(p, str) or not isinstance(n, int) for p, n in keys):
                continue
            if keys != sorted(set(keys)):
                return False
    return True


def _duplicates_in_order(duplicates: object) -> bool:
    """Every duplicates list is sorted by id with no id twice."""
    if not isinstance(duplicates, dict):
        return True  # absent, or the schema reports it
    for tenants in duplicates.values():
        if not isinstance(tenants, dict):
            continue
        for entries in tenants.values():
            if not isinstance(entries, list):
                continue
            ids = [e.get("id") if isinstance(e, dict) else e for e in entries]
            if not all(isinstance(i, str) for i in ids):
                continue
            if ids != sorted(set(ids)):
                return False
    return True


def _derived_duplicates_not_bound(doc: dict) -> bool:
    """1.25: a derived platform's duplicates never list the address the record binds on that tenant."""
    duplicates, platforms = doc.get("duplicates"), doc.get("platforms")
    if not isinstance(duplicates, dict) or not isinstance(platforms, dict):
        return True
    for platform in DERIVED_PLATFORMS:
        held, bound = duplicates.get(platform), platforms.get(platform)
        if not isinstance(held, dict) or not isinstance(bound, dict):
            continue
        for tenant, addresses in held.items():
            if isinstance(addresses, list) and bound.get(tenant) in addresses:
                return False
    return True


def record_codes(filename: str, text: str, schema: dict | None = None) -> list[str]:
    """Reader-side diagnostic codes for one inflight id record stored as *filename*."""
    import jsonschema

    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return ["deployment_state_shape"]
    if not isinstance(doc, dict):
        return ["deployment_state_shape"]

    codes: list[str] = []
    stem = filename[: -len(".json")] if filename.endswith(".json") else filename
    object_uuid = doc.get("object_uuid")
    canonical = canonical_uuid(object_uuid)
    probe = dict(doc)
    if canonical is not None:
        if object_uuid != canonical or stem != canonical:
            codes.append("deployment_state_uuid_mismatch")
        probe["object_uuid"] = canonical

    for section in ("platforms", "changes", "displaced", "duplicates", "joined"):
        value = doc.get(section)
        if isinstance(value, dict):
            unsupported = [key for key in value if key not in RECORD_PLATFORMS]
            if unsupported:
                if "deployment_state_platform" not in codes:
                    codes.append("deployment_state_platform")
                probe[section] = {k: v for k, v in value.items() if k in RECORD_PLATFORMS}

    shape = any(True for _ in jsonschema.Draft202012Validator(schema or _schema()).iter_errors(probe))
    bindings, holders = _keys(probe.get("platforms")), _keys(probe.get("changes"))
    if bindings is not None and holders is not None and bindings != holders:
        shape = True
    if not _changes_in_order(probe.get("changes")):
        shape = True
    if not all(_duplicates_in_order(probe.get(name)) for name in ("displaced", "duplicates", "joined")):
        shape = True
    if not _derived_duplicates_not_bound(probe):
        shape = True
    if shape:
        codes.append("deployment_state_shape")
    return codes


def writer_problems(text: str) -> list[str]:
    """Ways *text* differs from what a writer emits."""
    doc = json.loads(text)
    problems: list[str] = []
    if render(doc) != text:
        problems.append("not in canonical form (sorted keys, two-space indent, one trailing newline)")
    if not (doc.get("platforms") or doc.get("displaced") or doc.get("duplicates") or doc.get("joined")):
        problems.append("a record with no binding, displaced, duplicate or joined entry must be deleted, not written")
    elif any(not tenants for tenants in (doc.get("platforms") or {}).values()):
        problems.append("an empty platform map must be removed")
    return problems


def check_inflight_deployment_fixtures() -> list[str]:
    problems: list[str] = []
    if not SCHEMA.is_file():
        return [f"missing {SCHEMA.relative_to(ROOT)}"]
    schema = _schema()

    valid = sorted((RECORDS / "valid").glob("*.json"))
    if not valid:
        problems.append("missing fixtures/inflight/deployment/valid/*.json")
    for path in valid:
        text = path.read_text(encoding="utf-8")
        found = record_codes(path.name, text, schema)
        if found:
            problems.append(f"{path.relative_to(ROOT)}: unexpected {sorted(set(found))}")
            continue
        problems.extend(f"{path.relative_to(ROOT)}: {p}" for p in writer_problems(text))
        if path.name == _VALID_NAME and tuple(sorted(json.loads(text)["platforms"])) != RECORD_PLATFORMS:
            problems.append(f"{path.relative_to(ROOT)}: must bind every platform the record takes")

    seen: set[str] = set()
    for path in sorted((RECORDS / "invalid").glob("*.json")):
        seen.add(path.name)
        expectation = EXPECTED_INVALID_RECORDS.get(path.name)
        if expectation is None:
            problems.append(f"{path.name}: no expected error code")
            continue
        filename, expected = expectation
        found = record_codes(filename, path.read_text(encoding="utf-8"), schema)
        if set(found) != {expected}:
            problems.append(f"{path.name}: expected only {expected}, got {sorted(set(found)) or 'none'}")
    for name in sorted(set(EXPECTED_INVALID_RECORDS) - seen):
        problems.append(f"missing invalid inflight id record fixture {name}")
    return problems


if __name__ == "__main__":
    found = check_inflight_deployment_fixtures()
    for problem in found:
        print(problem)
    raise SystemExit(1 if found else 0)
