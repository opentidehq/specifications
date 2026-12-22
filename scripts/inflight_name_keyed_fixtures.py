#!/usr/bin/env python3
"""Conformance checks for sysdig.falco.inflight::1.0 and splunk.macros.inflight::1.0.

Proves the "inflight record" sections of specs/platforms/sysdig-falco-1.0.md and
specs/platforms/splunk-macros-1.0.md against fixtures/inflight/sysdig-falco/ and
fixtures/inflight/splunk-macros/: the JSON Schemas, and the rules they cannot see
(tenant equals the file's stem, entries sorted with one per key, changes sorted by
(platform, number) with one item per change, duplicates and displaced sorted and never an entry's id).
"""

from __future__ import annotations

import json
from pathlib import Path

from deployment_state_fixtures import render

ROOT = Path(__file__).resolve().parents[1]

# Per platform: schema file, fixture directory, entry key, name of the valid fixture.
PLATFORMS = {
    "sysdig-falco": {
        "schema": ROOT / "schemas" / "sysdig.falco.inflight.1.0.schema.json",
        "dir": ROOT / "fixtures" / "inflight" / "sysdig-falco",
        "key": ("kind", "name", "append"),
        "valid": "sysdig-eu3.json",
    },
    "splunk-macros": {
        "schema": ROOT / "schemas" / "splunk.macros.inflight.1.0.schema.json",
        "dir": ROOT / "fixtures" / "inflight" / "splunk-macros",
        "key": ("app", "name", "arity"),
        "valid": "splunk-prod.json",
    },
}

# Invalid fixture -> (filename it is checked under, expected code).
_SYSDIG = "sysdig-eu3.json"
_SPLUNK = "splunk-prod.json"
EXPECTED_INVALID = {
    "sysdig-falco": {
        "bad-schema.json": (_SYSDIG, "deployment_state_shape"),
        "tenant-mismatch.json": ("sysdig-us2.json", "deployment_state_shape"),
        "change-with-version.json": (_SYSDIG, "deployment_state_shape"),
        "unsorted-changes.json": (_SYSDIG, "deployment_state_shape"),
        "duplicate-change.json": (_SYSDIG, "deployment_state_shape"),
        "bad-change-platform.json": (_SYSDIG, "deployment_state_shape"),
        "unsorted-entries.json": (_SYSDIG, "deployment_state_shape"),
        "duplicate-key.json": (_SYSDIG, "deployment_state_shape"),
        "entry-missing-id.json": (_SYSDIG, "deployment_state_shape"),
        "entry-without-changes.json": (_SYSDIG, "deployment_state_shape"),
        "entry-empty-changes.json": (_SYSDIG, "deployment_state_shape"),
        "merged-false.json": (_SYSDIG, "deployment_state_shape"),
        "duplicate-id-in-entries.json": (_SYSDIG, "deployment_state_shape"),
        "unsorted-duplicates.json": (_SYSDIG, "deployment_state_shape"),
        "empty-displaced.json": (_SYSDIG, "deployment_state_shape"),
    },
    "splunk-macros": {
        "bad-schema.json": (_SPLUNK, "deployment_state_shape"),
        "tenant-mismatch.json": ("splunk-es.json", "deployment_state_shape"),
        "change-with-version.json": (_SPLUNK, "deployment_state_shape"),
        "unsorted-changes.json": (_SPLUNK, "deployment_state_shape"),
        "duplicate-change.json": (_SPLUNK, "deployment_state_shape"),
        "bad-change-platform.json": (_SPLUNK, "deployment_state_shape"),
        "unsorted-entries.json": (_SPLUNK, "deployment_state_shape"),
        "duplicate-key.json": (_SPLUNK, "deployment_state_shape"),
        "entry-without-changes.json": (_SPLUNK, "deployment_state_shape"),
        "entry-empty-changes.json": (_SPLUNK, "deployment_state_shape"),
        "merged-false.json": (_SPLUNK, "deployment_state_shape"),
        "duplicates-key.json": (_SPLUNK, "deployment_state_shape"),
    },
}


def _schema(platform: str) -> dict:
    return json.loads(PLATFORMS[platform]["schema"].read_text(encoding="utf-8"))


def _sort_key(platform: str, entry: dict) -> tuple:
    kind = PLATFORMS[platform]["key"]
    # Sysdig sorts append false first; booleans and integers order naturally.
    return tuple(entry.get(k) for k in kind)


def _entries_ok(platform: str, entries: object) -> bool:
    """Entries sorted by key, one per key, each with sorted distinct changes."""
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return True  # the schema reports it
    try:
        keys = [_sort_key(platform, e) for e in entries]
        if keys != sorted(set(keys)):
            return False
    except TypeError:
        return True
    for entry in entries:
        changes = entry.get("changes")
        if not isinstance(changes, list) or not all(isinstance(c, dict) for c in changes):
            continue
        pairs = [(c.get("platform"), c.get("number")) for c in changes]
        if any(not isinstance(p, str) or not isinstance(n, int) for p, n in pairs):
            continue
        if pairs != sorted(set(pairs)):
            return False
    return True


def _id_list_ok(doc: dict, member: str) -> bool:
    """Sysdig only: *member* (duplicates or displaced) sorted by (kind, name, append, id), distinct, and not an entry's id."""
    items = doc.get(member)
    if not isinstance(items, list) or not all(isinstance(d, dict) for d in items):
        return True
    try:
        keys = [(d.get("kind"), d.get("name"), d.get("append"), d.get("id")) for d in items]
        if keys != sorted(set(keys)):
            return False
    except TypeError:
        return True
    held = {(e.get("kind"), e.get("name"), e.get("append"), e.get("id")) for e in doc.get("entries", []) if isinstance(e, dict)}
    return not held & set(keys)


def _duplicates_ok(doc: dict) -> bool:
    """Sysdig only: both `duplicates` and `displaced` hold sorted, distinct ids that no entry binds."""
    return _id_list_ok(doc, "duplicates") and _id_list_ok(doc, "displaced")


def record_codes(platform: str, filename: str, text: str, schema: dict | None = None) -> list[str]:
    """Reader-side diagnostic codes for one name-keyed inflight record stored as *filename*."""
    import jsonschema

    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return ["deployment_state_shape"]
    if not isinstance(doc, dict):
        return ["deployment_state_shape"]
    stem = filename[: -len(".json")] if filename.endswith(".json") else filename
    shape = any(True for _ in jsonschema.Draft202012Validator(schema or _schema(platform)).iter_errors(doc))
    if doc.get("tenant") != stem:
        shape = True
    if not _entries_ok(platform, doc.get("entries")):
        shape = True
    if platform == "sysdig-falco" and not _duplicates_ok(doc):
        shape = True
    if platform == "splunk-macros" and "duplicates" in doc:
        shape = True  # a macro has no vendor id, so no duplicates list
    return ["deployment_state_shape"] if shape else []


def writer_problems(text: str) -> list[str]:
    """Ways *text* differs from what a writer emits."""
    doc = json.loads(text)
    problems: list[str] = []
    if render(doc) != text:
        problems.append("not in canonical form (sorted keys, two-space indent, one trailing newline)")
    if not doc.get("entries") and not doc.get("duplicates") and not doc.get("displaced"):
        problems.append("a record with no entry, no duplicate and no displaced id must be deleted, not written")
    return problems


def check_inflight_name_keyed_fixtures() -> list[str]:
    problems: list[str] = []
    for platform, config in PLATFORMS.items():
        root: Path = config["dir"]
        if not config["schema"].is_file():
            problems.append(f"missing {config['schema'].relative_to(ROOT)}")
            continue
        schema = _schema(platform)
        valid = sorted((root / "valid").glob("*.json"))
        if not valid:
            problems.append(f"missing {root.relative_to(ROOT)}/valid/*.json")
        for path in valid:
            text = path.read_text(encoding="utf-8")
            found = record_codes(platform, path.name, text, schema)
            if found:
                problems.append(f"{path.relative_to(ROOT)}: unexpected {sorted(set(found))}")
                continue
            problems.extend(f"{path.relative_to(ROOT)}: {p}" for p in writer_problems(text))
        seen: set[str] = set()
        for path in sorted((root / "invalid").glob("*.json")):
            seen.add(path.name)
            expectation = EXPECTED_INVALID[platform].get(path.name)
            if expectation is None:
                problems.append(f"{platform}/{path.name}: no expected error code")
                continue
            filename, expected = expectation
            found = record_codes(platform, filename, path.read_text(encoding="utf-8"), schema)
            if set(found) != {expected}:
                problems.append(f"{platform}/{path.name}: expected only {expected}, got {sorted(set(found)) or 'none'}")
        for name in sorted(set(EXPECTED_INVALID[platform]) - seen):
            problems.append(f"missing invalid inflight record fixture {platform}/{name}")
    return problems


if __name__ == "__main__":
    found = check_inflight_name_keyed_fixtures()
    for problem in found:
        print(problem)
    raise SystemExit(1 if found else 0)
