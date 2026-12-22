#!/usr/bin/env python3
"""Conformance checks for the change-states file read by `--change-states`.

Proves the "Forge answers" section of specs/deployment-state.md against
fixtures/change-states/: the JSON Schema, and the rule it cannot see (a key
written twice, at either level).
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "fixtures" / "change-states"
SCHEMA = ROOT / "schemas" / "change-states.1.0.schema.json"

# Invalid fixture -> a fragment that one of its problems must contain.
EXPECTED_INVALID = {
    "duplicate-key.json": "the key `7` is written twice",
    "duplicate-forge.json": "the key `github` is written twice",
    "leading-zero.json": "`github.07` is not a change number",
    "zero.json": "`github.0` is not a change number",
    "unknown-forge.json": "`bitbucket` is not a forge",
    "bad-state.json": '`github.7` is "completed"',
    "not-json.json": "not JSON",
    "root-not-object.json": "not an object",
    "forge-not-object.json": "`github` is \"merged\", not an object",
    "signed-number.json": "`github.+7` is not a change number",
}


def _not_json(constant: str) -> None:
    raise ValueError(f"{constant} is not a JSON value")


def change_states_problems(text: str) -> list[str]:
    """Why *text* is not a valid change-states file; empty when it is one."""
    import jsonschema

    problems: list[str] = []

    def unique(pairs: list[tuple[str, object]]) -> dict:
        doc: dict = {}
        for key, value in pairs:
            if key in doc:
                problems.append(f"the key `{key}` is written twice")
            doc[key] = value
        return doc

    try:
        doc = json.loads(text, object_pairs_hook=unique, parse_constant=_not_json)
    except ValueError as exc:
        return [f"not JSON: {exc}"]

    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    for error in jsonschema.Draft202012Validator(schema).iter_errors(doc):
        where = ".".join(str(part) for part in error.absolute_path)
        if "propertyNames" in error.schema_path:
            if where:
                problems.append(f"`{where}.{error.instance}` is not a change number")
            else:
                problems.append(f"`{error.instance}` is not a forge (github, gitlab, azure)")
        else:
            subject = f"`{where}`" if where else "the file"
            expected = "merged, open or closed" if error.validator == "enum" else "an object"
            problems.append(f"{subject} is {json.dumps(error.instance)}, not {expected}")
    return problems


def check_change_states_fixtures() -> list[str]:
    problems: list[str] = []
    if not SCHEMA.is_file():
        return [f"missing {SCHEMA.relative_to(ROOT)}"]

    valid = sorted((FILES / "valid").glob("*.json"))
    if not valid:
        problems.append("missing fixtures/change-states/valid/*.json")
    for path in valid:
        found = change_states_problems(path.read_text(encoding="utf-8"))
        problems.extend(f"{path.relative_to(ROOT)}: {p}" for p in found)

    seen: set[str] = set()
    for path in sorted((FILES / "invalid").glob("*.json")):
        seen.add(path.name)
        expected = EXPECTED_INVALID.get(path.name)
        if expected is None:
            problems.append(f"{path.name}: no expected problem")
            continue
        found = change_states_problems(path.read_text(encoding="utf-8"))
        if len(found) != 1 or expected not in found[0]:
            problems.append(f"{path.name}: expected only {expected!r}, got {found or 'none'}")
    for name in sorted(set(EXPECTED_INVALID) - seen):
        problems.append(f"missing invalid change-states fixture {name}")
    return problems


if __name__ == "__main__":
    found = check_change_states_fixtures()
    for problem in found:
        print(problem)
    raise SystemExit(1 if found else 0)
