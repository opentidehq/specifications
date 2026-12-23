"""Checks on a vocabulary file and on the catalogue (specs/vocabularies/format.md, RFC 0009).

``schemas/vocabulary.schema.json`` holds the shape of a vocabulary file. This module holds what a
JSON Schema cannot say: a key's stages are declared stages, an identity is unique, a sunset is far
enough away, the catalogue lists the files that exist. Each problem carries a code, so an invalid
fixture is held to the reason it is invalid for.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
VOCAB_DIR = ROOT / "vocabularies"
FIXTURES = ROOT / "fixtures"
CATALOG = ROOT / "specs" / "vocabularies" / "catalog.md"
VOCAB_SUFFIX = ".vocab.toml"
CONTRACT_PATTERN = re.compile(r"\d+\.\d+")
ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
MIN_SUNSET_DAYS = 180

# The one reason each invalid vocabulary fixture is invalid for.
EXPECTED_VOCABULARY_CODES = {
    "vocabulary-scoped-no-stages.vocab.toml": "scoped_without_stages",
    "vocabulary-scoped-key-unstaged.vocab.toml": "scoped_key_unstaged",
    "vocabulary-scoped-key-undeclared-stage.vocab.toml": "scoped_key_undeclared_stage",
    "vocabulary-unscoped-duplicate-key.vocab.toml": "duplicate_key",
    "vocabulary-duplicate-id.vocab.toml": "duplicate_id",
    "vocabulary-deprecated-short-sunset.vocab.toml": "sunset_too_soon",
    "vocabulary-deprecated-unknown-replacement.vocab.toml": "replacement_unknown",
    "vocabulary-deprecated-after-keys.vocab.toml": "table_order",
    "vocabulary-empty-keys.vocab.toml": "empty_keys",
}
VALID_VOCABULARY_FIXTURES = (
    "vocabulary-scoped.vocab.toml",
    "vocabulary-staged-unscoped.vocab.toml",
    "vocabulary-deprecated.vocab.toml",
)


@dataclass(frozen=True)
class Problem:
    code: str
    message: str

    def __str__(self) -> str:
        return f"{self.message} [{self.code}]"


def stage_ids(doc: Mapping[str, Any]) -> list[str]:
    """The declared stage ids, from either shape of ``stages``."""
    stages = doc.get("stages")
    ids: list[str] = []
    for stage in stages if isinstance(stages, list) else []:
        identity = stage.get("id") or stage.get("name") if isinstance(stage, dict) else stage
        if isinstance(identity, str) and identity:
            ids.append(identity)
    return ids


def key_stages(entry: Mapping[str, Any]) -> list[str]:
    """The stages a key names: ``tide.vocab.stages`` is a string or a list of strings."""
    raw = entry.get("tide.vocab.stages")
    items = raw if isinstance(raw, list) else [raw]
    return [item for item in items if isinstance(item, str) and item]


def _iso_date(value: Any) -> date | None:
    if not isinstance(value, str) or not ISO_DATE.fullmatch(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _entries(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    keys = doc.get("keys")
    return [entry for entry in keys if isinstance(entry, dict)] if isinstance(keys, list) else []


def _key_problems(doc: Mapping[str, Any]) -> list[Problem]:
    problems: list[Problem] = []
    key_mode = doc.get("key", "name")
    seen: set[str] = set()
    for index, entry in enumerate(_entries(doc)):
        version = entry.get("version")
        if not version:
            problems.append(Problem("key_version_missing", f"keys[{index}] missing required 'version'"))
        elif not CONTRACT_PATTERN.fullmatch(str(version)):
            problems.append(
                Problem("key_version_invalid", f"keys[{index}].version invalid format: {version!r}")
            )
        removed = entry.get("removed")
        if removed is not None and not CONTRACT_PATTERN.fullmatch(str(removed)):
            problems.append(
                Problem("key_version_invalid", f"keys[{index}].removed invalid format: {removed!r}")
            )
        identity = entry.get("id") if key_mode == "id" else entry.get("name")
        if identity is None:
            problems.append(
                Problem("key_identity_missing", f"keys[{index}] missing identity ({key_mode})")
            )
            continue
        if identity in seen:
            problems.append(Problem("duplicate_key", f"duplicate key {key_mode}={identity!r}"))
        seen.add(identity)
    if not doc.get("keys") and "deprecated" not in doc:
        problems.append(
            Problem("empty_keys", "no [[keys]]: only a deprecated vocabulary may have none")
        )
    return problems


def _id_problems(doc: Mapping[str, Any]) -> list[Problem]:
    """Two entries of a name-keyed vocabulary with one ``id``.

    A file with a ``source`` keeps its upstream's ids, and an upstream may repeat one: ATT&CK's
    ``M1013`` is a mitigation of both Enterprise and Mobile. Where ``id`` is the key,
    ``duplicate_key`` already covers it.
    """
    if doc.get("key", "name") == "id" or "source" in doc:
        return []
    problems: list[Problem] = []
    names: dict[str, Any] = {}
    for entry in _entries(doc):
        identity = entry.get("id")
        if not isinstance(identity, str):
            continue
        if identity in names:
            problems.append(
                Problem(
                    "duplicate_id",
                    f"keys {names[identity]!r} and {entry.get('name')!r} share id {identity!r}",
                )
            )
        else:
            names[identity] = entry.get("name")
    return problems


def _scoping_problems(doc: Mapping[str, Any]) -> list[Problem]:
    if doc.get("scoped") is not True:
        return []
    stages = doc.get("stages")
    if (
        not isinstance(stages, list)
        or not stages
        or not all(isinstance(stage, dict) and stage.get("id") for stage in stages)
    ):
        return [
            Problem("scoped_without_stages", "scoped = true needs [[stages]] tables, each with an id")
        ]
    problems: list[Problem] = []
    declared = set(stage_ids(doc))
    for index, entry in enumerate(_entries(doc)):
        named = key_stages(entry)
        if not named:
            problems.append(
                Problem(
                    "scoped_key_unstaged",
                    f"keys[{index}] of a scoped vocabulary declares no tide.vocab.stages",
                )
            )
        for stage in named:
            if stage not in declared:
                problems.append(
                    Problem(
                        "scoped_key_undeclared_stage",
                        f"keys[{index}] names stage {stage!r}, which [[stages]] does not declare",
                    )
                )
    return problems


def _deprecation_problems(doc: Mapping[str, Any], known_fields: frozenset[str]) -> list[Problem]:
    deprecated = doc.get("deprecated")
    if not isinstance(deprecated, dict):
        return []  # absent, or a shape the JSON Schema refuses
    problems: list[Problem] = []
    since, sunset = _iso_date(deprecated.get("since")), _iso_date(deprecated.get("sunset"))
    if since is None or sunset is None:
        problems.append(
            Problem("deprecated_date_invalid", "deprecated.since and deprecated.sunset are ISO dates")
        )
    elif (sunset - since).days < MIN_SUNSET_DAYS:
        problems.append(
            Problem(
                "sunset_too_soon",
                f"deprecated.sunset is {(sunset - since).days} days after since; "
                f"at least {MIN_SUNSET_DAYS} are required",
            )
        )
    replacement = deprecated.get("replacement")
    if replacement is not None and (
        replacement == doc.get("field") or replacement not in known_fields
    ):
        problems.append(
            Problem(
                "replacement_unknown",
                f"deprecated.replacement {replacement!r} is not the field of another vocabulary",
            )
        )
    return problems


def check_vocabulary(
    doc: Mapping[str, Any], stem: str, schema: dict[str, Any], known_fields: frozenset[str]
) -> list[Problem]:
    """What is wrong with the vocabulary ``doc`` of the file ``{stem}.vocab.toml``."""
    problems: list[Problem] = []
    if "version" in doc:
        problems.append(
            Problem(
                "file_version",
                "top-level 'version' is not permitted; use per-key version on [[keys]] entries",
            )
        )
    if doc.get("field") != stem:
        problems.append(
            Problem(
                "field_mismatch", f"field {doc.get('field')!r} does not match filename stem {stem!r}"
            )
        )
    problems.extend(_key_problems(doc))
    problems.extend(_id_problems(doc))
    problems.extend(_scoping_problems(doc))
    problems.extend(_deprecation_problems(doc, known_fields))
    try:
        import jsonschema

        jsonschema.validate(doc, schema)
    except ImportError:
        problems.append(
            Problem("jsonschema_missing", "jsonschema package required: pip install jsonschema")
        )
    except jsonschema.ValidationError as exc:
        problems.append(Problem("schema", f"schema validation failed: {exc.message}"))
    return problems


def check_vocabulary_file(
    path: Path, schema: dict[str, Any], known_fields: frozenset[str]
) -> list[Problem]:
    text = path.read_text(encoding="utf-8")
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [Problem("toml", f"TOML parse error: {exc}")]
    problems = check_vocabulary(doc, path.name.removesuffix(VOCAB_SUFFIX), schema, known_fields)
    # A reader that takes [[keys]] item by item reads the document's own keys before the first
    # array, and opentide's refuses a table after it.
    arrays = re.search(r"^\[\[", text, flags=re.MULTILINE)
    if arrays and re.search(r"^\[deprecated\]", text[arrays.start() :], flags=re.MULTILINE):
        problems.append(
            Problem("table_order", "[deprecated] comes before the first [[stages]] or [[keys]]")
        )
    return problems


def fields_in(vocab_dir: Path = VOCAB_DIR) -> frozenset[str]:
    """The vocabularies of a directory, by file name (each file's ``field`` is its stem)."""
    return frozenset(
        path.name.removesuffix(VOCAB_SUFFIX) for path in vocab_dir.glob(f"*{VOCAB_SUFFIX}")
    )


def check_vocabulary_fixtures(schema: dict[str, Any], fixtures: Path = FIXTURES) -> list[str]:
    """Valid vocabulary fixtures pass; each invalid one fails for its one expected reason."""
    errors: list[str] = []
    known = fields_in()
    valid = {path.name: path for path in (fixtures / "valid").glob(f"*{VOCAB_SUFFIX}")}
    invalid = {path.name: path for path in (fixtures / "invalid").glob(f"*{VOCAB_SUFFIX}")}
    for name in sorted(set(VALID_VOCABULARY_FIXTURES) - set(valid)):
        errors.append(f"missing required fixture: fixtures/valid/{name}")
    for name in sorted(set(EXPECTED_VOCABULARY_CODES) - set(invalid)):
        errors.append(f"missing required fixture: fixtures/invalid/{name}")
    for name, path in sorted(valid.items()):
        errors.extend(
            f"fixtures/valid/{name}: {problem}"
            for problem in check_vocabulary_file(path, schema, known)
        )
    for name, path in sorted(invalid.items()):
        expected = EXPECTED_VOCABULARY_CODES.get(name)
        if expected is None:
            errors.append(f"fixtures/invalid/{name}: no expected code in vocabulary_format.py")
            continue
        codes = {problem.code for problem in check_vocabulary_file(path, schema, known)}
        if codes != {expected}:
            found = ", ".join(sorted(codes)) or "none"
            errors.append(f"fixtures/invalid/{name}: expected only {expected!r}, got {found}")
    return errors


_ROW = re.compile(
    r"\| `(?P<file>[^`]+\.vocab\.toml)` \| (?P<name>[^|]*?) \| `(?P<field>[^`]+)` \|\s*"
)
_TOTAL = re.compile(r"\*\*Total:\*\* (?P<count>\d+) vocabulary files\.")
_MARK = re.compile(r"\(deprecated, sunset (?P<sunset>\d{4}-\d{2}-\d{2})\)")


def check_catalog(text: str, vocab_dir: Path = VOCAB_DIR) -> list[str]:
    """The catalogue's table and total against the vocabulary directory."""
    where = "specs/vocabularies/catalog.md"
    errors: list[str] = []
    rows: dict[str, tuple[str, str]] = {}
    definition = text.split("\n## Definition", 1)[-1].split("\n## ", 1)[0]
    for line in definition.splitlines():
        if VOCAB_SUFFIX not in line:
            continue
        match = _ROW.fullmatch(line)
        if match is None:
            errors.append(f"{where}: unreadable row: {line}")
            continue
        if match["file"] in rows:
            errors.append(f"{where}: {match['file']} is listed twice")
        rows[match["file"]] = (match["name"], match["field"])

    files = {path.name: path for path in vocab_dir.glob(f"*{VOCAB_SUFFIX}")}
    for name in sorted(files.keys() - rows.keys()):
        errors.append(f"{where}: vocabularies/{name} is not listed")
    for name in sorted(rows.keys() - files.keys()):
        errors.append(f"{where}: lists {name}, which does not exist in vocabularies/")
    for name in sorted(files.keys() & rows.keys()):
        try:
            doc = tomllib.loads(files[name].read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            continue  # reported by the file's own check
        title, field = rows[name]
        if field != doc.get("field"):
            errors.append(
                f"{where}: {name} is listed with field {field!r}, the file says {doc.get('field')!r}"
            )
        if not title.startswith(str(doc.get("name"))):
            errors.append(
                f"{where}: {name} is listed as {title!r}, the file says {doc.get('name')!r}"
            )
        mark = _MARK.search(title)
        deprecated = doc.get("deprecated")
        sunset = deprecated.get("sunset") if isinstance(deprecated, dict) else None
        if (mark["sunset"] if mark else None) != sunset:
            wanted = f"'(deprecated, sunset {sunset})'" if sunset else "no deprecation mark"
            errors.append(f"{where}: {name} needs {wanted} after its name")

    totals = _TOTAL.findall(definition)
    if totals != [str(len(files))]:
        errors.append(
            f"{where}: the Total line says {', '.join(totals) or 'nothing'}, "
            f"vocabularies/ holds {len(files)} files"
        )
    return errors


def past_sunset(today: date, vocab_dir: Path = VOCAB_DIR) -> list[str]:
    """Deprecated vocabularies whose sunset has come: a notice, never a failure (RFC 0009)."""
    notices: list[str] = []
    for path in sorted(vocab_dir.glob(f"*{VOCAB_SUFFIX}")):
        try:
            deprecated = tomllib.loads(path.read_text(encoding="utf-8")).get("deprecated")
        except tomllib.TOMLDecodeError:
            continue
        sunset = _iso_date(deprecated.get("sunset")) if isinstance(deprecated, dict) else None
        if sunset is not None and sunset <= today:
            notices.append(
                f"vocabularies/{path.name} is past its sunset ({sunset}): it may be removed "
                "once no schema revision pins it"
            )
    return notices
