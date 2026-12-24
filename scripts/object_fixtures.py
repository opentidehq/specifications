"""Conformance checks for Tide object YAML fixtures.

This is a specifications-repo checker, not the opentide validation engine.
It enforces the object-spec field types and vocabulary pins that CI can
prove without a Pydantic runtime.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as exc:  # pragma: no cover - exercised via validate.py error path
    yaml = None  # type: ignore[assignment]
    _YAML_IMPORT_ERROR = exc
else:
    _YAML_IMPORT_ERROR = None

UUID_V4 = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
REGISTERED_SCHEMAS = frozenset(
    {"threat::1.0", "threat::1.1", "objective::1.0", "objective::1.1", "objective::2.0", "rule::1.0", "rule::1.1", "rule::2.0"}
)
THREAT_SCHEMAS = frozenset({"threat::1.0", "threat::1.1"})
# The chaining_relations contract each threat schema pins (schemas/pins/threat.toml).
THREAT_CHAINING_CONTRACT = {"threat::1.0": (1, 0), "threat::1.1": (2, 0)}
RULE_SCHEMAS = frozenset({"rule::1.0", "rule::1.1", "rule::2.0"})
# The rule schemas that accept metadata.reviewed (specs/metadata.md).
REVIEWED_SCHEMAS = frozenset({"rule::1.1", "rule::2.0"})
OBJECTIVE_SCHEMAS = frozenset({"objective::1.0", "objective::1.1", "objective::2.0"})
SIGNAL_DEFINITION_FIELDS = (
    "name",
    "uuid",
    "description",
    "severity",
    "methodology",
    "entities",
    "data",
    "effort",
    "detectors",
    "examples",
    "parent",
)


@dataclass(frozen=True)
class ObjectiveShape:
    """The names one objective revision gives its entries and their codes."""

    entries: str  # the list under `objective`
    entry: str  # one item of it, in messages
    fields: tuple[str, ...]  # the fields of a definition
    required: tuple[str, ...]

    @property
    def path(self) -> str:
        return f"objective.{self.entries}"

    @property
    def mixed(self) -> str:
        return f"{self.entry}_entry_mixed"


_SIGNAL_SHAPE = ObjectiveShape(
    entries="signals",
    entry="signal",
    fields=SIGNAL_DEFINITION_FIELDS,
    required=("name", "uuid", "description", "severity", "methodology", "entities", "data"),
)
OBJECTIVE_SHAPES = {
    "objective::1.0": _SIGNAL_SHAPE,
    "objective::1.1": _SIGNAL_SHAPE,
    # severity and entities describe the alert, so they are under `signal`.
    "objective::2.0": ObjectiveShape(
        entries="requirements",
        entry="requirement",
        fields=("name", "uuid", "description", "methodology", "data", "signal", "effort", "detectors", "examples", "parent"),
        required=("name", "uuid", "description", "methodology", "data", "signal"),
    ),
}
# The keys objective::2.0 defines where 1.x has others: a leftover 1.x key is unknown.
OBJECTIVE_2_0_BODY = frozenset(
    {"priority", "type", "description", "requirements", "composition", "investment", "threats", "mitre_attack"}
)
OBJECTIVE_2_0_DATA = frozenset({"availability", "description", "logsources"})
OBJECTIVE_2_0_SIGNAL = frozenset({"severity", "entities"})
THREAT_REQUIRED_BODY = (
    "description",
    "severity",
    "impact",
    "leverage",
    "viability",
    "terrain",
    "surface",
    "mitre_attack",
)
PACKED_SEPARATOR = ";"


@dataclass(frozen=True)
class VocabKey:
    identity: str
    stages: frozenset[str]
    version: tuple[int, int] = (1, 0)
    removed: tuple[int, int] | None = None


@dataclass
class Vocab:
    field: str
    key_mode: str
    keys: list[VocabKey] = field(default_factory=list)
    scoped: bool = False  # the file's own `scoped`, never read off the shape of its stages

    def identities(self) -> set[str]:
        return {item.identity for item in self.keys}

    def scoped_identities(self) -> set[str]:
        scoped: set[str] = set()
        if not self.scoped:
            return scoped
        for item in self.keys:
            if not item.stages:
                continue
            for stage in item.stages:
                scoped.add(f"{stage}::{item.identity}")
        return scoped

    def has_unscoped(self, token: str) -> bool:
        return token in self.identities()

    def has_scoped(self, token: str) -> bool:
        return token in self.scoped_identities()

    def resolve(self, contract: tuple[int, int]) -> "Vocab":
        """The keys of contract ``field::M.m`` (RFC 0003): ``version <= M.m`` and not ``removed``."""
        return Vocab(
            field=self.field,
            key_mode=self.key_mode,
            scoped=self.scoped,
            keys=[
                item
                for item in self.keys
                if item.version <= contract and (item.removed is None or item.removed > contract)
            ],
        )


@dataclass(frozen=True)
class CheckError:
    code: str
    message: str
    path: str = ""

    def format(self, source: str = "") -> str:
        prefix = f"{source}: " if source else ""
        where = f" ({self.path})" if self.path else ""
        return f"{prefix}{self.code}{where}: {self.message}"


def _stages_of(entry: dict[str, Any]) -> frozenset[str]:
    raw = entry.get("tide.vocab.stages")
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        return frozenset({raw})
    if isinstance(raw, list):
        return frozenset(str(item) for item in raw)
    return frozenset()


def _contract_of(raw: Any, default: tuple[int, int] | None) -> tuple[int, int] | None:
    if not isinstance(raw, str) or not re.fullmatch(r"\d+\.\d+", raw):
        return default
    major, minor = raw.split(".")
    return (int(major), int(minor))


def load_vocabularies(vocab_dir: Path) -> dict[str, Vocab]:
    index: dict[str, Vocab] = {}
    for path in sorted(vocab_dir.glob("*.vocab.toml")):
        import tomllib

        doc = tomllib.loads(path.read_text(encoding="utf-8"))
        field_name = str(doc.get("field") or "")
        key_mode = str(doc.get("key") or "name")
        vocab = Vocab(field=field_name, key_mode=key_mode, scoped=doc.get("scoped") is True)
        for entry in doc.get("keys") or []:
            identity = entry.get("id") if key_mode == "id" else entry.get("name")
            if identity is None:
                continue
            vocab.keys.append(
                VocabKey(
                    identity=str(identity),
                    stages=_stages_of(entry),
                    version=_contract_of(entry.get("version"), (1, 0)) or (1, 0),
                    removed=_contract_of(entry.get("removed"), None),
                )
            )
        index[field_name] = vocab
    return index


def _is_packed_token(value: Any) -> bool:
    return isinstance(value, str) and PACKED_SEPARATOR in value


def _require_non_empty_string(value: Any, *, code: str, path: str, errors: list[CheckError]) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(CheckError(code, "must be a non-empty string", path))


def _require_uuid_v4(value: Any, *, path: str, errors: list[CheckError]) -> None:
    if not isinstance(value, str) or not UUID_V4.fullmatch(value):
        errors.append(CheckError("invalid_uuid", "must be a UUIDv4 string", path))
        return
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        errors.append(CheckError("invalid_uuid", "must be a UUIDv4 string", path))
        return
    if parsed.version != 4:
        errors.append(CheckError("invalid_uuid", "must be UUID version 4", path))


UUID_HYPHENATED = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _require_rule_uuid(value: Any, *, path: str, errors: list[CheckError]) -> None:
    """A rule's metadata.uuid: a UUID of a version from 1 to 8 written 8-4-4-4-12 (metadata 1.3)."""
    if not isinstance(value, str) or not UUID_HYPHENATED.fullmatch(value):
        errors.append(CheckError("invalid_uuid", "must be a UUID string", path))
        return
    # The version field as written, the 13th hexadecimal digit: `uuid.UUID.version` is None for
    # a UUID of another variant (the nil and the max UUID among them), and on a rule the variant
    # is not checked. `fullmatch`, since `$` also matches before a trailing newline.
    if not 1 <= int(value[14], 16) <= 8:
        errors.append(CheckError("invalid_uuid", "must be a UUID of a version from 1 to 8", path))


def _require_vocab_name(
    value: Any,
    vocab: Vocab | None,
    *,
    path: str,
    errors: list[CheckError],
    code: str = "unknown_vocab_value",
) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(CheckError("invalid_vocab_token", "must be a non-empty vocabulary string", path))
        return
    if _is_packed_token(value):
        errors.append(
            CheckError(
                "packed_vocab_string",
                "semicolon-packed strings are not a valid encoding of list[string]",
                path,
            )
        )
        return
    if vocab is None:
        return
    if not vocab.has_unscoped(value):
        errors.append(CheckError(code, f"{value!r} is not in {vocab.field}::{vocab.key_mode}", path))


def _require_vocab_id(
    value: Any,
    vocab: Vocab | None,
    *,
    path: str,
    errors: list[CheckError],
) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(CheckError("invalid_vocab_token", "must be a non-empty vocabulary string", path))
        return
    if _is_packed_token(value):
        errors.append(
            CheckError(
                "packed_vocab_string",
                "semicolon-packed strings are not a valid encoding of list[string]",
                path,
            )
        )
        return
    if vocab is None:
        return
    if not vocab.has_unscoped(value):
        errors.append(
            CheckError("unknown_vocab_value", f"{value!r} is not a {vocab.field} id", path)
        )


def _require_scoped_token_list(
    value: Any,
    vocab: Vocab | None,
    *,
    path: str,
    errors: list[CheckError],
) -> None:
    """Validate a list whose vocabulary groups its keys under stages.

    A stage-scoped vocabulary carries the same key name under more than one
    stage (``VPN``, ``Wireless`` and ``Industrial`` are each defined under both
    ``Infrastructure`` and ``Protocol`` in ``surface``), so a bare key name is
    ambiguous and MUST NOT be accepted: the authored value is
    ``<stage>::<key>``. This mirrors ``ThreatActor.name``, which has required
    ``att&ck::``/``misp::`` scoping since actors::1.0.
    """
    if isinstance(value, str):
        code = "packed_vocab_string" if _is_packed_token(value) else "field_not_list"
        errors.append(
            CheckError(code, "must be a list of stage-scoped vocabulary strings", path)
        )
        return
    if not isinstance(value, list) or not value:
        errors.append(CheckError("empty_vocab_list", "MUST be a non-empty list", path))
        return
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        if not isinstance(item, str) or not item.strip():
            errors.append(
                CheckError("invalid_vocab_token", "must be a non-empty vocabulary string", item_path)
            )
            continue
        if _is_packed_token(item):
            errors.append(
                CheckError(
                    "packed_vocab_string",
                    "semicolon-packed strings are not a valid encoding of list[string]",
                    item_path,
                )
            )
            continue
        if vocab is None:
            continue
        if not vocab.has_scoped(item):
            # A value that resolves unscoped is a missing stage prefix, which is
            # a different authoring mistake from naming a key that does not exist.
            if vocab.has_unscoped(item):
                errors.append(
                    CheckError(
                        "surface_unscoped",
                        f"{item!r} MUST be stage-scoped (for example OS::{item})",
                        item_path,
                    )
                )
            else:
                errors.append(
                    CheckError(
                        "unknown_vocab_value",
                        f"{item!r} is not a scoped {vocab.field} value",
                        item_path,
                    )
                )


def _require_token_list(
    value: Any,
    vocab: Vocab | None,
    *,
    path: str,
    errors: list[CheckError],
    id_mode: bool = False,
    allow_empty: bool = False,
) -> None:
    if isinstance(value, str):
        code = "packed_vocab_string" if _is_packed_token(value) else "field_not_list"
        errors.append(
            CheckError(
                code,
                "must be a YAML list of vocabulary tokens, not a scalar string",
                path,
            )
        )
        return
    if not isinstance(value, list):
        errors.append(CheckError("field_not_list", "must be a YAML list of vocabulary tokens", path))
        return
    if not value and not allow_empty:
        errors.append(CheckError("empty_vocab_list", "list must contain at least one token", path))
        return
    checker = _require_vocab_id if id_mode else _require_vocab_name
    for index, item in enumerate(value):
        checker(item, vocab, path=f"{path}[{index}]", errors=errors)


def _is_iso_timestamp(value: Any) -> bool:
    """ISO 8601 date or datetime, the same forms as metadata.created and metadata.modified."""
    if isinstance(value, date):
        return True
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _validate_reviewed(metadata: Any, *, allowed: bool, errors: list[CheckError]) -> None:
    if not isinstance(metadata, dict) or "reviewed" not in metadata:
        return
    if not allowed:
        errors.append(
            CheckError(
                "reviewed_not_in_schema",
                "metadata.reviewed is defined only on rule::1.1 and rule::2.0",
                "metadata.reviewed",
            )
        )
        return
    if not _is_iso_timestamp(metadata.get("reviewed")):
        errors.append(
            CheckError(
                "invalid_reviewed",
                "metadata.reviewed must be an ISO 8601 date or datetime",
                "metadata.reviewed",
            )
        )


def _validate_metadata(metadata: Any, errors: list[CheckError]) -> str | None:
    if not isinstance(metadata, dict):
        errors.append(CheckError("missing_metadata", "metadata block is required", "metadata"))
        return None
    schema = metadata.get("schema")
    if not isinstance(schema, str) or schema not in REGISTERED_SCHEMAS:
        errors.append(
            CheckError(
                "unknown_schema",
                f"unregistered metadata.schema {schema!r}",
                "metadata.schema",
            )
        )
    if isinstance(schema, str) and schema.startswith("rule::"):
        _require_rule_uuid(metadata.get("uuid"), path="metadata.uuid", errors=errors)
    else:
        _require_uuid_v4(metadata.get("uuid"), path="metadata.uuid", errors=errors)
    if "version" not in metadata:
        errors.append(CheckError("missing_field", "metadata.version is required", "metadata.version"))
    for key in ("created", "modified"):
        if key not in metadata:
            errors.append(CheckError("missing_field", f"metadata.{key} is required", f"metadata.{key}"))
    return schema if isinstance(schema, str) else None


def _validate_threat_actor(
    actor: Any,
    actors_vocab: Vocab | None,
    *,
    path: str,
    errors: list[CheckError],
) -> None:
    if isinstance(actor, str):
        errors.append(
            CheckError(
                "actors_not_objects",
                "actors entries MUST be ThreatActor objects, not bare strings",
                path,
            )
        )
        return
    if not isinstance(actor, dict):
        errors.append(CheckError("actors_not_objects", "actors entries MUST be mappings", path))
        return
    name = actor.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append(CheckError("actor_missing_name", "ThreatActor.name is required", f"{path}.name"))
        return
    if "::" not in name:
        errors.append(
            CheckError(
                "actor_unscoped",
                "ThreatActor.name MUST be stage-scoped (att&ck::<id> or misp::<id>)",
                f"{path}.name",
            )
        )
        return
    if actors_vocab is not None and not actors_vocab.has_scoped(name):
        errors.append(
            CheckError(
                "actor_unknown",
                f"{name!r} is not a scoped actors::1.0 value",
                f"{path}.name",
            )
        )
    references = actor.get("references")
    if references is not None:
        if not isinstance(references, list) or any(not isinstance(item, str) for item in references):
            errors.append(
                CheckError(
                    "invalid_actor_references",
                    "ThreatActor.references MUST be a list of strings when present",
                    f"{path}.references",
                )
            )
    sighting = actor.get("sighting")
    if sighting is not None and not isinstance(sighting, str):
        errors.append(
            CheckError(
                "invalid_actor_sighting",
                "ThreatActor.sighting MUST be a string when present",
                f"{path}.sighting",
            )
        )


def validate_threat(doc: dict[str, Any], vocabs: dict[str, Vocab]) -> list[CheckError]:
    errors: list[CheckError] = []
    _require_non_empty_string(doc.get("name"), code="missing_field", path="name", errors=errors)
    _require_vocab_name(doc.get("criticality"), vocabs.get("criticality"), path="criticality", errors=errors)
    schema = _validate_metadata(doc.get("metadata"), errors)
    if schema and schema not in THREAT_SCHEMAS:
        errors.append(CheckError("unknown_schema", f"threat fixture has schema {schema!r}", "metadata.schema"))
    tlp = (doc.get("metadata") or {}).get("tlp") if isinstance(doc.get("metadata"), dict) else None
    _require_vocab_name(tlp, vocabs.get("tlp"), path="metadata.tlp", errors=errors)
    _validate_reviewed(doc.get("metadata"), allowed=False, errors=errors)

    body = doc.get("threat")
    if not isinstance(body, dict):
        errors.append(CheckError("missing_threat_body", "threat body is required", "threat"))
        return errors

    for key in THREAT_REQUIRED_BODY:
        if key not in body:
            errors.append(CheckError("missing_field", f"threat.{key} is required", f"threat.{key}"))

    _require_non_empty_string(
        body.get("description"), code="missing_field", path="threat.description", errors=errors
    )
    _require_vocab_name(body.get("severity"), vocabs.get("severity"), path="threat.severity", errors=errors)
    _require_token_list(body.get("impact"), vocabs.get("impact"), path="threat.impact", errors=errors)
    _require_token_list(body.get("leverage"), vocabs.get("leverage"), path="threat.leverage", errors=errors)
    _require_vocab_name(body.get("viability"), vocabs.get("viability"), path="threat.viability", errors=errors)
    _require_non_empty_string(
        body.get("terrain"), code="missing_field", path="threat.terrain", errors=errors
    )
    _require_scoped_token_list(
        body.get("surface"), vocabs.get("surface"), path="threat.surface", errors=errors
    )
    _require_token_list(
        body.get("mitre_attack"),
        vocabs.get("att&ck"),
        path="threat.mitre_attack",
        errors=errors,
        id_mode=True,
    )

    actors = body.get("actors", None)
    if actors is not None:
        if not isinstance(actors, list):
            errors.append(CheckError("actors_not_objects", "threat.actors MUST be a list", "threat.actors"))
        else:
            for index, actor in enumerate(actors):
                _validate_threat_actor(
                    actor, vocabs.get("actors"), path=f"threat.actors[{index}]", errors=errors
                )

    chaining = body.get("chaining", None)
    if chaining is not None:
        _validate_threat_chaining(
            chaining, vocabs.get("chaining_relations"), schema=schema, errors=errors
        )
    return errors


CHAINING_ENTRY_KEYS = frozenset({"vector", "relation", "description"})


def _validate_threat_chaining(
    chaining: Any,
    vocab: Vocab | None,
    *,
    schema: str | None,
    errors: list[CheckError],
) -> None:
    """Check ``threat.chaining`` against the ``chaining_relations`` contract the schema pins.

    The canonical authored relation is ``<stage>::<relation>`` (``sequence::precedes``). The
    bare relation is accepted as a shorthand, because relation names are unique across stages.
    ``preceeds`` is a deprecated misspelling: it is in ``chaining_relations::1.0`` (so valid on
    ``threat::1.0``, which implementations SHOULD warn about) and removed at ``2.0`` (so not
    valid on ``threat::1.1``).
    """
    if not isinstance(chaining, list):
        errors.append(CheckError("chaining_not_list", "threat.chaining MUST be a list", "threat.chaining"))
        return
    contract = THREAT_CHAINING_CONTRACT.get(schema or "", (1, 0))
    resolved = vocab.resolve(contract) if vocab is not None else None
    for index, entry in enumerate(chaining):
        path = f"threat.chaining[{index}]"
        if not isinstance(entry, dict):
            errors.append(
                CheckError("chaining_entry_invalid", "a chaining entry MUST be a mapping", path)
            )
            continue
        for key in sorted(set(entry) - CHAINING_ENTRY_KEYS, key=str):
            errors.append(
                CheckError("chaining_entry_invalid", f"unknown chaining key {key!r}", f"{path}.{key}")
            )
        _require_uuid_v4(entry.get("vector"), path=f"{path}.vector", errors=errors)
        relation = entry.get("relation")
        if not isinstance(relation, str) or not relation.strip():
            errors.append(
                CheckError("chaining_entry_invalid", "relation MUST be a non-empty string", f"{path}.relation")
            )
            continue
        if resolved is None:
            continue
        if resolved.has_scoped(relation) or resolved.has_unscoped(relation):
            continue
        hint = ""
        bare = relation.split("::", 1)[-1]
        if bare == "preceeds":
            hint = " (`preceeds` is a misspelling removed at chaining_relations::2.0; write `sequence::precedes`)"
        errors.append(
            CheckError(
                "chaining_relation_unknown",
                f"{relation!r} is not a chaining relation of the contract {schema} pins{hint}",
                f"{path}.relation",
            )
        )


def validate_objective(doc: dict[str, Any], vocabs: dict[str, Vocab]) -> list[CheckError]:
    errors: list[CheckError] = []
    _require_non_empty_string(doc.get("name"), code="missing_field", path="name", errors=errors)
    schema = _validate_metadata(doc.get("metadata"), errors)
    if schema and schema not in OBJECTIVE_SCHEMAS:
        errors.append(
            CheckError("unknown_schema", f"objective fixture has schema {schema!r}", "metadata.schema")
        )
    tlp = (doc.get("metadata") or {}).get("tlp") if isinstance(doc.get("metadata"), dict) else None
    _require_vocab_name(tlp, vocabs.get("tlp"), path="metadata.tlp", errors=errors)
    _validate_reviewed(doc.get("metadata"), allowed=False, errors=errors)

    # The composition is objective.composition; a root copy is an unknown key
    # (RFC 0011, decision 14; opentide since 0.21).
    if "composition" in doc:
        errors.append(CheckError("unknown_key", "composition belongs under objective:", "composition"))

    body = doc.get("objective")
    if not isinstance(body, dict):
        errors.append(CheckError("missing_field", "objective body is required", "objective"))
        return errors
    shape = OBJECTIVE_SHAPES.get(schema or "", _SIGNAL_SHAPE)
    if schema == "objective::2.0":
        errors.extend(_unknown_object_keys(body, OBJECTIVE_2_0_BODY, "objective"))
    entries = body.get(shape.entries)
    if not isinstance(entries, list) or len(entries) < 1:
        errors.append(
            CheckError(f"empty_{shape.entries}", f"{shape.path} MUST contain at least one {shape.entry}", shape.path)
        )
        return errors
    for index, entry in enumerate(entries):
        at = f"{shape.path}[{index}]"
        if not isinstance(entry, dict):
            errors.append(CheckError(f"invalid_{shape.entry}", f"each {shape.entry} MUST be a mapping", at))
            continue
        has_reuse = "reuse" in entry
        definition_fields = [key for key in shape.fields if key in entry]
        # One code per binding entry, in the order of RFC 0011's "Validation
        # codes": binding_requires_1_1, signal_entry_mixed, invalid_uuid.
        if has_reuse and schema == "objective::1.0":
            errors.append(CheckError("binding_requires_1_1", "reuse is valid only on objective::1.1", f"{at}.reuse"))
            continue
        if has_reuse and definition_fields:
            errors.append(CheckError(shape.mixed, "reuse cannot be combined with definition fields", at))
            continue
        if not has_reuse and not definition_fields:
            errors.append(
                CheckError(shape.mixed, "an entry is a definition or a reuse binding; this one is neither", at)
            )
            continue
        unknown = sorted(set(entry) - {"reuse"}) if has_reuse else []
        if unknown:
            errors.append(CheckError("unknown_key", f"unknown keys on a binding: {unknown}", at))
            continue
        if has_reuse:
            _require_uuid_v4(entry.get("reuse"), path=f"{at}.reuse", errors=errors)
            continue
        for required in shape.required:
            if required not in entry:
                errors.append(
                    CheckError("missing_field", f"{shape.entry}.{required} is required", f"{at}.{required}")
                )
        if schema == "objective::2.0":
            errors.extend(_requirement_shape(entry, shape, at))
        if schema != "objective::1.0":  # 1.0 definition uuids are not checked (RFC 0011, decision 11)
            _require_uuid_v4(entry.get("uuid"), path=f"{at}.uuid", errors=errors)
        effort = entry.get("effort")
        if effort is not None and (isinstance(effort, bool) or not isinstance(effort, int)):
            errors.append(
                CheckError(
                    "invalid_effort",
                    f"{shape.entry}.effort MUST be an integer score, not a string or a vocabulary term",
                    f"{at}.effort",
                )
            )
    return errors


def _unknown_object_keys(mapping: dict[str, Any], allowed: frozenset[str], path: str) -> list[CheckError]:
    return [
        CheckError("unknown_key", f"{key!r} is not a key of this revision", f"{path}.{key}")
        for key in sorted(set(mapping) - allowed, key=str)
    ]


def _requirement_shape(entry: dict[str, Any], shape: ObjectiveShape, at: str) -> list[CheckError]:
    """What objective::2.0 moved: the alert under `signal`, and `data.description`."""
    errors = _unknown_object_keys(entry, frozenset(shape.fields), at)
    for name, allowed, needed in (
        ("signal", OBJECTIVE_2_0_SIGNAL, ("severity", "entities")),
        ("data", OBJECTIVE_2_0_DATA, ("availability", "description")),
    ):
        value = entry.get(name)
        if not isinstance(value, dict):
            continue
        errors.extend(_unknown_object_keys(value, allowed, f"{at}.{name}"))
        errors.extend(
            CheckError("missing_field", f"requirement.{name}.{key} is required", f"{at}.{name}.{key}")
            for key in needed
            if key not in value
        )
    return errors


_ELASTIC_NO_LANGUAGE = frozenset({"eql", "esql", "machine_learning"})
_ELASTIC_NO_SOURCE = frozenset({"esql", "machine_learning"})


def validate_elastic_block(block: dict[str, Any]) -> list[CheckError]:
    """The three platform::elastic::1.0 constraint codes the invalid fixture exercises.

    `language`, `esql_source`, and `suppression_shape` (specs/platforms/elastic-1.0.md).
    The checker reports the platform's own code names, so a fixture fails with the
    code opentide reports. The other Elastic codes are left to opentide.
    """
    errors: list[CheckError] = []
    base = "configurations.elastic"
    rule_type = block.get("type")
    if rule_type in _ELASTIC_NO_LANGUAGE and block.get("language"):
        errors.append(
            CheckError("language", f"language MUST NOT be set for type {rule_type}", f"{base}.language")
        )
    if rule_type in _ELASTIC_NO_SOURCE and (
        block.get("index") or block.get("data_view_id") or block.get("filters")
    ):
        errors.append(
            CheckError(
                "esql_source",
                f"type {rule_type} MUST NOT set index, data_view_id, or filters",
                base,
            )
        )
    suppression = block.get("suppression")
    if suppression is not None:
        group_by = suppression.get("group_by") if isinstance(suppression, dict) else None
        if not isinstance(suppression, dict):
            valid = False
        elif rule_type == "threshold":
            valid = bool(suppression.get("duration")) and not group_by
        else:
            valid = (
                isinstance(group_by, list)
                and 1 <= len(group_by) <= 3
                and len(set(map(str, group_by))) == len(group_by)
                and all(isinstance(item, str) and item for item in group_by)
            )
        if not valid:
            errors.append(
                CheckError(
                    "suppression_shape",
                    "threshold needs duration and no group_by; other types need 1-3 distinct group_by fields",
                    f"{base}.suppression",
                )
            )
    return errors


_SYSDIG_PRIORITIES = frozenset(
    {"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFORMATIONAL", "INFO", "DEBUG"}
)
_SYSDIG_TUNING_FORBIDDEN = ("output", "priority", "policies", "source", "name")
_SYSDIG_STR_OPS = (
    "=", "==", "!=", "contains", "icontains", "bcontains", "startswith", "bstartswith",
    "endswith", "glob", "iglob", "regex",
)
_SYSDIG_LIST_COMPS = frozenset({"in", "intersects", "pmatch"})
# Falco's operators (libsinsp parser.cpp) and the modified string operators
# (falco rule_loader_cmpop.h): "startswith oneof", "= anyof", ...
_SYSDIG_COMPS = frozenset({"exists", "<", "<=", ">", ">="} | set(_SYSDIG_STR_OPS) | _SYSDIG_LIST_COMPS)
_SYSDIG_MODIFIERS = ("oneof", "anyof", "allof")
_SYSDIG_RESERVED = frozenset({"and", "or", "not", "in", "exists", "val"}) | _SYSDIG_COMPS
_SYSDIG_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# specs/platforms/sysdig-1.1.md#source-registry: source -> policy type.
SYSDIG_SOURCES: dict[str, str] = {
    "syscall": "falco",
    "observation": "falco",
    "awscloudtrail": "awscloudtrail",
    "azure_platformlogs": "azure_platformlogs",
    "azure_entra": "azure_entra",
    "gcp_auditlog": "gcp_auditlog",
    "k8s_audit": "k8s_audit",
    "okta": "okta",
    "github": "github",
    "windows": "windows",
    "guardduty": "guardduty",
}
_SYSDIG_SOURCE_FIXITS = {"aws_cloudtrail": "awscloudtrail"}
# Sources only Sysdig-managed rules may use: Sysdig refuses a custom rule (400).
SYSDIG_MANAGED_ONLY_SOURCES = frozenset({"observation"})


def _blank(value: Any) -> bool:
    return not isinstance(value, str) or not value.strip()


def _modified(comp: str) -> bool:
    parts = comp.split()
    return len(parts) == 2 and parts[0] in _SYSDIG_STR_OPS and parts[1] in _SYSDIG_MODIFIERS


def _comp(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) else None


def _sysdig_exception_ok(exc: Any) -> bool:
    """Falco's validate_exception_info and build_rule_exception_infos shape checks."""
    if not isinstance(exc, dict) or _blank(exc.get("name")):
        return False
    fields, comps, values = exc.get("fields"), exc.get("comps"), exc.get("values", [])
    if values is None:
        values = []
    if not isinstance(values, list):
        return False
    if isinstance(fields, str):
        if _blank(fields):
            return False
        if comps is not None:
            comp = _comp(comps)
            if comp is None or not (comp in _SYSDIG_LIST_COMPS or _modified(comp)):
                return False
        return all(not isinstance(value, (list, dict)) for value in values)
    if not isinstance(fields, list) or not fields or not all(isinstance(f, str) and f for f in fields):
        return False
    if comps is None:
        comps = ["="] * len(fields)
    if not isinstance(comps, list) or len(comps) != len(fields):
        return False
    for raw in comps:
        comp = _comp(raw)
        if comp is None or not (comp in _SYSDIG_COMPS or _modified(comp)):
            return False
    return all(isinstance(row, list) and len(row) == len(fields) for row in values)


def _sysdig_policies(policies: Any, path: str) -> list[CheckError]:
    """`policies`: a non-empty list of distinct positive integer policy ids (sysdig-1.1)."""
    if policies is None:
        return []
    if not isinstance(policies, list):
        return [CheckError("sysdig_policy_id", "policies is a list of Sysdig policy ids", path)]
    if not policies:
        return [CheckError("sysdig_policy_required", "a rule needs at least one policy", path)]
    errors: list[CheckError] = []
    seen: set[int] = set()
    for index, item in enumerate(policies):
        if isinstance(item, str):
            errors.append(
                CheckError("sysdig_policy_id", f"{item!r} is a policy name; give the Sysdig policy id", f"{path}[{index}]")
            )
        elif isinstance(item, bool) or not isinstance(item, int) or item < 1:
            errors.append(CheckError("sysdig_policy_id", f"{item!r} is not a Sysdig policy id", f"{path}[{index}]"))
        elif item in seen:
            errors.append(CheckError("sysdig_policy_id", f"policy {item} is listed twice", f"{path}[{index}]"))
        else:
            seen.add(item)
    return errors


def validate_sysdig_block(block: dict[str, Any]) -> list[CheckError]:
    """The platform::sysdig::1.1 constraint codes that need no Falco parser or tenant.

    specs/platforms/sysdig-1.1.md#constraints, applied to every Sysdig block:
    a block that still declares platform::sysdig::1.0 is read under 1.1. `sysdig_definition_order` and
    `sysdig_list_in_value` need the Falco tokenizer and are left to opentide.
    """
    errors: list[CheckError] = []
    base = "configurations.sysdig"
    tuning = block.get("append_to_rule")
    if tuning is None:
        if _blank(block.get("condition")):
            errors.append(CheckError("sysdig_rule_shape", "a new rule needs a non-blank condition", f"{base}.condition"))
    else:
        has_condition = not _blank(block.get("condition"))
        has_exceptions = isinstance(block.get("exceptions"), list) and bool(block["exceptions"])
        if _blank(tuning) or not (has_condition or has_exceptions):
            errors.append(
                CheckError(
                    "sysdig_rule_shape",
                    "a tuning names a rule and appends a condition or exceptions",
                    f"{base}.append_to_rule",
                )
            )
        # `policies` counts as set even when empty: a tuning joins no policy.
        set_keys = [
            key
            for key in _SYSDIG_TUNING_FORBIDDEN
            if (key == "policies" and block.get(key) is not None) or block.get(key) not in (None, "", [])
        ]
        if set_keys:
            errors.append(
                CheckError(
                    "sysdig_tuning_keys",
                    f"a tuning MUST NOT set {', '.join(set_keys)}",
                    base,
                )
            )
    priority = block.get("priority")
    if priority is not None and (not isinstance(priority, str) or priority.upper() not in _SYSDIG_PRIORITIES):
        errors.append(CheckError("sysdig_priority", f"{priority!r} is not a Falco priority", f"{base}.priority"))
    source = block.get("source")
    if source is not None and not isinstance(source, str):
        errors.append(CheckError("sysdig_source_unknown", f"{source!r} is not a Sysdig source", f"{base}.source"))
    elif source in SYSDIG_MANAGED_ONLY_SOURCES:
        errors.append(
            CheckError("sysdig_source_managed_only", f"Sysdig refuses custom {source!r} rules", f"{base}.source")
        )
    elif source is not None and source not in SYSDIG_SOURCES:
        fixit = _SYSDIG_SOURCE_FIXITS.get(source) if isinstance(source, str) else None
        hint = f"; Sysdig's name is {fixit!r}" if fixit else ""
        errors.append(CheckError("sysdig_source_unknown", f"{source!r} is not a Sysdig source{hint}", f"{base}.source"))
    errors.extend(_sysdig_policies(block.get("policies"), f"{base}.policies"))
    exceptions = block.get("exceptions") or []
    for index, exc in enumerate(exceptions if isinstance(exceptions, list) else [exceptions]):
        if not _sysdig_exception_ok(exc):
            errors.append(
                CheckError(
                    "sysdig_exception_shape",
                    "exception fields, comps, and values do not align",
                    f"{base}.exceptions[{index}]",
                )
            )
    defined: set[str] = set()
    for kind in ("macros", "lists"):
        entries = block.get(kind) or []
        for index, entry in enumerate(entries if isinstance(entries, list) else []):
            name = entry.get("name") if isinstance(entry, dict) else None
            path = f"{base}.{kind}[{index}].name"
            if not isinstance(name, str) or not _SYSDIG_NAME.match(name) or name in _SYSDIG_RESERVED:
                errors.append(CheckError("sysdig_definition_name", f"{name!r} is not a macro or list name", path))
                continue
            if name in defined:
                errors.append(CheckError("sysdig_definition_duplicate", f"{name!r} is defined twice", path))
            defined.add(name)
    return errors


# response.procedure.searches[].language: the query languages a system with more
# than one language takes (specs/objects/rule-1.1.md, specifications#58).
SEARCH_LANGUAGES: dict[str, frozenset[str]] = {
    "elastic": frozenset({"kuery", "lucene", "eql", "esql"}),
}


_YARA_INCLUDE = re.compile(r"^\s*include\s+\"", re.MULTILINE)
_YARA_IMPORT = re.compile(r'^\s*import\s+"([^"]*)"', re.MULTILINE)
# specs/languages/yara-1.0.md "Modules": YARA-X 1.23.0's default modules, less `vt`.
YARA_MODULES = frozenset(
    {"console", "crx", "cuckoo", "dex", "dotnet", "elf", "hash", "lnk", "macho", "math", "pe", "string", "time", "zip"}
)
_YARA_RULE = re.compile(r"^\s*((?:(?:private|global)\s+)*)rule\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
_YARA_SECTION_HEADER = re.compile(r"^\s*(?:strings\s*:|condition\s*:|(?:(?:private|global)\s+)*rule\s+[A-Za-z_])", re.MULTILINE)


def validate_yara_signature(signature: Any, path: str) -> list[CheckError]:
    """The YARA codes of specs/languages/yara-1.0.md that need no YARA parser."""
    errors: list[CheckError] = []
    if not isinstance(signature, str) or not signature.strip():
        return [CheckError("yara_empty_signature", "signature MUST be a non-blank YARA text", path)]
    if _YARA_INCLUDE.search(signature):
        errors.append(CheckError("yara_include", "include is not allowed in a signature", path))
    for module in _YARA_IMPORT.findall(signature):
        if module not in YARA_MODULES:
            errors.append(CheckError("yara_unknown_module", f"import of {module!r}, which is not a YARA module", path))
    rules = _YARA_RULE.findall(signature)
    if not any(not modifiers.strip() for modifiers, _ in rules):
        errors.append(CheckError("yara_empty_signature", "no rule that is neither private nor global", path))
    seen: set[str] = set()
    for _, name in rules:
        if name in seen:
            errors.append(CheckError("yara_duplicate_rule", f"rule {name!r} is defined twice", path))
        seen.add(name)
    return errors


HARFANGLAB_SIGMA_NAME_MAX = 100
HARFANGLAB_OS = ("Windows", "MacOS", "Linux")


def _validate_harfanglab_sigma(sigma: dict[str, Any], rule_name: Any, base: str) -> list[CheckError]:
    """`harfanglab_sigma_name`, `harfanglab_sigma_group_mixed` and `harfanglab_sigma_empty` (harfanglab-1.0 1.14)."""
    errors: list[CheckError] = []
    if isinstance(rule_name, str) and len(rule_name) > HARFANGLAB_SIGMA_NAME_MAX:
        errors.append(
            CheckError(
                "harfanglab_sigma_name",
                f"the Sigma rule name has {len(rule_name)} characters, more than {HARFANGLAB_SIGMA_NAME_MAX}",
                "name",
            )
        )
    logsource = sigma.get("logsource")
    if isinstance(logsource, dict) and logsource.get("service") == "":
        errors.append(CheckError("harfanglab_sigma_empty", "logsource.service is empty", f"{base}.sigma.logsource.service"))
    selections = sigma.get("selections")
    if not isinstance(selections, list):
        return errors
    grouped: dict[str, bool] = {}
    for index, entry in enumerate(selections):
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        has_group = "group" in entry
        if entry.get("group") == "":
            errors.append(
                CheckError("harfanglab_sigma_empty", f"selection {entry['name']!r} has an empty group", f"{base}.sigma.selections.{index}.group")
            )
        first = grouped.setdefault(entry["name"], has_group)
        if first != has_group:
            errors.append(
                CheckError(
                    "harfanglab_sigma_group_mixed",
                    f"selection {entry['name']!r} mixes entries with and without group",
                    f"{base}.sigma.selections.{index}.group",
                )
            )
    return errors


HARFANGLAB_YARA_OS = ("Windows", "MacOS", "Linux")
"""The `meta.os` systems of a decomposed HarfangLab YARA block (harfanglab-1.0 1.21)."""


def harfanglab_yara_systems(os_value: Any) -> list[str]:
    """The systems a `meta.os` names, in order: each string value, alone or in a list, split at
    its commas, as the tenant reads a comma-joined meta `os` (harfanglab-1.0 1.33)."""
    values = os_value if isinstance(os_value, list) else [os_value]
    return [system for value in values if isinstance(value, str) for system in value.split(",")]


def _validate_harfanglab_yara_meta(meta: dict[str, Any], base: str) -> list[CheckError]:
    """`harfanglab_yara_os` (harfanglab-1.0 1.21, 1.33) and `harfanglab_yara_score` (1.14)."""
    errors: list[CheckError] = []
    os_value = meta.get("os")
    systems = harfanglab_yara_systems(os_value)
    if (isinstance(os_value, list) and not os_value) or len(set(systems)) != len(systems):
        errors.append(CheckError("harfanglab_yara_os", "meta.os is empty or names an OS twice", f"{base}.yara.meta.os"))
    for system in systems:
        if system not in HARFANGLAB_YARA_OS:
            hint = ": join systems with commas and no blanks" if system != system.strip() else ""
            errors.append(
                CheckError(
                    "harfanglab_yara_os",
                    f"meta.os {system!r} is not Windows, MacOS, or Linux{hint}",
                    f"{base}.yara.meta.os",
                )
            )
    score = meta.get("score")
    if isinstance(score, int) and not isinstance(score, bool) and not 0 <= score <= 100:
        errors.append(CheckError("harfanglab_yara_score", f"meta.score {score} is not from 0 to 100", f"{base}.yara.meta.score"))
    return errors


def validate_harfanglab_block(block: dict[str, Any], rule_name: Any = None) -> list[CheckError]:
    """The platform::harfanglab::1.0 constraint codes that need no YARA parser.

    specs/platforms/harfanglab-1.0.md#constraints. `harfanglab_yara_import` and
    `harfanglab_yara_rule_name` need the module catalogue and are left to opentide.
    `harfanglab_sigma_name` needs the rule's `name`, passed as *rule_name*.
    """
    base = "configurations.harfanglab"
    errors: list[CheckError] = []
    sigma, yara_block = block.get("sigma"), block.get("yara")
    if sigma is not None and yara_block is not None:
        errors.append(CheckError("harfanglab_rule_kind", "a block carries sigma or yara, not both", base))
    if isinstance(sigma, dict):
        errors.extend(_validate_harfanglab_sigma(sigma, rule_name, base))
    if not isinstance(yara_block, dict):
        return errors
    if isinstance(yara_block.get("meta"), dict):
        errors.extend(_validate_harfanglab_yara_meta(yara_block["meta"], base))
    decomposed = [key for key in ("meta", "strings", "condition", "imports") if key in yara_block]
    if "signature" in yara_block:
        if decomposed:
            errors.append(
                CheckError(
                    "harfanglab_yara_form",
                    f"signature is set with decomposed keys {', '.join(decomposed)}",
                    f"{base}.yara",
                )
            )
        errors.extend(validate_yara_signature(yara_block["signature"], f"{base}.yara.signature"))
    for key in ("strings", "condition"):
        body = yara_block.get(key)
        if isinstance(body, str) and _YARA_SECTION_HEADER.search(body):
            errors.append(
                CheckError("harfanglab_yara_section_header", f"{key} holds a section or rule header", f"{base}.yara.{key}")
            )
    return errors


BITDEFENDER_TARGETS = frozenset(
    {
        "process", "file", "connection", "registry", "user connection", "email", "application", "key vault",
        "role", "policy", "sharing link", "url", "ssh key", "launch template", "service principal", "user group",
        "automation account", "automation account hook", "certificate authority", "api", "bucket",
        "jira project", "confluence page",
    }
)
_BD_CREATED_BY = ("Name", "Path", "FullPathName", "CommandLine", "User")
_BD_XDR_RESOURCES = (
    "File", "Application", "KeyVault", "Role", "Policy", "SharingLink", "Url", "SshKey", "LaunchTemplate",
    "ServicePrincipal", "UserGroup", "AutomationAccount", "AutomationAccountHook", "Api", "CertificateAuthority",
    "Bucket", "ConfluencePage", "JiraProject",
)
_BD_IS_ONLY = frozenset({"File.CertificateSignedStatus", "Connection.Protocol", "Registry.DataType"})
BITDEFENDER_FIELDS: dict[str, frozenset[str]] = {
    "process": frozenset(
        f"Process.{name}"
        for name in (
            "Name", "Path", "FullPathName", "CommandLine", "Parent.Name", "Parent.Path", "Parent.FullPathName",
            "Parent.CommandLine", "User", "MD5", "SHA2",
        )
    ),
    "file": frozenset(
        [f"File.{name}" for name in ("Name", "Path", "FullPathName", "Operation", "CertificateSigner",
                                     "CertificateIssuer", "CertificateSignedStatus", "MD5", "SHA2", "Url",
                                     "SourceIP", "DestinationIP")]
        + [f"File.CreatedBy.{name}" for name in _BD_CREATED_BY]
    ),
    "connection": frozenset(
        [f"Connection.{name}" for name in ("SourceIP", "DestinationIP", "SourcePort", "DestinationPort", "URL",
                                           "Domain", "Protocol", "HTTPUser", "HTTPDownloadedFile",
                                           "HTTPUploadedFile", "FTPUser", "SSHUser", "TelnetUser", "SMBDomain",
                                           "SMBSharePath", "SMBUser", "WMIExecQuery", "FileRemotePath",
                                           "FileRemoteOperation")]
        + [f"Connection.Process.{name}" for name in _BD_CREATED_BY]
        + ["Connection.SourceUser", "Connection.DestinationUser", "Connection.Email.Subject", "Connection.Email.Operation"]
        + [f"Connection.{resource}.{leaf}" for resource in _BD_XDR_RESOURCES for leaf in ("Name", "Operation")]
    ),
    "registry": frozenset(
        [f"Registry.{name}" for name in ("Key", "Value", "Data", "DataType", "Operation")]
        + [f"Registry.CreatedBy.{name}" for name in _BD_CREATED_BY[:4]]
    ),
}
BITDEFENDER_ENUMS: dict[str, frozenset[str]] = {
    "File.Operation": frozenset({"rename", "copy", "create", "shared", "downloaded", "uploaded", "read", "write", "move"}),
    "File.CertificateSignedStatus": frozenset({"is_signed", "is_unsigned"}),
    "Connection.Protocol": frozenset({"http/https", "smb"}),
    "Connection.FileRemoteOperation": frozenset({"create", "rem_delete", "read", "write", "move"}),
    "Registry.Operation": frozenset(
        {"key_created", "key_deleted", "key_renamed", "value_created", "value_deleted", "value_written"}
    ),
    "Registry.DataType": frozenset(
        {"string", "expandablestring", "dword", "qword", "binary", "none", "link", "resource_list",
         "full_resource_descriptor", "resource_requirements_list"}
    ),
}
BITDEFENDER_ACTIONS = ("isolate", "collect_investigation_package", "sandbox", "kill_process", "antimalware_scan",
                       "quarantine", "risk_scan")
_BD_RELATIONS = ("is", "contains", "any")


def _bd_criterion_errors(criterion: Any, target: str, path: str) -> list[CheckError]:
    if not isinstance(criterion, dict) or not isinstance(criterion.get("field"), str):
        return [CheckError("bitdefender_criterion_shape", "a criterion needs a field", path)]
    relations = [key for key in _BD_RELATIONS if key in criterion]
    unknown = set(criterion) - {"field", *_BD_RELATIONS}
    if len(relations) != 1 or unknown:
        return [CheckError("bitdefender_criterion_shape", "a criterion has exactly one of is, contains, any", path)]
    relation, value = relations[0], criterion[relations[0]]
    if relation == "any" and (not isinstance(value, list) or not value):
        return [CheckError("bitdefender_criterion_shape", "any takes a non-empty list", path)]
    if relation == "is" and (isinstance(value, bool) or not isinstance(value, (str, int))):
        return [CheckError("bitdefender_criterion_shape", "is takes a string or an integer", path)]
    if relation == "contains" and not isinstance(value, str):
        return [CheckError("bitdefender_criterion_shape", "contains takes a string", path)]
    if relation == "any" and any(isinstance(item, bool) or not isinstance(item, (str, int)) for item in value):
        return [CheckError("bitdefender_criterion_shape", "any takes strings or integers", path)]
    errors: list[CheckError] = []
    field_name = criterion["field"]
    if field_name == "detection":
        return [CheckError("bitdefender_criterion_field", "the alert filter is written as `alert`, not a criterion", path)]
    known = BITDEFENDER_FIELDS.get(target)
    if known is not None and field_name not in known:
        errors.append(CheckError("bitdefender_criterion_field", f"{field_name!r} is not a {target} field", path))
    if field_name in BITDEFENDER_ENUMS:
        if relation == "contains" or (relation == "any" and field_name in _BD_IS_ONLY):
            allowed = "is" if field_name in _BD_IS_ONLY else "is or any"
            errors.append(CheckError("bitdefender_criterion_relation", f"{field_name} takes {allowed}", path))
        values = value if isinstance(value, list) else [value]
        bad = [item for item in values if item not in BITDEFENDER_ENUMS[field_name]]
        if bad:
            errors.append(CheckError("bitdefender_criterion_value", f"{bad!r} not in {field_name}", path))
    if relation == "contains" and field_name.endswith((".MD5", ".SHA2")):
        errors.append(CheckError("bitdefender_criterion_relation", f"contains is not allowed on {field_name}", path))
    if field_name.endswith("Port"):
        values = value if isinstance(value, list) else [value]
        if any(not isinstance(item, int) or isinstance(item, bool) or not 0 <= item <= 65535 for item in values):
            errors.append(CheckError("bitdefender_criterion_value", "a port is an integer 0-65535", path))
    return errors


def validate_bitdefender_block(block: dict[str, Any]) -> list[CheckError]:
    """The platform::bitdefender::1.0 constraint codes that need no catalogue beyond the spec's EDR table.

    specs/platforms/bitdefender-1.0.md#constraints. `bitdefender_criteria_combination` and the workspace check
    `bitdefender_name_duplicate` are left to opentide.
    """
    base = "configurations.bitdefender"
    errors: list[CheckError] = []
    kinds = [key for key in ("detection", "yara") if key in block]
    if len(kinds) != 1:
        errors.append(CheckError("bitdefender_rule_kind", "exactly one of detection and yara", base))
    severity = block.get("severity")
    if severity is not None and severity not in ("Low", "Medium", "High"):
        errors.append(CheckError("bitdefender_severity", f"{severity!r} is not Low, Medium, or High", f"{base}.severity"))
    targets = block.get("targets")
    if targets is not None:
        keys = [key for key in ("endpoint_tags", "companies") if key in (targets if isinstance(targets, dict) else {})]
        if (
            not isinstance(targets, dict)
            or len(keys) != 1
            or set(targets) - {"endpoint_tags", "companies"}
            or not isinstance(targets[keys[0]], list)
            or not targets[keys[0]]
            or not all(isinstance(alias, str) and alias.strip() for alias in targets[keys[0]])
        ):
            errors.append(CheckError("bitdefender_targets_shape", "one non-empty list of non-blank aliases: endpoint_tags or companies", f"{base}.targets"))
    detection = block.get("detection")
    target = ""
    created_by = False
    if isinstance(detection, dict):
        target = detection.get("target") if isinstance(detection.get("target"), str) else ""
        if target not in BITDEFENDER_TARGETS:
            errors.append(CheckError("bitdefender_target", f"{target!r} is not a detection target", f"{base}.detection.target"))
        criteria = detection.get("criteria")
        if not isinstance(criteria, list) or not criteria:
            errors.append(CheckError("bitdefender_criterion_shape", "criteria is a non-empty list", f"{base}.detection.criteria"))
            criteria = []
        for index, criterion in enumerate(criteria):
            errors.extend(_bd_criterion_errors(criterion, target, f"{base}.detection.criteria.{index}"))
            if isinstance(criterion, dict) and ".CreatedBy." in str(criterion.get("field", "")):
                created_by = True
    actions = block.get("actions")
    if isinstance(actions, dict):
        for key in actions:
            if key not in BITDEFENDER_ACTIONS:
                errors.append(CheckError("bitdefender_action_scope", f"{key!r} is not an action", f"{base}.actions.{key}"))
        process_like = target in ("process", "file") or created_by
        for key in ("sandbox", "quarantine"):
            if key in actions and "detection" in kinds and not process_like:
                errors.append(CheckError("bitdefender_action_scope", f"{key} needs a process or file target", f"{base}.actions.{key}"))
        if "kill_process" in actions and ("yara" in kinds or not process_like):
            errors.append(CheckError("bitdefender_action_scope", "kill_process is a Basic process/file action", f"{base}.actions.kill_process"))
        scan = actions.get("antimalware_scan")
        if scan is not None and scan not in ("quick", "full"):
            errors.append(CheckError("bitdefender_action_scope", "antimalware_scan is quick or full", f"{base}.actions.antimalware_scan"))
    yara_block = block.get("yara")
    if isinstance(yara_block, dict):
        signature = yara_block.get("signature")
        path = f"{base}.yara.signature"
        errors.extend(validate_yara_signature(signature, path))
        if isinstance(signature, str):
            if not signature.isascii():
                errors.append(CheckError("bitdefender_yara_ascii", "the signature holds non-ASCII characters", path))
            if len(signature) > 30000:
                errors.append(CheckError("bitdefender_yara_size", "the signature exceeds 30,000 characters", path))
    return errors


# --- platform::graylog::1.0 (specs/platforms/graylog-1.0.md) -------------------------------------

GRAYLOG_FIELD = re.compile(r"[A-Za-z0-9_.@-]+")
GRAYLOG_LIST_FIELDS = ("tags", "streams", "stream_categories", "event_key", "notifications")
GRAYLOG_PRIORITIES = ("Informational", "Low", "Medium", "High", "Critical")
GRAYLOG_FUNCTIONS = frozenset(
    {"avg", "card", "count", "latest", "max", "min", "percentage", "percentile", "stddev", "sum", "sumofsquares", "variance"}
)
_DURATION_SHORTHAND = re.compile(r"(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?")
_DURATION_ISO = re.compile(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?")
_CONDITION_TOKEN = re.compile(r"\s*(?:(>=|<=|==|>|<|\(|\)|,)|([A-Za-z0-9_.@-]+))")


def duration_seconds(value: Any) -> int | None:
    """Seconds in a duration of specs/platforms/elastic-1.0.md#durations, or None when it is not one."""
    if not isinstance(value, str) or not value:
        return None
    match = _DURATION_SHORTHAND.fullmatch(value)
    if match is None or not any(match.groups()):
        match = _DURATION_ISO.fullmatch(value)
        if match is None or not any(match.groups()) or value.endswith("T"):
            return None
    days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
    return ((days * 24 + hours) * 60 + minutes) * 60 + seconds


def graylog_list(value: Any) -> list[Any] | None:
    """A string-or-list field as a list (specs/platforms/graylog-1.0.md#list-fields); None when absent."""
    if value is None:
        return None
    return [value] if isinstance(value, str) else value


def _graylog_list_ok(value: Any) -> bool:
    items = graylog_list(value)
    if items is None:
        return True
    if not isinstance(items, list) or not all(isinstance(item, str) and item.strip() for item in items):
        return False
    return len(set(items)) == len(items)


class GraylogConditionError(ValueError):
    """The aggregation condition does not parse, or a call has the wrong arguments."""


GRAYLOG_MAX_NESTING = 32


def parse_graylog_condition(text: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Parse specs/platforms/graylog-1.0.md#condition-grammar into (condition tree, series).

    Series are in order of first appearance, one per distinct call. Raises GraylogConditionError.
    """
    tokens: list[str] = []
    position = 0
    while position < len(text):
        if text[position:].strip() == "":
            break
        match = _CONDITION_TOKEN.match(text, position)
        if match is None or match.end() == position:
            raise GraylogConditionError(f"unexpected {text[position:].strip()[:12]!r}")
        tokens.append(match.group(1) or match.group(2))
        position = match.end()
    series: list[dict[str, Any]] = []
    index = 0

    def peek() -> str | None:
        return tokens[index] if index < len(tokens) else None

    def take(expected: str | None = None) -> str:
        nonlocal index
        token = peek()
        if token is None or (expected is not None and token != expected):
            raise GraylogConditionError(f"expected {expected or 'more'}, got {token!r}")
        index += 1
        return token

    def number(token: str) -> int | float:
        if not re.fullmatch(r"-?\d+(?:\.\d+)?", token):
            raise GraylogConditionError(f"{token!r} is not a number")
        return float(token) if "." in token else int(token)

    def call() -> str:
        function = take()
        if function not in GRAYLOG_FUNCTIONS:
            raise GraylogConditionError(f"{function!r} is not an aggregation function")
        take("(")
        args: list[str] = []
        if peek() != ")":
            args.append(take())
            while peek() == ",":
                take(",")
                args.append(take())
        take(")")
        field_name = args[0] if args else None
        if field_name is not None and not GRAYLOG_FIELD.fullmatch(field_name):
            raise GraylogConditionError(f"{field_name!r} is not a field name")
        if function == "count" and len(args) > 1:
            raise GraylogConditionError("count takes no field or one field")
        if function == "percentile":
            if len(args) != 2:
                raise GraylogConditionError("percentile takes a field and a percentile")
            p = number(args[1])
            if not 0 < p <= 100:
                raise GraylogConditionError("percentile is greater than 0 and at most 100")
        elif function != "count" and len(args) != 1:
            raise GraylogConditionError(f"{function} takes one field")
        parts = [function, *([field_name] if field_name else [""])] + ([args[1]] if function == "percentile" else [])
        series_id = "-".join(parts)
        if not any(entry["id"] == series_id for entry in series):
            entry: dict[str, Any] = {"id": series_id, "type": function}
            if field_name:
                entry["field"] = field_name
            if function == "percentile":
                entry["percentile"] = float(number(args[1]))
            series.append(entry)
        return series_id

    depth = 0

    def nest() -> None:
        nonlocal depth
        depth += 1
        if depth > GRAYLOG_MAX_NESTING:
            raise GraylogConditionError(f"the condition nests deeper than {GRAYLOG_MAX_NESTING}")

    def primary() -> dict[str, Any]:
        nonlocal depth
        if peek() == "(":
            take("(")
            nest()
            node = or_expr()
            take(")")
            depth -= 1
            return node
        ref = call()
        op = take()
        if op not in (">=", ">", "<=", "<", "=="):
            raise GraylogConditionError(f"{op!r} is not a comparison")
        return {"expr": op, "left": {"expr": "number-ref", "ref": ref}, "right": {"expr": "number", "value": number(take())}}

    def not_expr() -> dict[str, Any]:
        nonlocal depth
        if peek() == "NOT":
            take("NOT")
            nest()
            node = {"expr": "!", "left": not_expr()}
            depth -= 1
            return node
        return primary()

    def and_expr() -> dict[str, Any]:
        node = not_expr()
        while peek() == "AND":
            take("AND")
            node = {"expr": "&&", "left": node, "right": not_expr()}
        return node

    def or_expr() -> dict[str, Any]:
        node = and_expr()
        while peek() == "OR":
            take("OR")
            node = {"expr": "||", "left": node, "right": and_expr()}
        return node

    if not tokens:
        raise GraylogConditionError("the condition is empty")
    tree = or_expr()
    if index != len(tokens):
        raise GraylogConditionError(f"unexpected {tokens[index]!r}")
    return tree, series


def graylog_event_field_kind(value: Any) -> str | None:
    """`field`, `template`, or `lookup` for a valid event field value; None otherwise."""
    if isinstance(value, str):
        if "${" in value:
            return "template"
        return "field" if GRAYLOG_FIELD.fullmatch(value) else None
    if isinstance(value, dict) and set(value) == {"template"}:
        return "template" if isinstance(value["template"], str) and value["template"].strip() else None
    if isinstance(value, dict) and set(value) == {"lookup"}:
        lookup = value["lookup"]
        if isinstance(lookup, dict) and set(lookup) == {"table", "key_field"}:
            if all(isinstance(lookup[key], str) and lookup[key].strip() for key in ("table", "key_field")):
                return "lookup"
    return None


def _graylog_cron_ok(cron: Any) -> bool:
    """6 or 7 Quartz fields. The full Quartz parse is left to opentide and the engine."""
    return isinstance(cron, str) and len(cron.split()) in (6, 7)


def validate_graylog_block(block: dict[str, Any]) -> list[CheckError]:
    """The platform::graylog::1.0 constraint codes that need no query parser.

    specs/platforms/graylog-1.0.md#constraints. `graylog_query_syntax`, `graylog_leading_wildcard`, and
    `graylog_regex_unsupported` need the Graylog dialect and are left to the analysis engine. Cron
    expressions are checked for their field count only.
    """
    errors: list[CheckError] = []
    base = "configurations.graylog"
    query = block.get("query")
    if not isinstance(query, str) or not query.strip():
        errors.append(CheckError("graylog_query_blank", "query is a non-blank string", f"{base}.query"))
    for key in GRAYLOG_LIST_FIELDS:
        if not _graylog_list_ok(block.get(key)):
            errors.append(CheckError("graylog_list_shape", f"{key} is a string or a list of distinct non-blank strings", f"{base}.{key}"))
    schedule = block.get("schedule")
    if schedule is not None:
        errors.extend(_graylog_schedule(schedule, f"{base}.schedule"))
    aggregation = block.get("aggregation")
    limit = block.get("event_limit")
    if limit is not None and (
        isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000 or aggregation is not None
    ):
        errors.append(CheckError("graylog_event_limit", "event_limit is 1-1000, on a filter only", f"{base}.event_limit"))
    if aggregation is not None:
        errors.extend(_graylog_aggregation(aggregation, f"{base}.aggregation"))
    fields = block.get("event_fields")
    names: set[str] = set()
    if fields is not None:
        if not isinstance(fields, dict):
            errors.append(CheckError("graylog_event_field", "event_fields is a map", f"{base}.event_fields"))
        else:
            for name, value in fields.items():
                path = f"{base}.event_fields.{name}"
                if not isinstance(name, str) or not GRAYLOG_FIELD.fullmatch(name):
                    errors.append(CheckError("graylog_event_field", f"{name!r} is not a field name", path))
                elif graylog_event_field_kind(value) is None:
                    errors.append(CheckError("graylog_event_field", "a field name, a ${...} template, {template}, or {lookup}", path))
                else:
                    names.add(name)
    key = graylog_list(block.get("event_key"))
    if isinstance(key, list) and _graylog_list_ok(key):
        missing = [item for item in key if item not in names]
        if missing:
            errors.append(CheckError("graylog_event_key", f"not event fields: {', '.join(missing)}", f"{base}.event_key"))
    priority = block.get("priority")
    if priority is not None and priority not in GRAYLOG_PRIORITIES:
        errors.append(CheckError("graylog_priority", f"{priority!r} is not one of {', '.join(GRAYLOG_PRIORITIES)}", f"{base}.priority"))
    return errors


def _graylog_schedule(schedule: Any, path: str) -> list[CheckError]:
    if not isinstance(schedule, dict):
        return [CheckError("graylog_schedule", "schedule is a map", path)]
    errors: list[CheckError] = []
    every, cron = schedule.get("every"), schedule.get("cron")
    if every is not None and cron is not None:
        errors.append(CheckError("graylog_schedule", "every and cron are exclusive", path))
    for key in ("every", "window"):
        if schedule.get(key) is not None and not duration_seconds(schedule[key]):
            errors.append(CheckError("graylog_schedule", f"{key} is a duration greater than zero", f"{path}.{key}"))
    if cron is not None:
        if not _graylog_cron_ok(cron):
            errors.append(CheckError("graylog_schedule", "cron is a Quartz expression of 6 or 7 fields", f"{path}.cron"))
        if schedule.get("window") is None:
            errors.append(CheckError("graylog_schedule", "window is required with cron", f"{path}.window"))
    timezone = schedule.get("timezone")
    if timezone is not None:
        try:
            from zoneinfo import ZoneInfo

            ZoneInfo(timezone)
        except Exception:  # noqa: BLE001 - any failure means not an IANA zone name
            errors.append(CheckError("graylog_schedule", f"{timezone!r} is not an IANA time zone", f"{path}.timezone"))
    return errors


def _graylog_aggregation(aggregation: Any, path: str) -> list[CheckError]:
    if not isinstance(aggregation, dict) or not isinstance(aggregation.get("condition"), str):
        return [CheckError("graylog_aggregation", "aggregation needs a condition", path)]
    errors: list[CheckError] = []
    group_by = aggregation.get("group_by")
    if not _graylog_list_ok(group_by):
        errors.append(CheckError("graylog_list_shape", "group_by is a string or a list of distinct non-blank strings", f"{path}.group_by"))
    else:
        bad = [item for item in graylog_list(group_by) or [] if not GRAYLOG_FIELD.fullmatch(item)]
        if bad:
            errors.append(CheckError("graylog_field_name", f"not field names: {', '.join(bad)}", f"{path}.group_by"))
    try:
        parse_graylog_condition(aggregation["condition"])
    except GraylogConditionError as exc:
        errors.append(CheckError("graylog_aggregation", str(exc), f"{path}.condition"))
    return errors


# --- Google SecOps and YARA-L (specs/platforms/google-secops-1.0.md, specs/languages/yara-l-1.0.md) ---

YARAL_KEYWORDS = frozenset(
    {
        "rule", "meta", "events", "match", "outcome", "condition", "options", "dedup", "order", "limit",
        "select", "unselect", "and", "or", "not", "nocase", "in", "regex", "cidr", "any", "all", "over",
        "by", "before", "after", "if", "of", "true", "false", "asc", "desc", "setup", "export", "stage",
    }
)
YARAL_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# Every section label, rule and search (yara-l-1.0.md#sections). A label inside a block's section text is yaral_section_header.
YARAL_SECTION_ORDER = (
    "meta", "setup", "events", "match", "outcome", "condition", "options", "export",
    "dedup", "order", "limit", "select", "unselect",
)
# Window kind -> maximum minutes under the rule profile.
YARAL_RULE_WINDOW_MAX = {"over": 14 * 1440, "by": 72 * 60}
YARAL_SECTION_LABEL = re.compile(r"^\s*(" + "|".join(YARAL_SECTION_ORDER) + r")\s*:", re.IGNORECASE)
YARAL_RULE_HEADER = re.compile(r"^\s*rule\s+[A-Za-z_][A-Za-z0-9_]*\s*\{?", re.IGNORECASE)
SECOPS_SEVERITIES = frozenset({"Info", "Low", "Medium", "High", "Critical"})
SECOPS_RUN_FREQUENCIES = frozenset({"LIVE", "LIVE_CUSTOMIZABLE", "HOURLY_CUSTOMIZABLE", "DAILY"})
SECOPS_CUSTOMIZABLE = frozenset({"LIVE_CUSTOMIZABLE", "HOURLY_CUSTOMIZABLE"})
SECOPS_DERIVED_META = frozenset(
    {"author", "description", "severity", "priority", "technique", "opentide_uuid", "opentide_version"}
)
SECOPS_DURATION = re.compile(r"^[1-9][0-9]*[smhd]$")


def yaral_code_lines(text: str) -> list[str]:
    """The text's lines with comments and string, raw-string, and regex literal contents blanked.

    A section scanner, not a parser: it keeps line numbers and columns so a label or a keyword
    inside a comment or a literal never counts.
    """
    out: list[str] = []
    in_block = False
    for line in text.replace("\r\n", "\n").split("\n"):
        buf: list[str] = []
        i = 0
        quote: str | None = None
        while i < len(line):
            ch = line[i]
            if in_block:
                if line.startswith("*/", i):
                    in_block = False
                    buf.append("  ")
                    i += 2
                    continue
                buf.append(" ")
            elif quote:
                if quote == '"' and ch == "\\" and i + 1 < len(line):
                    buf.append("  ")
                    i += 2
                    continue
                if ch == quote:
                    quote = None
                    buf.append(ch)
                else:
                    buf.append(" ")
            elif line.startswith("//", i):
                break
            elif line.startswith("/*", i):
                in_block = True
                buf.append("  ")
                i += 2
                continue
            elif ch in "\"`":
                quote = ch
                buf.append(ch)
            else:
                buf.append(ch)
            i += 1
        out.append("".join(buf))
    return out


def yaral_sections(text: str) -> list[tuple[str, int, list[str]]]:
    """(section, line index, content lines) in text order. Content before the first label is 'events' in a search."""
    lines = yaral_code_lines(text)
    sections: list[tuple[str, int, list[str]]] = []
    for index, line in enumerate(lines):
        found = YARAL_SECTION_LABEL.match(line)
        if found:
            rest = line[found.end():]
            sections.append((found.group(1).lower(), index, [rest] if rest.strip() else []))
        elif sections:
            sections[-1][2].append(line)
    return sections


YARAL_TEXT_SECTIONS = ("setup", "events", "outcome", "condition", "export")
YARAL_SECTION_KEYS = ("setup", "events", "match", "outcome", "condition", "options", "export")
YARAL_VARIABLE = re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$")
YARAL_WINDOW_VALUE = re.compile(r"^([1-9][0-9]*)([mhd])$")
YARAL_MATCH_TYPES = {"hop": "over", "tumbling": "by", "sliding": "over"}
YARAL_MATCH_FIELDS = frozenset({"group_by", "window", "type", "pivot", "direction"})


def validate_yaral_match(match: Any, path: str) -> list[CheckError]:
    """YaraLMatch: yaral_match_shape and yaral_match_window (yara-l-1.0.md#yaralmatch)."""
    if not isinstance(match, dict):
        return [CheckError("yaral_match_shape", "match is an object with group_by and window", path)]
    errors: list[CheckError] = []
    unknown = sorted(set(match) - YARAL_MATCH_FIELDS)
    if unknown:
        errors.append(CheckError("yaral_match_shape", f"unknown match keys: {', '.join(map(str, unknown))}", path))
    group_by = match.get("group_by")
    if (
        not isinstance(group_by, list)
        or not group_by
        or not all(isinstance(name, str) and YARAL_VARIABLE.match(name) for name in group_by)
        or len(set(group_by)) != len(group_by)
    ):
        errors.append(CheckError("yaral_match_shape", "group_by is a non-empty list of distinct $placeholders", f"{path}.group_by"))
    kind = match.get("type", "hop")
    if kind not in YARAL_MATCH_TYPES:
        errors.append(CheckError("yaral_match_shape", f"{kind!r} is not hop, tumbling, or sliding", f"{path}.type"))
    sliding = kind == "sliding"
    pivot, direction = match.get("pivot"), match.get("direction")
    if sliding and not (isinstance(pivot, str) and YARAL_VARIABLE.match(pivot) and direction in ("before", "after")):
        errors.append(CheckError("yaral_match_shape", "a sliding window needs pivot ($event) and direction (before or after)", path))
    if not sliding and (pivot is not None or direction is not None):
        errors.append(CheckError("yaral_match_shape", "pivot and direction belong to a sliding window", path))
    window = match.get("window")
    found = YARAL_WINDOW_VALUE.match(window) if isinstance(window, str) else None
    if found is None:
        errors.append(CheckError("yaral_match_window", f"{window!r} is not a duration in m, h, or d", f"{path}.window"))
    else:
        minutes = int(found.group(1)) * {"m": 1, "h": 60, "d": 1440}[found.group(2)]
        limit = YARAL_RULE_WINDOW_MAX["by" if kind == "tumbling" else "over"]
        if minutes > limit:
            bound = "72h" if kind == "tumbling" else "14d"
            errors.append(CheckError("yaral_match_window", f"{window}: a {kind} window is at most {bound}", f"{path}.window"))
    return errors


def validate_yaral_options(options: Any, path: str) -> list[CheckError]:
    """YaraLOptions: yaral_option (yara-l-1.0.md#yaraloptions)."""
    if not isinstance(options, dict):
        return [CheckError("yaral_option", "options is an object", path)]
    errors: list[CheckError] = []
    for key, value in options.items():
        if key == "allow_zero_values" and isinstance(value, bool):
            continue
        if key == "suppression_window" and isinstance(value, str) and YARAL_WINDOW_VALUE.match(value):
            continue
        errors.append(CheckError("yaral_option", f"{key}: {value!r} is not allow_zero_values (boolean) or suppression_window (duration)", f"{path}.{key}"))
    return errors


def validate_yaral_sections(block: dict[str, Any], base: str) -> list[CheckError]:
    """The YARA-L codes a block's YaraLSections can be checked for without a parser (yara-l-1.0.md#yaralsections)."""
    errors: list[CheckError] = []
    for required in ("events", "condition"):
        if required not in block:
            errors.append(CheckError("yaral_section_missing", f"a rule needs {required}", f"{base}.{required}"))
    for key in YARAL_TEXT_SECTIONS:
        if key not in block:
            continue
        path = f"{base}.{key}"
        text = block[key]
        if text is None or (isinstance(text, str) and not text.strip()):
            hint = "; a plain scalar starting with # is a YAML comment, so write the text as a block scalar (|)"
            errors.append(CheckError("yaral_section_empty", f"{key} has no text{hint}", path))
            continue
        if not isinstance(text, str):
            errors.append(CheckError("yaral_section_empty", f"{key} is YARA-L text, not a YAML {type(text).__name__}", path))
            continue
        lines = yaral_code_lines(text)
        header = any(YARAL_RULE_HEADER.match(line) or YARAL_SECTION_LABEL.match(line) for line in lines)
        if header or any(line.strip() in ("{", "}") for line in lines):
            errors.append(CheckError("yaral_section_header", f"{key} holds a section label or a rule header; each section is its own key", path))
    if "match" in block:
        errors.extend(validate_yaral_match(block["match"], f"{base}.match"))
    if "options" in block:
        errors.extend(validate_yaral_options(block["options"], f"{base}.options"))
    return errors


def render_yaral_match(match: dict[str, Any]) -> str:
    """The match: line deploy writes from a YaraLMatch."""
    kind = match.get("type", "hop")
    text = f"{', '.join(match['group_by'])} {YARAL_MATCH_TYPES[kind]} {match['window']}"
    return f"{text} {match['direction']} {match['pivot']}" if kind == "sliding" else text


def validate_google_secops_block(block: dict[str, Any]) -> list[CheckError]:
    """The platform::google_secops::1.0 constraint codes that need no YARA-L parser.

    specs/platforms/google-secops-1.0.md#constraints. The workspace check `google_secops_name_duplicate`
    and the YARA-L codes beyond the section scanner are left to opentide and the analysis engine.
    """
    base = "configurations.google_secops"
    errors: list[CheckError] = []
    if block.get("status") is None:
        errors.append(CheckError("missing_field", "status is required on a google_secops block", f"{base}.status"))
    name = block.get("name")
    if isinstance(name, str) and name and (not YARAL_IDENTIFIER.match(name) or name.lower() in YARAL_KEYWORDS):
        errors.append(CheckError("google_secops_rule_name", f"{name!r} is not a YARA-L rule name", f"{base}.name"))
    for key in ("severity", "priority"):
        value = block.get(key)
        if value is not None and value not in SECOPS_SEVERITIES:
            errors.append(CheckError("google_secops_severity", f"{value!r} is not Info, Low, Medium, High, or Critical", f"{base}.{key}"))
    frequency = block.get("run_frequency")
    if frequency is not None and frequency not in SECOPS_RUN_FREQUENCIES:
        errors.append(CheckError("google_secops_run_frequency", f"{frequency!r} is not LIVE, LIVE_CUSTOMIZABLE, HOURLY_CUSTOMIZABLE, or DAILY", f"{base}.run_frequency"))
    schedule = block.get("schedule")
    if schedule is not None:
        if frequency not in SECOPS_CUSTOMIZABLE:
            errors.append(CheckError("google_secops_schedule", "schedule needs run_frequency LIVE_CUSTOMIZABLE or HOURLY_CUSTOMIZABLE", f"{base}.schedule"))
        if isinstance(schedule, dict):
            adjustment = schedule.get("late_arriving_data_adjustment")
            if adjustment is not None and not (isinstance(adjustment, str) and SECOPS_DURATION.match(adjustment)):
                errors.append(CheckError("google_secops_schedule", f"{adjustment!r} is not a positive duration", f"{base}.schedule.late_arriving_data_adjustment"))
    meta = block.get("meta")
    if isinstance(meta, dict):
        for key, value in meta.items():
            bad_key = not isinstance(key, str) or not YARAL_IDENTIFIER.match(key) or key.lower() in YARAL_KEYWORDS
            if bad_key or key in SECOPS_DERIVED_META or not isinstance(value, str):
                errors.append(CheckError("google_secops_meta_key", f"{key!r}: an identifier that deploy does not derive, with a string value", f"{base}.meta.{key}"))
    if "query" in block:
        errors.append(CheckError("unknown_key", "query is not a google_secops key: write events, match, outcome, condition, and options", f"{base}.query"))
    errors.extend(validate_yaral_sections(block, base))
    return errors


EXABEAM_BLOCK_KEYS = frozenset(
    {
        "enabled", "name", "schema", "status", "flags", "tenants", "contributors", "exclusions",
        "sequences", "correlation", "severity", "outcome", "email", "suppression", "delay", "schedule", "test_mode",
    }
)
EXABEAM_FUNCTIONS = ("count", "unique_count", "value", "max", "min", "sum", "average")
EXABEAM_NUMERIC_OPERATORS = ("more_than", "less_than")
EXABEAM_VALUE_OPERATORS = ("in", "not_in")
EXABEAM_SEVERITIES = ("none", "low", "medium", "high", "critical")
EXABEAM_OUTCOMES = ("alert", "case", "none")
EXABEAM_WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_EXABEAM_DURATION = re.compile(r"([1-9][0-9]*)([mhdw])")
_EXABEAM_TIME = re.compile(r"([01]?[0-9]|2[0-3]):[0-5][0-9]Z")
_EXABEAM_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
EXABEAM_SEQUENCE_KEYS = frozenset({"query", "name", "threshold", "group_by"})
EXABEAM_THRESHOLD_KEYS = frozenset({"function", "field", "operator", "value", "within"})


def _present(mapping: dict[str, Any]) -> dict[str, Any]:
    """`mapping` without its null keys: specs/platforms/exabeam-1.0.md treats null as absent at every level."""
    return {k: v for k, v in mapping.items() if v is not None}


def _unknown_keys(mapping: dict[str, Any], allowed: frozenset[str] | set[str], path: str) -> list[CheckError]:
    return [
        CheckError("unknown_field", f"{key!r} is not a key here", f"{path}.{key}")
        for key in sorted(set(mapping) - set(allowed), key=str)
    ]


def exabeam_duration(value: Any, units: str) -> tuple[int, str] | None:
    """(number, unit letter) for a specs/platforms/exabeam-1.0.md#durations value whose unit is in `units`."""
    if not isinstance(value, str):
        return None
    m = _EXABEAM_DURATION.fullmatch(value)
    if not m or m.group(2) not in units:
        return None
    return int(m.group(1)), m.group(2)


def _exabeam_group_by(value: Any, *, allow_empty: bool) -> bool:
    if not isinstance(value, list) or len(value) > 3 or (not value and not allow_empty):
        return False
    return all(isinstance(v, str) and v.strip() for v in value) and len(set(value)) == len(value)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _exabeam_threshold_errors(threshold: Any, path: str) -> list[CheckError]:
    if not isinstance(threshold, dict):
        return [CheckError("exabeam_threshold_function", "threshold has function, field, operator, value, within", path)]
    errors = _unknown_keys(threshold, EXABEAM_THRESHOLD_KEYS, path)
    threshold = _present(threshold)
    function = threshold.get("function")
    field_name = threshold.get("field")
    if function not in EXABEAM_FUNCTIONS:
        errors.append(CheckError("exabeam_threshold_function", f"{function!r} is not an Exabeam function", path))
        return errors
    if field_name is not None and not (isinstance(field_name, str) and field_name.strip()):
        errors.append(CheckError("exabeam_threshold_function", "field is a non-blank string", path))
    if field_name is None and function != "count":
        errors.append(CheckError("exabeam_threshold_function", f"{function} reads a field: set field", path))
    operator = threshold.get("operator")
    allowed = EXABEAM_VALUE_OPERATORS if function == "value" else EXABEAM_NUMERIC_OPERATORS
    if operator not in allowed:
        errors.append(CheckError("exabeam_threshold_operator", f"{function} takes {', '.join(allowed)}", path))
        return errors
    value = threshold.get("value")
    integral = function in ("count", "unique_count")

    def number_ok(v: Any) -> bool:
        return _is_number(v) and (not integral or (isinstance(v, int) and v >= 0))

    if operator in ("more_than", "less_than"):
        ok = number_ok(value)
    else:  # in, not_in
        ok = isinstance(value, list) and bool(value) and all(
            (isinstance(v, str) and v.strip() and "," not in v) or _is_number(v) for v in value
        )
    if not ok:
        errors.append(CheckError("exabeam_threshold_value", f"value does not fit {operator}", path))
    if exabeam_duration(threshold.get("within"), "mhd") is None:
        errors.append(CheckError("exabeam_duration", "within is a whole number of m, h, or d", f"{path}.within"))
    return errors


def _exabeam_schedule_errors(schedule: Any, base: str) -> list[CheckError]:
    if not isinstance(schedule, list) or not schedule:
        return [CheckError("exabeam_schedule", "schedule is a non-empty list of recurrences", f"{base}.schedule")]
    errors: list[CheckError] = []
    day_keys = {"day": set(), "week": {"days"}, "month": {"days", "last_day"}, "days": {"first", "last"}}
    for index, rec in enumerate(schedule):
        path = f"{base}.schedule.{index}"
        if not isinstance(rec, dict):
            errors.append(CheckError("exabeam_schedule", "a recurrence is an object", path))
            continue
        errors.extend(_unknown_keys(rec, {"every", "from", "to", "days", "last_day", "first", "last"}, path))
        rec = _present(rec)
        if rec.get("every") not in day_keys:
            errors.append(CheckError("exabeam_schedule", "every is day, week, month, or days", path))
            continue
        every = rec["every"]
        extra = set(rec) & {"days", "last_day", "first", "last"} - day_keys[every]
        times = all(isinstance(rec.get(k), str) and _EXABEAM_TIME.fullmatch(rec[k]) for k in ("from", "to"))
        ok = times and not extra
        if every == "week":
            days = rec.get("days")
            ok = ok and isinstance(days, list) and bool(days) and len(set(days)) == len(days) and all(d in EXABEAM_WEEKDAYS for d in days)
        elif every == "month":
            days = rec.get("days")
            last = rec.get("last_day", False)
            ok = ok and isinstance(last, bool) and (days is not None or last)
            if days is not None:
                ok = ok and isinstance(days, list) and bool(days) and len(set(days)) == len(days) and all(
                    isinstance(d, int) and not isinstance(d, bool) and 1 <= d <= 31 for d in days
                )
        elif every == "days":
            ok = ok and rec.get("first") in EXABEAM_WEEKDAYS and rec.get("last") in EXABEAM_WEEKDAYS
        if not ok:
            errors.append(CheckError("exabeam_schedule", f"an invalid {every} recurrence", path))
    return errors


def validate_exabeam_block(block: dict[str, Any], rule_name: Any = None) -> list[CheckError]:
    """The platform::exabeam::1.0 constraint codes, plus the language's errors on every sequence query.

    specs/platforms/exabeam-1.0.md#constraints. Every constraint code is applied but the workspace
    check `exabeam_name_duplicate`; advisories (`exabeam_advisories`) are separate warnings.
    """
    from exabeam_language import analyze  # local import: the checker lives beside this module

    base = "configurations.exabeam"
    errors: list[CheckError] = []
    for key in sorted(set(block) - EXABEAM_BLOCK_KEYS):
        if key in ("rule_id", "rule_id_bundle") or key.startswith("rule_id::"):
            errors.append(CheckError("external_id_in_rule", "the Exabeam rule id lives in deployment state", f"{base}.{key}"))
        else:
            errors.append(CheckError("unknown_field", f"{key!r} is not a platform::exabeam::1.0 key", f"{base}.{key}"))
    block = _present(block)
    sequences = block.get("sequences")
    if not isinstance(sequences, list) or not sequences:
        errors.append(CheckError("exabeam_sequences", "sequences is a non-empty list", f"{base}.sequences"))
        sequences = []
    for index, seq in enumerate(sequences):
        path = f"{base}.sequences.{index}"
        if not isinstance(seq, dict):
            errors.append(CheckError("exabeam_sequences", "a sequence is an object with query, name, threshold, group_by", path))
            continue
        errors.extend(_unknown_keys(seq, EXABEAM_SEQUENCE_KEYS, path))
        seq = _present(seq)
        query = seq.get("query")
        analysis = None
        if not isinstance(query, str) or not query.strip():
            errors.append(CheckError("exabeam_sequences", "query is a non-blank string", f"{path}.query"))
        else:
            analysis = analyze(query, "rule")
            for diag in analysis.errors:
                errors.append(CheckError(diag.code, diag.message, f"{path}.query"))
        if "group_by" in seq and not _exabeam_group_by(seq["group_by"], allow_empty=False):
            errors.append(CheckError("exabeam_group_by", "one to three distinct non-blank fields", f"{path}.group_by"))
        if "threshold" in seq:
            errors.extend(_exabeam_threshold_errors(seq["threshold"], f"{path}.threshold"))
            if analysis is not None and analysis.context_tables:
                errors.append(
                    CheckError("exabeam_context_table_trigger", "a context table lookup triggers on any match", f"{path}.threshold")
                )
    correlation = block.get("correlation")
    if len(sequences) >= 2 and correlation is None:
        errors.append(CheckError("exabeam_correlation", "two or more sequences need correlation", f"{base}.correlation"))
    elif len(sequences) == 1 and correlation is not None:
        errors.append(CheckError("exabeam_correlation", "one sequence has no correlation", f"{base}.correlation"))
    elif correlation is not None:
        if not isinstance(correlation, dict):
            errors.append(CheckError("exabeam_correlation", "correlation has within and group_by", f"{base}.correlation"))
        else:
            errors.extend(_unknown_keys(correlation, {"within", "group_by"}, f"{base}.correlation"))
            correlation = _present(correlation)
            if exabeam_duration(correlation.get("within"), "mhd") is None:
                errors.append(CheckError("exabeam_duration", "within is a whole number of m, h, or d", f"{base}.correlation.within"))
            if "group_by" in correlation and not _exabeam_group_by(correlation["group_by"], allow_empty=True):
                errors.append(CheckError("exabeam_group_by", "up to three distinct non-blank fields", f"{base}.correlation.group_by"))
    severity = block.get("severity")
    if severity is not None and severity not in EXABEAM_SEVERITIES:
        errors.append(CheckError("exabeam_severity", f"{severity!r} is not {', '.join(EXABEAM_SEVERITIES)}", f"{base}.severity"))
    outcome = block.get("outcome")
    if outcome is not None and outcome not in EXABEAM_OUTCOMES:
        errors.append(CheckError("exabeam_outcome", f"{outcome!r} is not alert, case, or none", f"{base}.outcome"))
    email = block.get("email")
    if isinstance(email, dict):
        errors.extend(_unknown_keys(email, {"recipients", "subject", "attach_csv"}, f"{base}.email"))
        email = _present(email)
    if email is not None:
        recipients = email.get("recipients") if isinstance(email, dict) else None
        subject = email.get("subject") if isinstance(email, dict) else None
        if (
            not isinstance(email, dict)
            or not isinstance(recipients, list)
            or not recipients
            or len(set(map(str, recipients))) != len(recipients)
            or not all(isinstance(r, str) and _EXABEAM_EMAIL.fullmatch(r) for r in recipients)
            or (subject is not None and not (isinstance(subject, str) and subject.strip()))
            or not isinstance(email.get("attach_csv", False), bool)
        ):
            errors.append(CheckError("exabeam_email", "recipients is a non-empty list of distinct addresses", f"{base}.email"))
    suppression = block.get("suppression")
    if suppression is not None:
        if not isinstance(suppression, dict):
            errors.append(CheckError("exabeam_duration", "suppression has for and group_by", f"{base}.suppression.for"))
        else:
            errors.extend(_unknown_keys(suppression, {"for", "group_by"}, f"{base}.suppression"))
            suppression = _present(suppression)
            if exabeam_duration(suppression.get("for"), "mhdw") is None:
                errors.append(CheckError("exabeam_duration", "for is a whole number of m, h, d, or w", f"{base}.suppression.for"))
            if "group_by" in suppression and not _exabeam_group_by(suppression["group_by"], allow_empty=False):
                errors.append(CheckError("exabeam_group_by", "one to three distinct non-blank fields", f"{base}.suppression.group_by"))
    if "delay" in block:
        parsed = exabeam_duration(block["delay"], "mh")
        minutes = parsed[0] * (60 if parsed[1] == "h" else 1) if parsed else 0
        if not 7 <= minutes <= 180:
            errors.append(CheckError("exabeam_duration", "delay is 7 to 180 minutes", f"{base}.delay"))
    if "schedule" in block:
        errors.extend(_exabeam_schedule_errors(block["schedule"], base))
    name = block.get("name") or rule_name
    if isinstance(name, str) and len(name) > 128:
        errors.append(CheckError("exabeam_name_length", "the Exabeam rule name is at most 128 characters", f"{base}.name"))
    return errors


_EXABEAM_MINUTES = {"m": 1, "h": 60, "d": 1440}


def exabeam_advisories(block: dict[str, Any]) -> list[CheckError]:
    """specs/platforms/exabeam-1.0.md#advisories: warnings that never reject a block."""
    found: list[CheckError] = []
    base = "configurations.exabeam"
    block = _present(block)
    if block.get("outcome") == "none" and "email" not in block:
        found.append(CheckError("exabeam_outcome_silent", "outcome none and no email", f"{base}.outcome"))
    correlation = block.get("correlation")
    sequences = block.get("sequences")
    if isinstance(correlation, dict) and isinstance(sequences, list) and len(sequences) >= 2:
        window = exabeam_duration(correlation.get("within"), "mhd")
        needed = len(sequences) - 1  # one minute between consecutive sequences
        for seq in sequences:
            threshold = seq.get("threshold") if isinstance(seq, dict) else None
            if threshold is None:
                needed += 1  # an any-match sequence evaluates for one minute
                continue
            within = exabeam_duration(threshold.get("within"), "mhd") if isinstance(threshold, dict) else None
            if within is None:
                return found  # a constraint error; no advisory on top of it
            needed += within[0] * _EXABEAM_MINUTES[within[1]]
        if window is not None and window[0] * _EXABEAM_MINUTES[window[1]] <= needed:
            found.append(
                CheckError(
                    "exabeam_correlation_window",
                    f"correlation.within is not more than the {needed} minutes the ordered sequences need",
                    f"{base}.correlation.within",
                )
            )
    return found


# --- platform::datadog::1.0 (specs/platforms/datadog-1.0.md#constraints) ------------------------------

DATADOG_BLOCK_KEYS = frozenset(
    {
        "enabled", "name", "schema", "status", "flags", "tenants", "contributors", "exclusions",
        "queries", "detection", "cases", "signal", "message", "tags", "schedule", "calculated_fields",
    }
)
DATADOG_QUERY_KEYS = frozenset(
    {"query", "name", "from", "group_by", "keep_missing_groups", "count_distinct", "sum", "max", "new_value", "location", "rules"}
)
DATADOG_DETECTION_KEYS = frozenset(
    {
        "method", "window", "learning", "learning_threshold", "forget_after", "bucket", "tolerance",
        "baseline_user_locations", "detect_ip_transitions", "signal_title", "default_severity", "default_notify", "steps",
    }
)
DATADOG_CASE_KEYS = frozenset({"name", "condition", "severity", "notify", "query"})
DATADOG_STEP_KEYS = frozenset({"name", "condition", "window", "within"})
DATADOG_SCHEDULE_KEYS = frozenset({"rrule", "timezone", "start"})
DATADOG_CALCULATED_FIELD_KEYS = frozenset({"name", "expression"})
DATADOG_RRULE_FREQS = ("SECONDLY", "MINUTELY", "HOURLY", "DAILY", "WEEKLY", "MONTHLY", "YEARLY")
DATADOG_RRULE_KEYS = (
    "FREQ", "UNTIL", "COUNT", "INTERVAL", "BYSECOND", "BYMINUTE", "BYHOUR", "BYDAY", "BYMONTHDAY", "BYYEARDAY",
    "BYWEEKNO", "BYMONTH", "BYSETPOS", "WKST",
)
DATADOG_STEPS = (2, 10)
DATADOG_CALCULATED_FIELD_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.\-]*\Z")
DATADOG_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
DATADOG_START = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\Z")
DATADOG_SIGNAL_KEYS = frozenset(
    {"group_by", "keep_alive", "max_duration", "downgrade_non_production", "group_in_notification_title"}
)
DATADOG_WINDOWS = {
    "0": 0, "1m": 60, "5m": 300, "10m": 600, "15m": 900, "30m": 1800,
    "1h": 3600, "2h": 7200, "3h": 10800, "6h": 21600, "12h": 43200, "1d": 86400,
}
DATADOG_BUCKETS = {"5m": 300, "10m": 600, "15m": 900, "30m": 1800, "1h": 3600, "3h": 10800}
DATADOG_ANOMALY_LEARNING = {"1h": 1, "6h": 6, "12h": 12, "1d": 24, "2d": 48, "7d": 168, "14d": 336}
DATADOG_ANOMALY_WINDOW = "30m"
DATADOG_ANOMALY_PERCENTILES = ("0.95", "0.99", "0.995", "0.999")
DATADOG_LEARNING_THRESHOLDS = (0, 1)
DATADOG_LOCATION = "@network.client.geoip"
DATADOG_METHODS = ("threshold", "new_value", "anomaly", "impossible_travel", "third_party", "sequence")
DATADOG_METHOD_KEYS = {
    "threshold": (),
    "new_value": ("learning", "learning_threshold", "forget_after"),
    "anomaly": ("learning", "bucket", "tolerance"),
    "impossible_travel": ("learning", "baseline_user_locations", "detect_ip_transitions"),
    "third_party": ("signal_title", "default_severity", "default_notify"),
    "sequence": ("steps",),
}
DATADOG_METHOD_OPTIONS = (
    "learning", "learning_threshold", "forget_after", "bucket", "tolerance", "baseline_user_locations", "detect_ip_transitions",
    "signal_title", "default_severity", "default_notify", "steps",
)
DATADOG_MEASURES = ("count_distinct", "sum", "max", "new_value")
DATADOG_SEVERITIES = ("info", "low", "medium", "high", "critical")
DATADOG_SOURCES = ("logs", "audit", "events", "signals")
DATADOG_DEFAULTS = {"method": "threshold", "window": "5m", "keep_alive": "1h", "max_duration": "1d", "new_value_learning": "1d"}
DATADOG_QUERY_NAME = re.compile(r"[a-z][a-z0-9_]*\Z")
DATADOG_TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-:./]*\Z")
_DATADOG_CONDITION_TOKEN = re.compile(r"\s*(?:(&&|\|\|)|(>=|<=|>|<)|([0-9][0-9.]*)|([A-Za-z0-9_]+)|([()])|(\S))")
_DATADOG_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?\Z")


def datadog_window(value: Any) -> int | None:
    """Seconds for a window-valued key (`detection.window`, `signal.keep_alive`, `signal.max_duration`): a listed string, or the number 0."""
    if value == 0 and not isinstance(value, bool):
        return 0
    return DATADOG_WINDOWS.get(value) if isinstance(value, str) else None


def datadog_days(value: Any, low: int) -> int | None:
    """Whole days, `<n>d` with low <= n <= 30, no sign and no leading zero but `0d`."""
    if not isinstance(value, str) or not re.fullmatch(r"(0|[1-9][0-9]*)d", value):
        return None
    number = int(value[:-1])
    return number if low <= number <= 30 else None


def datadog_query_name(index: int) -> str:
    """The name an unnamed query goes by: a, b, … by position, then q26, q27, …"""
    return chr(ord("a") + index) if index < 26 else f"q{index}"


def datadog_query_names(block: dict[str, Any]) -> list[str]:
    queries = block.get("queries")
    names = []
    for index, query in enumerate(queries if isinstance(queries, list) else []):
        name = query.get("name") if isinstance(query, dict) else None
        names.append(name if isinstance(name, str) else datadog_query_name(index))
    return names


def datadog_tag_problem(tag: str) -> str | None:
    """Why Datadog would refuse a tag, if it would (specs/platforms/datadog-1.0.md#constraints): case is kept."""
    if len(tag) > 200:
        return f"{tag[:24]!r} is {len(tag)} characters, more than 200"
    if not DATADOG_TAG.match(tag):
        return f"{tag!r} does not start with a letter or a digit, or holds a character other than ASCII letters, digits, _, -, :, . or /"
    if tag.endswith(":"):
        return f"{tag!r} ends with ':': give the key its value"
    return None


def parse_datadog_condition(text: str) -> tuple[list[tuple[str, str, str]], list[str]]:
    """specs/platforms/datadog-1.0.md#the-condition-grammar: (comparisons, operators), or ValueError.

    Each comparison is (query, operator, right side: a number or a query name). Each operator is
    `&&`, `||` or `THEN`, with `(` and `)` kept in place so a caller can tell the groups apart.
    """
    tokens: list[tuple[str, str]] = []
    at = 0
    while at < len(text):
        match = _DATADOG_CONDITION_TOKEN.match(text, at)
        if match is None:  # only trailing whitespace is left
            break
        at = match.end()
        logic, compare, number, word, paren, other = match.groups()
        if other is not None:
            raise ValueError(f"unexpected {other!r}")
        kind = (
            "logic" if logic else "compare" if compare else "number" if number
            else "paren" if paren else "then" if word == "THEN" else "word"
        )
        tokens.append((kind, match.group(match.lastindex or 0)))
    comparisons: list[tuple[str, str, str]] = []
    operators: list[str] = []
    depth = 0
    thens = 0
    index = 0
    expect_operand = True
    while index < len(tokens):
        kind, value = tokens[index]
        if expect_operand:
            if kind == "paren" and value == "(":
                depth += 1
                operators.append("(")
                index += 1
                continue
            part = tokens[index : index + 3]
            if [k for k, _ in part][:2] != ["word", "compare"] or len(part) < 3 or part[2][0] not in ("number", "word"):
                if part and part[0][0] == "number":
                    raise ValueError("the query name comes first: a > 3, not 3 < a")
                raise ValueError("a comparison is a query name, >, >=, < or <=, and a number or a query name")
            for k, v in (part[0], part[2]):
                if k == "word" and not DATADOG_QUERY_NAME.match(v):
                    raise ValueError(f"{v!r} is not a query name")
                if k == "number" and not _DATADOG_NUMBER.match(v):
                    raise ValueError(f"{v!r} is not a number")
            comparisons.append((part[0][1], part[1][1], part[2][1]))
            index += 3
            expect_operand = False
            continue
        if kind == "paren" and value == ")":
            if depth == 0:
                raise ValueError("a ) closes no (")
            depth -= 1
            operators.append(")")
            index += 1
            continue
        if kind == "logic":
            operators.append(value)
        elif kind == "then":
            if depth:
                raise ValueError("THEN orders two whole conditions, not inside parentheses")
            thens += 1
            if thens > 1:
                raise ValueError("a condition holds at most one THEN")
            operators.append("THEN")
        else:
            raise ValueError("comparisons are joined by &&, || or one THEN (upper case)")
        index += 1
        expect_operand = True
    if expect_operand:
        raise ValueError("the condition ends where a comparison is expected")
    if depth:
        raise ValueError("a ( is not closed")
    return comparisons, operators


def datadog_condition_mixed(operators: list[str]) -> bool:
    """Whether one group (between a pair of parentheses, or either side of THEN) uses both && and ||."""
    stack: list[set[str]] = [set()]
    for operator in operators:
        if operator == "(":
            stack.append(set())
        elif operator == ")":
            if {"&&", "||"} <= stack.pop():
                return True
        elif operator == "THEN":
            if {"&&", "||"} <= stack[-1]:
                return True
            stack[-1] = set()
        else:
            stack[-1].add(operator)
    return any({"&&", "||"} <= group for group in stack)


def _datadog_method_window(detection: dict[str, Any], method: str | None, base: str, errors: list[CheckError]) -> int | None:
    """The window as Datadog holds it: None under new_value (it has none), 30 minutes under anomaly."""
    written = detection.get("window")
    if method in ("new_value", "sequence"):
        if written is not None:
            errors.append(CheckError("datadog_detection_option", f"method: {method} has no window: remove it", f"{base}.detection.window"))
        return None
    if written is None:
        return DATADOG_WINDOWS[DATADOG_ANOMALY_WINDOW if method == "anomaly" else DATADOG_DEFAULTS["window"]]
    window = datadog_window(written)
    if window is None:
        errors.append(CheckError("datadog_duration", f"window is one of {', '.join(DATADOG_WINDOWS)}", f"{base}.detection.window"))
    elif method == "anomaly" and window != DATADOG_WINDOWS[DATADOG_ANOMALY_WINDOW]:
        errors.append(CheckError("datadog_duration", "under anomaly, window is 30m: Datadog stores it whatever is sent", f"{base}.detection.window"))
    return DATADOG_WINDOWS[DATADOG_ANOMALY_WINDOW] if method == "anomaly" else window


def validate_datadog_block(block: dict[str, Any]) -> list[CheckError]:
    """The platform::datadog::1.0 constraint codes (specs/platforms/datadog-1.0.md#constraints).

    Each finding sits at its own field path. `datadog_notification_alias` needs the tenant and is a
    deploy diagnostic; advisories (`datadog_advisories`) are separate warnings; the searches themselves
    are the language's (specs/languages/datadog-1.0.md).
    """
    base = "configurations.datadog"
    errors: list[CheckError] = []
    block = _present(block)
    errors.extend(_unknown_keys(block, DATADOG_BLOCK_KEYS, base))
    if block.get("status") is None:
        errors.append(CheckError("missing_field", "status is required on a datadog block", f"{base}.status"))
    for key in ("queries", "cases"):
        if not isinstance(block.get(key), list) or not block[key]:
            errors.append(CheckError("missing_field", f"{key} is a list of at least one", f"{base}.{key}"))

    # detection
    detection = block.get("detection")
    detection = _present(detection) if isinstance(detection, dict) else {}
    errors.extend(_unknown_keys(detection, DATADOG_DETECTION_KEYS, f"{base}.detection"))
    written = detection.get("method")
    method: str | None = DATADOG_DEFAULTS["method"] if written is None else written if written in DATADOG_METHODS else None
    if method is None:
        errors.append(
            CheckError(
                "datadog_method_unsupported",
                "hardcoded rules are Datadog's own: Datadog creates none for anyone else"
                if written == "hardcoded"
                else f"{written!r} is not a detection method of platform::datadog::1.0",
                f"{base}.detection.method",
            )
        )
    window = _datadog_method_window(detection, method, base, errors)
    if method is not None:
        takes = DATADOG_METHOD_KEYS[method]
        for key in detection:
            if key in DATADOG_METHOD_OPTIONS and key not in takes:
                errors.append(CheckError("datadog_detection_option", f"method: {method} does not take {key}", f"{base}.detection.{key}"))
        if "learning" in detection and "learning" in takes:
            learning = detection["learning"]
            ok = (
                datadog_days(learning, 0) is not None if method == "new_value"
                else learning in DATADOG_ANOMALY_LEARNING if method == "anomaly"
                else datadog_days(learning, 1) is not None
            )
            if not ok:
                errors.append(CheckError("datadog_duration", f"learning is not a {method} learning duration", f"{base}.detection.learning"))
        if method == "new_value":
            forget = detection.get("forget_after")
            if forget is None:
                errors.append(CheckError("datadog_detection_option", "method: new_value needs forget_after, 1d to 30d", f"{base}.detection"))
            elif datadog_days(forget, 1) is None:
                errors.append(CheckError("datadog_duration", "forget_after is 1d to 30d, in whole days", f"{base}.detection.forget_after"))
            elif (learned := datadog_days(detection.get("learning"), 0)) is not None and datadog_days(forget, 1) < learned:  # type: ignore[operator]
                errors.append(CheckError("datadog_detection_option", "forget_after is shorter than learning", f"{base}.detection.forget_after"))
            if "learning_threshold" in detection:
                threshold = detection["learning_threshold"]
                if isinstance(threshold, bool) or threshold not in DATADOG_LEARNING_THRESHOLDS:
                    errors.append(CheckError("datadog_detection_option", "learning_threshold is 0 or 1", f"{base}.detection.learning_threshold"))
                elif "learning" in detection:
                    errors.append(CheckError("datadog_detection_option", "learning and learning_threshold are exclusive", f"{base}.detection.learning_threshold"))
        if method == "anomaly":
            if "bucket" in detection and detection["bucket"] not in DATADOG_BUCKETS:
                errors.append(CheckError("datadog_duration", "bucket is 5m, 10m, 15m, 30m, 1h or 3h", f"{base}.detection.bucket"))
            tolerance = detection.get("tolerance")
            if "tolerance" in detection and (isinstance(tolerance, bool) or not isinstance(tolerance, int) or not 1 <= tolerance <= 5):
                errors.append(CheckError("datadog_detection_option", "tolerance is a whole number, 1 to 5", f"{base}.detection.tolerance"))
        if method == "impossible_travel" and "learning" in detection and detection.get("baseline_user_locations") is False:
            errors.append(CheckError("datadog_detection_option", "learning is the baseline's duration; baseline_user_locations: false turns it off", f"{base}.detection.learning"))
        if method == "sequence" and detection.get("steps") is None:
            errors.append(CheckError("datadog_detection_option", "method: sequence needs steps", f"{base}.detection"))
        if method == "third_party" and "default_severity" in detection and detection["default_severity"] not in DATADOG_SEVERITIES:
            errors.append(CheckError("datadog_severity", f"{detection['default_severity']!r} is not {', '.join(DATADOG_SEVERITIES)}", f"{base}.detection.default_severity"))

    # queries
    names = datadog_query_names(block)
    seen: set[str] = set()
    queries = block.get("queries") if isinstance(block.get("queries"), list) else []
    grouped: set[str] = set()
    for index, query in enumerate(queries):
        path = f"{base}.queries[{index}]"
        if not isinstance(query, dict):
            errors.append(CheckError("invalid_type", "a query is a mapping", path))
            continue
        query = _present(query)
        errors.extend(_unknown_keys(query, DATADOG_QUERY_KEYS, path))
        if not isinstance(query.get("query"), str) or not query["query"].strip():
            errors.append(CheckError("missing_field", "query is a non-blank string", f"{path}.query"))
        if query.get("from", "logs") not in DATADOG_SOURCES:
            errors.append(CheckError("invalid_value", "from is logs, audit, events, or signals", f"{path}.from"))
        group_by = query.get("group_by")
        if isinstance(group_by, list):
            grouped.update(item for item in group_by if isinstance(item, str))
        new_value = query.get("new_value")
        if "name" in query and (not isinstance(query["name"], str) or not DATADOG_QUERY_NAME.match(query["name"])):
            errors.append(CheckError("datadog_query_name", f"{query['name']!r} is not a query name: [a-z][a-z0-9_]*", f"{path}.name"))
        name = names[index]
        if name in seen:
            errors.append(CheckError("datadog_query_name", f"two queries go by the name {name!r}", f"{path}.name" if "name" in query else path))
        seen.add(name)
        measures = [measure for measure in DATADOG_MEASURES if measure in query]
        if len(measures) > 1:
            errors.append(CheckError("datadog_measure", f"a query sets at most one measure; this one sets {' and '.join(measures)}", f"{path}.{measures[1]}"))
        if method == "new_value" and new_value is None:
            errors.append(CheckError("datadog_measure", "method: new_value: every query lists its fields in new_value", path))
        elif method is not None and method != "new_value" and new_value is not None:
            errors.append(CheckError("datadog_measure", f"new_value goes with method: new_value, not {method}", f"{path}.new_value"))
        elif new_value is not None and (not isinstance(new_value, list) or not 1 <= len(new_value) <= 5):
            errors.append(CheckError("datadog_measure", "new_value lists one to 5 fields", f"{path}.new_value"))
        if method == "impossible_travel" and measures:
            errors.append(CheckError("datadog_measure", "impossible_travel measures the distance itself: remove the measure", f"{path}.{measures[0]}"))
        if "location" in query:
            location = query["location"]
            if method is not None and method != "impossible_travel":
                errors.append(CheckError("datadog_measure", f"location goes with method: impossible_travel, not {method}", f"{path}.location"))
            elif not isinstance(location, str) or not location.strip():
                errors.append(CheckError("datadog_measure", "location names a field", f"{path}.location"))
        if method == "third_party":
            for key in query:
                if key not in ("query", "group_by"):
                    errors.append(CheckError("datadog_third_party", f"under third_party a query is a root query: query and group_by only, not {key}", f"{path}.{key}"))
        if "rules" in query:
            rules = query["rules"]
            if query.get("from") != "signals":
                errors.append(CheckError("datadog_rule_reference", "rules goes with from: signals", f"{path}.rules"))
            elif not isinstance(rules, list) or not rules:
                errors.append(CheckError("datadog_rule_reference", "rules lists one or more rule UUIDs", f"{path}.rules"))
            else:
                listed: set[str] = set()
                for at, uuid in enumerate(rules):
                    if not isinstance(uuid, str) or not DATADOG_UUID.match(uuid) or uuid in listed:
                        errors.append(CheckError("datadog_rule_reference", f"{uuid!r} is not a rule UUID, or is listed twice", f"{path}.rules[{at}]"))
                    else:
                        listed.add(uuid)

    # sequence steps
    step_names: list[str] = []
    if method == "sequence" and "steps" in detection:
        steps = detection["steps"]
        spath = f"{base}.detection.steps"
        if not isinstance(steps, list) or not DATADOG_STEPS[0] <= len(steps) <= DATADOG_STEPS[1]:
            errors.append(CheckError("datadog_sequence", "a sequence has two to ten steps", spath))
        stepped: set[str] = set()
        for index, step in enumerate(steps if isinstance(steps, list) else []):
            path = f"{spath}[{index}]"
            if not isinstance(step, dict):
                errors.append(CheckError("invalid_type", "a step is a mapping", path))
                continue
            step = _present(step)
            errors.extend(_unknown_keys(step, DATADOG_STEP_KEYS, path))
            name = step.get("name")
            if not isinstance(name, str) or not DATADOG_QUERY_NAME.match(name) or name in step_names:
                errors.append(CheckError("datadog_sequence", f"{name!r} is not a step name, or names two steps", f"{path}.name"))
            if isinstance(name, str):
                step_names.append(name)
            try:
                comparisons, _ = parse_datadog_condition(step["condition"]) if isinstance(step.get("condition"), str) else (None, None)
                if comparisons is None:
                    raise ValueError("a step's condition is a string")
                for query_name, _, right in comparisons:
                    reads = (query_name,) if right[:1].isdigit() else (query_name, right)
                    for read in reads:
                        if read not in names:
                            raise ValueError(f"{read!r} names no query")
                        stepped.add(read)
                    if right[:1].isdigit() and "." in right:
                        raise ValueError("a step compares with whole numbers")
            except ValueError as exc:
                errors.append(CheckError("datadog_sequence", str(exc), f"{path}.condition"))
            for key in ("window", "within"):
                if key in step and (datadog_window(step[key]) or 0) <= 0:
                    errors.append(CheckError("datadog_duration", f"a step's {key} is 1m to 1d", f"{path}.{key}"))
            if index == 0 and "within" in step:
                errors.append(CheckError("datadog_sequence", "the first step follows no step: remove within", f"{path}.within"))
            elif index > 0 and "within" not in step:
                errors.append(CheckError("datadog_sequence", "every step after the first sets within", path))
            if "window" not in step:
                errors.append(CheckError("missing_field", "a step has a window", f"{path}.window"))
        for index, query in enumerate(queries):
            if names[index] not in stepped:
                named = isinstance(query, dict) and "name" in query
                errors.append(CheckError("datadog_sequence", f"no step's condition uses the query {names[index]!r}", f"{base}.queries[{index}].name" if named else f"{base}.queries[{index}]"))

    # cases
    cases = block.get("cases") if isinstance(block.get("cases"), list) else []
    used: set[str] = set()
    every_condition_read = True
    any_condition = False
    case_names: set[str] = set()
    for index, case in enumerate(cases):
        path = f"{base}.cases[{index}]"
        if not isinstance(case, dict):
            errors.append(CheckError("invalid_type", "a case is a mapping", path))
            continue
        case = _present(case)
        errors.extend(_unknown_keys(case, DATADOG_CASE_KEYS, path))
        if method == "third_party":
            if not isinstance(case.get("query"), str) or not case["query"].strip():
                errors.append(CheckError("datadog_third_party", "under third_party every case has a query", f"{path}.query" if "query" in case else path))
        elif "query" in case:
            errors.append(CheckError("datadog_third_party", f"a case's query goes with method: third_party, not {method}", f"{path}.query"))
        if len(cases) > 1 and method != "third_party":
            label = case.get("name")
            if not isinstance(label, str) or not label.strip():
                errors.append(CheckError("datadog_case_name", "a rule with several cases names each one", f"{path}.name" if "name" in case else path))
            elif label in case_names:
                errors.append(CheckError("datadog_case_name", f"two cases go by the name {label!r}", f"{path}.name"))
            else:
                case_names.add(label)
        if "severity" in case and case["severity"] not in DATADOG_SEVERITIES:
            errors.append(CheckError("datadog_severity", f"{case['severity']!r} is not {', '.join(DATADOG_SEVERITIES)}", f"{path}.severity"))
        if "condition" not in case:
            if method in ("threshold", "sequence"):
                errors.append(CheckError("datadog_condition", f"method: {method} needs a condition on every case", path))
            continue
        if method in ("new_value", "impossible_travel", "third_party"):
            errors.append(CheckError("datadog_condition", f"method: {method} takes no condition", f"{path}.condition"))
            continue
        any_condition = True
        if not isinstance(case["condition"], str):
            every_condition_read = False
            errors.append(CheckError("datadog_condition", "a condition is a string", f"{path}.condition"))
            continue
        try:
            comparisons, operators = parse_datadog_condition(case["condition"])
        except ValueError as exc:
            every_condition_read = False
            errors.append(CheckError("datadog_condition", f"the condition does not parse: {exc}", f"{path}.condition"))
            continue
        known = step_names if method == "sequence" else names
        for query, op, right in comparisons:
            right_is_query = not right[:1].isdigit()
            for read in (query, right) if right_is_query else (query,):
                if read not in known:
                    every_condition_read = False
                    what = "step" if method == "sequence" else "query"
                    errors.append(CheckError("datadog_condition", f"{read!r} names no {what}: the {what}s are {', '.join(known)}", f"{path}.condition"))
                used.add(read)
            if method == "anomaly":
                if op in ("<", "<="):
                    errors.append(CheckError("datadog_condition", f"{op} is documented for threshold rules only", f"{path}.condition"))
                if right_is_query or not any(abs(float(right) - float(p)) < 1e-9 for p in DATADOG_ANOMALY_PERCENTILES):
                    errors.append(CheckError("datadog_condition", f"under anomaly, {query} is compared with 0.95, 0.99, 0.995 or 0.999", f"{path}.condition"))
            elif method in ("threshold", "sequence") and not right_is_query and "." in right:
                errors.append(CheckError("datadog_condition", f"under threshold, {query} is compared with a whole number", f"{path}.condition"))
        if "THEN" in operators and window == 0:
            errors.append(CheckError("datadog_condition", "THEN is refused when detection.window is 0", f"{path}.condition"))
    if any_condition and every_condition_read and method in ("threshold", "anomaly"):
        for index, query in enumerate(queries):
            if names[index] not in used:
                named = isinstance(query, dict) and "name" in query
                errors.append(
                    CheckError("datadog_condition", f"no case's condition uses the query {names[index]!r}", f"{base}.queries[{index}].name" if named else f"{base}.queries[{index}]")
                )

    # signal
    signal = block.get("signal")
    signal = _present(signal) if isinstance(signal, dict) else {}
    errors.extend(_unknown_keys(signal, DATADOG_SIGNAL_KEYS, f"{base}.signal"))
    seconds: dict[str, int | None] = {}
    for key in ("keep_alive", "max_duration"):
        seconds[key] = datadog_window(signal.get(key, DATADOG_DEFAULTS[key]))
        if seconds[key] is None:
            errors.append(CheckError("datadog_duration", f"{key} is one of {', '.join(DATADOG_WINDOWS)}", f"{base}.signal.{key}"))
    order: dict[str, str] = {}
    for key in ("keep_alive", "max_duration"):
        at = f"{base}.signal.{key}" if key in signal else f"{base}.detection.window"
        value = seconds[key]
        if value is None:
            continue
        if method == "threshold" and window == 0 and value != 0:
            order.setdefault(at, f"a threshold window of 0 keeps no signal open: signal.{key} is 0 with it")
        elif window is not None and not (method == "threshold" and window == 0) and value < window:
            order.setdefault(at, f"detection.window is longer than signal.{key}")
    if seconds["keep_alive"] is not None and seconds["max_duration"] is not None and seconds["max_duration"] < seconds["keep_alive"]:
        at = f"{base}.signal.max_duration" if "max_duration" in signal or "keep_alive" not in signal else f"{base}.signal.keep_alive"
        order.setdefault(at, "signal.max_duration is shorter than signal.keep_alive")
    errors.extend(CheckError("datadog_window_order", message, at) for at, message in order.items())
    for index, field in enumerate(signal.get("group_by") or []):
        if isinstance(field, str) and field not in grouped:
            errors.append(CheckError("datadog_signal_group_by", f"{field!r} is in no query's group_by", f"{base}.signal.group_by[{index}]"))

    # tags
    for index, tag in enumerate(block.get("tags") or []):
        problem = datadog_tag_problem(tag) if isinstance(tag, str) else f"{tag!r} is not a tag"
        if problem:
            errors.append(CheckError("datadog_tag", problem, f"{base}.tags[{index}]"))
    errors.extend(_datadog_schedule(block, base))
    return errors


def datadog_rrule_problem(rrule: Any, start: bool) -> str | None:
    """specs/platforms/datadog-1.0.md#constraints, `datadog_schedule`: the RRULE's form."""
    if not isinstance(rrule, str) or not rrule:
        return "rrule is a recurrence rule such as FREQ=HOURLY;INTERVAL=1"
    parts: dict[str, str] = {}
    for part in rrule.split(";"):
        key, sep, value = part.partition("=")
        if not sep or not value or key not in DATADOG_RRULE_KEYS or key in parts or value != value.upper():
            return f"{part!r} is not a KEY=VALUE part of RFC 5545, in upper case, each key once"
        parts[key] = value
    if parts.get("FREQ") not in DATADOG_RRULE_FREQS:
        return f"FREQ is {', '.join(DATADOG_RRULE_FREQS)}"
    for key in ("INTERVAL", "COUNT"):
        if key in parts and not re.fullmatch(r"[1-9][0-9]*", parts[key]):
            return f"{key} is a positive whole number"
    interval = int(parts.get("INTERVAL", "1"))
    if start and ((parts["FREQ"] == "SECONDLY" and interval < 1800) or (parts["FREQ"] == "MINUTELY" and interval < 30)):
        return "with start, runs are at least 30 minutes apart"
    return None


def _datadog_schedule(block: dict[str, Any], base: str) -> list[CheckError]:
    errors: list[CheckError] = []
    schedule = block.get("schedule")
    if isinstance(schedule, dict):
        schedule = _present(schedule)
        errors.extend(_unknown_keys(schedule, DATADOG_SCHEDULE_KEYS, f"{base}.schedule"))
        for key in ("rrule", "timezone"):
            if key not in schedule:
                errors.append(CheckError("missing_field", f"schedule needs {key}", f"{base}.schedule.{key}"))
        if "rrule" in schedule and (problem := datadog_rrule_problem(schedule["rrule"], "start" in schedule)):
            errors.append(CheckError("datadog_schedule", problem, f"{base}.schedule.rrule"))
        if "timezone" in schedule:
            try:
                from zoneinfo import ZoneInfo

                ZoneInfo(schedule["timezone"])
            except Exception:  # noqa: BLE001 - any failure means not an IANA zone name
                errors.append(CheckError("datadog_schedule", f"{schedule['timezone']!r} is not an IANA time zone", f"{base}.schedule.timezone"))
        if "start" in schedule:
            start = schedule["start"]
            ok = isinstance(start, str) and DATADOG_START.match(start)
            if ok:
                try:
                    datetime.strptime(start, "%Y-%m-%dT%H:%M:%S")
                except ValueError:
                    ok = False
            if not ok:
                errors.append(CheckError("datadog_schedule", "start is YYYY-MM-DDThh:mm:ss, local time, no offset", f"{base}.schedule.start"))
    fields = block.get("calculated_fields")
    if fields is not None:
        if schedule is None:
            errors.append(CheckError("datadog_calculated_field", "calculated fields go with a schedule", f"{base}.calculated_fields"))
        seen: set[str] = set()
        for index, field in enumerate(fields if isinstance(fields, list) else []):
            path = f"{base}.calculated_fields[{index}]"
            if not isinstance(field, dict):
                errors.append(CheckError("invalid_type", "a calculated field is a mapping", path))
                continue
            errors.extend(_unknown_keys(_present(field), DATADOG_CALCULATED_FIELD_KEYS, path))
            name = field.get("name")
            if not isinstance(name, str) or not DATADOG_CALCULATED_FIELD_NAME.match(name) or name in seen:
                errors.append(CheckError("datadog_calculated_field", f"{name!r} is not a calculated field name, or names two", f"{path}.name"))
            else:
                seen.add(name)
            expression = field.get("expression")
            if not isinstance(expression, str) or not expression.strip():
                errors.append(CheckError("datadog_calculated_field", "expression is not blank", f"{path}.expression"))
    return errors


def datadog_advisories(block: dict[str, Any]) -> list[CheckError]:
    """specs/platforms/datadog-1.0.md#advisories: warnings that never reject a block."""
    found: list[CheckError] = []
    cases = block.get("cases")
    for index, case in enumerate(cases if isinstance(cases, list) else []):
        condition = case.get("condition") if isinstance(case, dict) else None
        if not isinstance(condition, str):
            continue
        try:
            _, operators = parse_datadog_condition(condition)
        except ValueError:
            continue
        if datadog_condition_mixed(operators):
            found.append(
                CheckError(
                    "datadog_condition_mixed",
                    "one group of the condition mixes && and ||, whose precedence Datadog does not document",
                    f"configurations.datadog.cases[{index}].condition",
                )
            )
    return found


def validate_exabeam_searches(doc: dict[str, Any]) -> list[CheckError]:
    """Hunts with `system: exabeam` are checked under the language's `search` profile."""
    from exabeam_language import analyze

    response = doc.get("response")
    procedure = response.get("procedure") if isinstance(response, dict) else None
    searches = procedure.get("searches") if isinstance(procedure, dict) else None
    errors: list[CheckError] = []
    for index, search in enumerate(searches if isinstance(searches, list) else []):
        if isinstance(search, dict) and search.get("system") == "exabeam" and isinstance(search.get("query"), str):
            for diag in analyze(search["query"], "search").errors:
                errors.append(CheckError(diag.code, diag.message, f"response.procedure.searches[{index}].query"))
    return errors


def aliased_paths(text: str) -> list[str]:
    """Dotted paths whose value is a YAML alias of a node defined earlier in the file."""
    if yaml is None:
        return []
    try:
        root = yaml.compose(text)
    except Exception:  # noqa: BLE001 - parse errors are reported by load_yaml
        return []
    seen: set[int] = set()
    found: list[str] = []

    def walk(node: Any, path: str) -> None:
        if id(node) in seen and isinstance(node, yaml.ScalarNode):
            found.append(path)
            return
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                walk(value, f"{path}.{key.value}" if path else str(key.value))
        elif isinstance(node, yaml.SequenceNode):
            for index, value in enumerate(node.value):
                walk(value, f"{path}.{index}")

    if root is not None:
        walk(root, "")
    return found


def validate_searches(doc: dict[str, Any]) -> list[CheckError]:
    """`language` on a hunt search is set only for a system that lists it, with a listed value."""
    response = doc.get("response")
    procedure = response.get("procedure") if isinstance(response, dict) else None
    searches = procedure.get("searches") if isinstance(procedure, dict) else None
    if not isinstance(searches, list):
        return []
    errors: list[CheckError] = []
    for index, search in enumerate(searches):
        # An empty `language:` key (YAML null) is the same as omitting it.
        if not isinstance(search, dict) or search.get("language") is None:
            continue
        path = f"response.procedure.searches[{index}].language"
        system = search.get("system")
        allowed = SEARCH_LANGUAGES.get(system) if isinstance(system, str) else None
        if allowed is None:
            errors.append(
                CheckError("search_language", f"language MUST NOT be set for system {system!r}", path)
            )
        elif not isinstance(search["language"], str) or search["language"] not in allowed:
            errors.append(
                CheckError(
                    "search_language",
                    f"{search['language']!r} is not one of {', '.join(sorted(allowed))} for system {system!r}",
                    path,
                )
            )
    return errors


# --- platform::microsoft_defender::1.0 (specs/platforms/microsoft-defender-1.0.md) -----------------

MICROSOFT_DEFENDER_SCHEMA = "platform::microsoft_defender::1.0"
DEFENDER_BLOCK_KEYS = frozenset(
    {
        "enabled", "name", "schema", "status", "flags", "tenants", "contributors", "exclusions",
        "query", "schedule", "alert", "entities", "actions", "scope", "incident",
    }
)
DEFENDER_SEVERITIES = ("Informational", "Low", "Medium", "High", "Critical")
DEFENDER_GROUPING = {"alert_per_event": "alertPerEvent", "single_alert": "singleAlert"}
DEFENDER_ISOLATION_TYPES = ("full", "selective")
DEFENDER_ALERT_KEYS = frozenset({"title", "description", "severity", "recommendation", "techniques", "custom_details", "grouping"})
# entity kind -> (Graph kind, {field: Graph property})
DEFENDER_ENTITIES: dict[str, tuple[str, dict[str, str]]] = {
    "hosts": ("hosts", {"device_id": "deviceIdColumn", "name": "nameColumn", "dns_domain": "dnsDomainColumn",
                        "netbios_name": "netBiosNameColumn", "nt_domain": "ntDomainColumn"}),
    "accounts": ("accounts", {"aad_user_id": "aadUserIdColumn", "sid": "sidColumn", "upn": "upnColumn",
                              "upn_suffix": "upnSuffixColumn", "name": "nameColumn", "nt_domain": "ntDomainColumn",
                              "dns_domain": "dnsDomainColumn"}),
    "mailboxes": ("mailboxes", {"primary_address": "primaryAddressColumn"}),
    "files": ("files", {"name": "nameColumn", "sha1": "sha1Column", "sha256": "sha256Column"}),
    "processes": ("processes", {"sha1": "sha1Column", "sha256": "sha256Column"}),
    "ips": ("ips", {"address": "addressColumn", "scope": "scopeColumn"}),
    "urls": ("urls", {"address": "addressColumn"}),
    "dns": ("dns", {"domain_name": "domainNameColumn", "host_ip_address": "hostIpAddressColumn", "server_ip": "serverIpColumn"}),
    "registry_values": ("registryValues", {"key": "keyColumn", "value_name": "valueNameColumn"}),
    "mail_messages": ("mailMessages", {"network_message_id": "networkMessageIdColumn", "recipient": "recipientColumn",
                                       "sender": "senderColumn", "subject": "subjectColumn"}),
    "mail_clusters": ("mailClusters", {"query": "queryColumn", "source": "sourceColumn"}),
    "cloud_applications": ("cloudApplications", {"app_id": "appIdColumn", "name": "nameColumn"}),
    "oauth_applications": ("oAuthApplications", {"oauth_app_id": "oAuthAppIdColumn"}),
    "security_groups": ("securityGroups", {"object_id": "objectIdColumn", "sid": "sidColumn",
                                           "distinguished_name": "distinguishedNameColumn"}),
    "azure_resources": ("azureResources", {"resource_id": "resourceIdColumn"}),
    "amazon_resources": ("amazonResources", {"amazon_resource_id": "amazonResourceIdColumn"}),
    "google_cloud_resources": ("googleCloudResources", {"full_resource_name": "fullResourceNameColumn"}),
}
# Graph maps between 1 and 4 identifiers per entity, observed 2026-12-11 for 5, 6 and 7
# (specs/platforms/microsoft-defender-1.0.md#entity-identifiers, microsoft_defender_entity_identifier).
DEFENDER_MAX_IDENTIFIERS = 4
# The limits of specs/platforms/microsoft-defender-1.0.md (microsoft_defender_custom_details_limit, _placeholder_limit).
DEFENDER_MAX_CUSTOM_DETAILS = 20
DEFENDER_MAX_CUSTOM_DETAIL_NAME_BYTES = 4096
DEFENDER_MAX_PLACEHOLDERS = 3
DEFENDER_PLACEHOLDER = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}")
# The largest lookback Graph accepts: 43,200 minutes, 30 days.
DEFENDER_MAX_LOOKBACK_HOURS = 720
_DEVICE = {"device_id": "deviceIdColumn"}
_FILE = {"sha1": "sha1Column", "sha256": "sha256Column", "device_groups": "deviceGroupNames"}
_EMAIL = {"network_message_id": "networkMessageIdColumn", "recipient": "recipientColumn"}
# action -> (Graph action, {field: Graph property}). The Graph docs name no required target field.
DEFENDER_ACTIONS: dict[str, tuple[str, dict[str, str]]] = {
    "isolate_devices": ("isolateDevices", {"device_id": "deviceIdColumn", "isolation_type": "isolationType"}),
    "collect_investigation_packages": ("collectInvestigationPackages", _DEVICE),
    "run_antivirus_scans": ("runAntivirusScans", _DEVICE),
    "initiate_investigations": ("initiateInvestigations", _DEVICE),
    "restrict_app_executions": ("restrictAppExecutions", _DEVICE),
    "allow_files": ("allowFiles", _FILE),
    "block_files": ("blockFiles", _FILE),
    "stop_and_quarantine_files": ("stopAndQuarantineFiles", {"device_id": "deviceIdColumn", "sha1": "sha1Column"}),
    "disable_users": ("disableUsers", {"account_sid": "accountSidColumn"}),
    "force_user_password_resets": ("forceUserPasswordResets", {"account_sid": "accountSidColumn"}),
    "mark_users_as_compromised": ("markUsersAsCompromised", {"account_object_id": "accountObjectIdColumn"}),
    "soft_delete_emails": ("softDeleteEmails", _EMAIL),
    "hard_delete_emails": ("hardDeleteEmails", _EMAIL),
    "move_emails_to_deleted_items": ("moveEmailsToDeletedItems", _EMAIL),
    "move_emails_to_inbox": ("moveEmailsToInbox", _EMAIL),
    "move_emails_to_junk": ("moveEmailsToJunk", _EMAIL),
}
DEFENDER_NON_COLUMN_FIELDS = frozenset({"isolation_type", "device_groups"})
DEFENDER_DURATION = re.compile(r"^([1-9][0-9]*)([HD])$")


def defender_duration_hours(value: Any) -> int | None:
    """Hours of a `<n>H` or `<n>D` duration (specs/platforms/microsoft-defender-1.0.md#schedule-defenderschedule)."""
    match = DEFENDER_DURATION.match(value) if isinstance(value, str) else None
    if not match:
        return None
    return int(match.group(1)) * (24 if match.group(2) == "D" else 1)


def _defender_names(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(isinstance(v, str) and v.strip() for v in value)


def _defender_column(value: Any, path: str) -> list[CheckError]:
    if isinstance(value, str) and value.strip():
        return []
    return [CheckError("microsoft_defender_column", "a column name is a non-blank string", path)]


def validate_carbon_black_block(block: dict[str, Any]) -> list[CheckError]:
    """The platform::carbon_black_cloud::1.0 constraint code a block alone shows (specs/platforms/carbon-black-cloud-1.0.md#constraints).

    `report` was removed in 1.4: each rule is its own report, titled with its `name`. The workspace checks
    `carbon_black_report_collision` and `carbon_black_tenant_watchlist_shared` (1.10) need the tenants and are
    left to opentide.
    """
    if "report" in block:
        return [CheckError("carbon_black_report_removed", "report was removed: the report's title is the rule's name", "configurations.carbon_black_cloud.report")]
    return []


def validate_microsoft_defender_block(block: dict[str, Any]) -> list[CheckError]:
    """The platform::microsoft_defender::1.0 constraint codes (specs/platforms/microsoft-defender-1.0.md#constraints)."""
    base = "configurations.microsoft_defender"
    errors: list[CheckError] = []
    for key in sorted(set(block) - DEFENDER_BLOCK_KEYS):
        if key in ("rule_id", "rule_id_bundle") or key.startswith("rule_id::"):
            errors.append(CheckError("external_id_in_rule", "the Defender rule id is metadata.uuid", f"{base}.{key}"))
        else:
            errors.append(CheckError("unknown_field", f"{key!r} is not a {MICROSOFT_DEFENDER_SCHEMA} key", f"{base}.{key}"))
    block = _present(block)
    if "schema" in block and block["schema"] != MICROSOFT_DEFENDER_SCHEMA:
        errors.append(CheckError("microsoft_defender_schema", f"schema is {MICROSOFT_DEFENDER_SCHEMA}", f"{base}.schema"))
    query = block.get("query")
    if not isinstance(query, str) or not query.strip():
        errors.append(CheckError("missing_field", "query is non-blank KQL", f"{base}.query"))

    schedule = block.get("schedule")
    if not isinstance(schedule, dict):
        errors.append(CheckError("missing_field", "schedule.frequency is required", f"{base}.schedule"))
    else:
        errors.extend(_unknown_keys(schedule, {"frequency", "lookback"}, f"{base}.schedule"))
        frequency = schedule.get("frequency")
        frequency_hours = 0 if frequency == "NRT" else defender_duration_hours(frequency)
        if frequency_hours is None:
            errors.append(CheckError("microsoft_defender_frequency", "frequency is NRT, <n>H, or <n>D", f"{base}.schedule.frequency"))
        if schedule.get("lookback") is not None:
            hours = defender_duration_hours(schedule["lookback"])
            path = f"{base}.schedule.lookback"
            if hours is None:
                errors.append(CheckError("microsoft_defender_lookback", "lookback is <n>H or <n>D", path))
            elif frequency == "NRT":
                errors.append(CheckError("microsoft_defender_lookback", "a near-real-time rule takes no lookback", path))
            elif frequency_hours is not None and hours < frequency_hours:
                errors.append(CheckError("microsoft_defender_lookback", "lookback is shorter than frequency", path))
            elif hours > DEFENDER_MAX_LOOKBACK_HOURS:
                errors.append(CheckError("microsoft_defender_lookback", "lookback is over 30 days (43200 minutes)", path))

    alert = block.get("alert")
    if isinstance(alert, dict):
        errors.extend(_unknown_keys(alert, DEFENDER_ALERT_KEYS, f"{base}.alert"))
        alert = _present(alert)
        if "severity" in alert and alert["severity"] not in DEFENDER_SEVERITIES:
            errors.append(CheckError("microsoft_defender_severity", f"severity is one of {DEFENDER_SEVERITIES}", f"{base}.alert.severity"))
        if "grouping" in alert and alert["grouping"] not in DEFENDER_GROUPING:
            errors.append(CheckError("microsoft_defender_grouping", "grouping is alert_per_event or single_alert", f"{base}.alert.grouping"))
        for field in ("title", "description"):
            text = alert.get(field)
            if isinstance(text, str):
                placeholders = set(DEFENDER_PLACEHOLDER.findall(text))
                if len(placeholders) > DEFENDER_MAX_PLACEHOLDERS:
                    errors.append(CheckError(
                        "microsoft_defender_placeholder_limit",
                        f"{field} references {len(placeholders)} columns as {{{{Column}}}}, at most {DEFENDER_MAX_PLACEHOLDERS}",
                        f"{base}.alert.{field}"))
        details = alert.get("custom_details")
        if details is not None:
            path = f"{base}.alert.custom_details"
            if not isinstance(details, dict) or not all(isinstance(k, str) and k.strip() for k in details):
                errors.append(CheckError("microsoft_defender_custom_details", "custom_details maps non-blank names to columns", path))
            else:
                for name, column in details.items():
                    errors.extend(_defender_column(column, f"{path}.{name}"))
                name_bytes = sum(len(name.encode("utf-8")) for name in details)
                if len(details) > DEFENDER_MAX_CUSTOM_DETAILS or name_bytes > DEFENDER_MAX_CUSTOM_DETAIL_NAME_BYTES:
                    errors.append(CheckError(
                        "microsoft_defender_custom_details_limit",
                        f"{len(details)} custom details with names of {name_bytes} bytes, at most "
                        f"{DEFENDER_MAX_CUSTOM_DETAILS} and {DEFENDER_MAX_CUSTOM_DETAIL_NAME_BYTES} bytes",
                        path))

    entities = block.get("entities")
    if isinstance(entities, dict):
        for kind, mappings in entities.items():
            path = f"{base}.entities.{kind}"
            if kind not in DEFENDER_ENTITIES:
                errors.append(CheckError("microsoft_defender_entity_kind", f"{kind!r} is not an entity kind", path))
                continue
            fields = DEFENDER_ENTITIES[kind][1]
            if not isinstance(mappings, list):
                errors.append(CheckError("microsoft_defender_entity_mapping", "an entity kind holds a list of mappings", path))
                continue
            for index, mapping in enumerate(mappings):
                mpath = f"{path}.{index}"
                if not isinstance(mapping, dict) or not mapping or set(mapping) - set(fields):
                    errors.append(CheckError("microsoft_defender_entity_mapping", f"a {kind} mapping uses {sorted(fields)}", mpath))
                    continue
                for name, column in mapping.items():
                    errors.extend(_defender_column(column, f"{mpath}.{name}"))
                if len(mapping) > DEFENDER_MAX_IDENTIFIERS:
                    errors.append(CheckError(
                        "microsoft_defender_entity_identifier",
                        f"a {kind} mapping sets {len(mapping)} identifiers, at most {DEFENDER_MAX_IDENTIFIERS}", mpath))

    actions = block.get("actions")
    if isinstance(actions, dict):
        for action, targets in actions.items():
            path = f"{base}.actions.{action}"
            if action not in DEFENDER_ACTIONS:
                errors.append(CheckError("microsoft_defender_action_kind", f"{action!r} is not an automated action", path))
                continue
            fields = DEFENDER_ACTIONS[action][1]
            if not isinstance(targets, list) or not targets:
                errors.append(CheckError("microsoft_defender_action_target", "an action holds a non-empty list of targets", path))
                continue
            for index, target in enumerate(targets):
                tpath = f"{path}.{index}"
                if (
                    not isinstance(target, dict)
                    or not target
                    or set(target) - set(fields)
                    or ("device_groups" in target and not _defender_names(target["device_groups"]))
                ):
                    errors.append(CheckError("microsoft_defender_action_target", f"a {action} target uses {sorted(fields)}", tpath))
                    continue
                if "isolation_type" in target and target["isolation_type"] not in DEFENDER_ISOLATION_TYPES:
                    errors.append(CheckError("microsoft_defender_isolation_type", "isolation_type is full or selective", f"{tpath}.isolation_type"))
                for name, column in target.items():
                    if name not in DEFENDER_NON_COLUMN_FIELDS:
                        errors.extend(_defender_column(column, f"{tpath}.{name}"))

    scope = block.get("scope")
    if scope is not None:
        if not isinstance(scope, dict) or set(scope) != {"device_groups"} or not _defender_names(scope["device_groups"]):
            errors.append(CheckError("microsoft_defender_scope", "scope.device_groups is a non-empty list of names", f"{base}.scope"))

    incident = block.get("incident")
    if incident is not None:
        if not isinstance(incident, dict) or set(incident) != {"exclude_from_correlation"} or not isinstance(incident["exclude_from_correlation"], bool):
            errors.append(CheckError("microsoft_defender_incident", "incident is {exclude_from_correlation: <boolean>}", f"{base}.incident"))
    return errors


# The longest `scheduling.schedule.frequency` Splunk takes, by unit (specs/platforms/splunk-1.0.md#frequencies).
SPLUNK_MAX_FREQUENCY = {"m": 60, "h": 24, "d": 30}


def splunk_frequency_ok(frequency: str, replaced: bool = False) -> bool:
    """Whether deploy converts `frequency` to a cron Splunk takes, or, when `advanced` sends another
    (`replaced`), converts it at all."""
    match = re.fullmatch(r"\s*([0-9]+)\s*([mhd])", frequency)
    return match is not None and int(match[1]) >= 1 and (
        replaced or int(match[1]) <= SPLUNK_MAX_FREQUENCY[match[2]])


def validate_splunk_block(block: dict[str, Any], rule_name: Any = None) -> list[CheckError]:
    """A Splunk block, under the revision its `schema` names (specs/versioning.md#platform-block-revisions).

    No `schema` is 1.0. The checks of 2.0 are in splunk_saved_search.py; 1.0's are its root keys.
    """
    import splunk_saved_search as splunk  # local import: that module calls this one

    if splunk.is_v2(block):
        return splunk.validate_block(block, rule_name)
    base = "configurations.splunk"
    errors = []
    if block.get("schema") not in (None, splunk.SCHEMA_1):
        errors.append(CheckError("schema_validation", f"{block['schema']!r} is not a revision of the Splunk block", f"{base}.schema"))
    keys = splunk.SHARED_KEYS | {"query", "scheduling", "trigger", "actions", "correlation_search", "advanced"}
    for key in sorted(block.keys() - keys):
        errors.append(CheckError("unknown_field", f"{key!r} is not a {splunk.SCHEMA_1} key", f"{base}.{key}"))
    scheduling = block.get("scheduling")
    schedule = scheduling.get("schedule") if isinstance(scheduling, dict) else None
    if isinstance(schedule, dict) and not schedule.get("cron"):
        frequency = schedule.get("frequency")
        advanced = block.get("advanced")
        replaced = isinstance(advanced, dict) and "cron_schedule" in advanced
        if isinstance(frequency, str) and frequency and not splunk_frequency_ok(frequency, replaced):
            errors.append(CheckError(
                "splunk_frequency",
                f"{frequency!r} is not 1 to 60 minutes (m), 24 hours (h) or 30 days (d)",
                f"{base}.scheduling.schedule.frequency"))
    return errors


# The limits of specs/platforms/sentinel-1.0.md (sentinel_entity_mapping_limit, sentinel_custom_details_limit).
SENTINEL_MAX_ENTITY_MAPPINGS = 10
SENTINEL_MAX_ENTITY_IDENTIFIERS = 3
SENTINEL_MAX_CUSTOM_DETAILS = 20


def validate_sentinel_block(block: dict[str, Any]) -> list[CheckError]:
    base = "configurations.sentinel"
    errors: list[CheckError] = []
    entities = block.get("entities")
    if isinstance(entities, list):
        if len(entities) > SENTINEL_MAX_ENTITY_MAPPINGS:
            errors.append(CheckError(
                "sentinel_entity_mapping_limit",
                f"{len(entities)} entity mappings, at most {SENTINEL_MAX_ENTITY_MAPPINGS}", f"{base}.entities"))
        for index, entity in enumerate(entities):
            mappings = entity.get("mappings") if isinstance(entity, dict) else None
            if isinstance(mappings, list) and len(mappings) > SENTINEL_MAX_ENTITY_IDENTIFIERS:
                errors.append(CheckError(
                    "sentinel_entity_mapping_limit",
                    f"{len(mappings)} identifiers, at most {SENTINEL_MAX_ENTITY_IDENTIFIERS}",
                    f"{base}.entities.{index}.mappings"))
    alert = block.get("alert")
    details = alert.get("custom_details") if isinstance(alert, dict) else None
    if isinstance(details, list):
        # customDetails is a map in ARM: a repeated key counts once.
        keys = {str(detail["key"]) for detail in details if isinstance(detail, dict) and "key" in detail}
        if len(keys) > SENTINEL_MAX_CUSTOM_DETAILS:
            errors.append(CheckError(
                "sentinel_custom_details_limit",
                f"{len(keys)} custom details, at most {SENTINEL_MAX_CUSTOM_DETAILS}", f"{base}.alert.custom_details"))
    return errors


def validate_platform_blocks(blocks: Any, rule_name: Any = None) -> list[CheckError]:
    """The payload codes of the platform specs, for the blocks of one rule keyed by platform.

    Paths start at `configurations.`, as `rule::1.x` has them; rule_2_0.py rewrites them.
    """
    if not isinstance(blocks, dict):
        return []
    named = {"harfanglab": validate_harfanglab_block, "exabeam": validate_exabeam_block, "splunk": validate_splunk_block}
    checks = {
        "elastic": validate_elastic_block,
        "sysdig": validate_sysdig_block,
        "bitdefender": validate_bitdefender_block,
        "graylog": validate_graylog_block,
        "google_secops": validate_google_secops_block,
        "microsoft_defender": validate_microsoft_defender_block,
        "sentinel": validate_sentinel_block,
        "carbon_black_cloud": validate_carbon_black_block,
        "datadog": validate_datadog_block,
    }
    errors: list[CheckError] = []
    for platform, block in blocks.items():
        if not isinstance(block, dict):
            continue
        if platform in named:
            errors.extend(named[platform](block, rule_name))
        elif platform in checks:
            errors.extend(checks[platform](block))
    return errors


def validate_rule(doc: dict[str, Any], vocabs: dict[str, Vocab]) -> list[CheckError]:
    errors: list[CheckError] = []
    _require_non_empty_string(doc.get("name"), code="missing_field", path="name", errors=errors)
    if "metadata" not in doc:
        errors.append(CheckError("missing_metadata", "metadata block is required", "metadata"))
        return errors
    schema = _validate_metadata(doc.get("metadata"), errors)
    if schema and schema not in RULE_SCHEMAS:
        errors.append(CheckError("unknown_schema", f"rule fixture has schema {schema!r}", "metadata.schema"))
    tlp = (doc.get("metadata") or {}).get("tlp") if isinstance(doc.get("metadata"), dict) else None
    _require_vocab_name(tlp, vocabs.get("tlp"), path="metadata.tlp", errors=errors)
    _validate_reviewed(doc.get("metadata"), allowed=schema in REVIEWED_SCHEMAS, errors=errors)
    if schema == "rule::2.0":
        from rule_2_0 import validate_body

        errors.extend(validate_body(doc, vocabs))
        return errors
    if "rule" in doc:
        errors.append(CheckError("rule_body_requires_2_0", f"a rule block needs metadata.schema rule::2.0, not {schema}", "rule"))
    _require_non_empty_string(
        doc.get("description"), code="missing_field", path="description", errors=errors
    )
    errors.extend(validate_platform_blocks(doc.get("configurations"), doc.get("name")))
    errors.extend(validate_searches(doc))
    errors.extend(validate_exabeam_searches(doc))
    return errors


def validate_document(doc: Any, vocabs: dict[str, Vocab]) -> list[CheckError]:
    if not isinstance(doc, dict):
        return [CheckError("invalid_yaml", "fixture MUST parse to a mapping")]
    metadata = doc.get("metadata")
    schema = metadata.get("schema") if isinstance(metadata, dict) else None
    if schema in THREAT_SCHEMAS or "threat" in doc:
        return validate_threat(doc, vocabs)
    if schema in OBJECTIVE_SCHEMAS or "objective" in doc:
        return validate_objective(doc, vocabs)
    return validate_rule(doc, vocabs)


def load_yaml(path: Path) -> Any:
    if yaml is None:
        raise RuntimeError("PyYAML is required: pip install pyyaml") from _YAML_IMPORT_ERROR
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def validate_fixture_file(path: Path, vocabs: dict[str, Vocab]) -> list[CheckError]:
    try:
        doc = load_yaml(path)
    except Exception as exc:  # noqa: BLE001 — surface parse errors as fixture failures
        return [CheckError("yaml_parse_error", str(exc))]
    errors = validate_document(doc, vocabs)
    for dotted in aliased_paths(path.read_text(encoding="utf-8")):
        parts = dotted.split(".")
        # rule::1.x holds the blocks in `configurations`, rule::2.0 in `rule.detection`.
        if parts[0] == "configurations":
            block = parts[1:]
        elif parts[:2] == ["rule", "detection"]:
            block = parts[2:]
        else:
            continue
        if len(block) == 3 and block[1:] == ["yara", "signature"]:
            errors.append(CheckError("yara_signature_alias", "signature MUST be written in the block, not aliased", dotted))
        if len(block) == 2 and block[0] == "google_secops" and block[1] in YARAL_SECTION_KEYS:
            errors.append(CheckError("yaral_section_alias", "a YARA-L section MUST be written in the block, not aliased", dotted))
    return errors


EXPECTED_INVALID_CODES: dict[str, str] = {
    "threat-missing-body.yaml": "missing_threat_body",
    "threat-impact-as-string.yaml": "field_not_list",
    "threat-leverage-semicolon.yaml": "packed_vocab_string",
    "threat-leverage-semicolon-list-item.yaml": "packed_vocab_string",
    "threat-impact-semicolon.yaml": "packed_vocab_string",
    "threat-impact-empty.yaml": "empty_vocab_list",
    "threat-leverage-empty.yaml": "empty_vocab_list",
    "threat-leverage-high.yaml": "unknown_vocab_value",
    "threat-actors-string-list.yaml": "actors_not_objects",
    "threat-actors-not-list.yaml": "actors_not_objects",
    "threat-actor-missing-name.yaml": "actor_missing_name",
    "threat-actor-unscoped.yaml": "actor_unscoped",
    "threat-actor-wrong-stage.yaml": "actor_unknown",
    "threat-surface-unscoped.yaml": "surface_unscoped",
    "threat-chaining-preceeds-1.1.yaml": "chaining_relation_unknown",
    "threat-chaining-wrong-stage.yaml": "chaining_relation_unknown",
    "rule-bad-uuid.yaml": "invalid_uuid",
    "rule-nil-uuid.yaml": "invalid_uuid",
    "rule-max-uuid.yaml": "invalid_uuid",
    "rule-v9-uuid.yaml": "invalid_uuid",
    "objective-v1-uuid.yaml": "invalid_uuid",
    "rule-unknown-schema.yaml": "unknown_schema",
    "rule-missing-metadata.yaml": "missing_metadata",
    "rule-reviewed-bad-date.yaml": "invalid_reviewed",
    "rule-1.0-reviewed.yaml": "reviewed_not_in_schema",
    "objective-no-signals.yaml": "empty_signals",
    "objective-signal-entry-mixed.yaml": "signal_entry_mixed",
    "objective-signal-bad-uuid.yaml": "invalid_uuid",
    "objective-1.0-signal-binding.yaml": "binding_requires_1_1",
    "objective-2.0-no-requirements.yaml": "empty_requirements",
    "objective-2.0-legacy-keys.yaml": "unknown_key",
    "objective-2.0-requirement-entry-mixed.yaml": "requirement_entry_mixed",
    "objective-effort-string.yaml": "invalid_effort",
    "objective-root-composition.yaml": "unknown_key",
    "objective-signal-unknown-key.yaml": "unknown_key",
    "rule-elastic-esql-index.yaml": "esql_source",
    "rule-search-language.yaml": "search_language",
    "rule-sysdig-tuning-output.yaml": "sysdig_tuning_keys",
    "rule-sysdig-policy-name.yaml": "sysdig_policy_id",
    "rule-sysdig-policy-id.yaml": "sysdig_policy_id",
    "rule-sysdig-policies-empty.yaml": "sysdig_policy_required",
    "rule-sysdig-source-unknown.yaml": "sysdig_source_unknown",
    "rule-sysdig-source-observation.yaml": "sysdig_source_managed_only",
    "rule-harfanglab-sigma-and-yara.yaml": "harfanglab_rule_kind",
    "rule-harfanglab-yara-both-forms.yaml": "harfanglab_yara_form",
    "rule-harfanglab-sigma-name-length.yaml": "harfanglab_sigma_name",
    "rule-harfanglab-sigma-group-empty.yaml": "harfanglab_sigma_empty",
    "rule-harfanglab-sigma-group-mixed.yaml": "harfanglab_sigma_group_mixed",
    "rule-harfanglab-yara-os-duplicate.yaml": "harfanglab_yara_os",
    "rule-harfanglab-yara-os-unknown.yaml": "harfanglab_yara_os",
    "rule-harfanglab-yara-score-range.yaml": "harfanglab_yara_score",
    "rule-harfanglab-yara-include.yaml": "yara_include",
    "rule-yara-signature-alias.yaml": "yara_signature_alias",
    "rule-yara-unknown-module.yaml": "yara_unknown_module",
    "rule-bitdefender-two-kinds.yaml": "bitdefender_rule_kind",
    "rule-bitdefender-criterion-field.yaml": "bitdefender_criterion_field",
    "rule-bitdefender-exclusion.yaml": "bitdefender_rule_kind",
    "rule-bitdefender-kill-on-yara.yaml": "bitdefender_action_scope",
    "rule-graylog-condition.yaml": "graylog_aggregation",
    "rule-graylog-event-field.yaml": "graylog_event_field",
    "rule-graylog-event-key.yaml": "graylog_event_key",
    "rule-graylog-schedule.yaml": "graylog_schedule",
    "rule-google-secops-section-header.yaml": "yaral_section_header",
    "rule-google-secops-condition-comment.yaml": "yaral_section_empty",
    "rule-google-secops-sliding-no-pivot.yaml": "yaral_match_shape",
    "rule-google-secops-missing-condition.yaml": "yaral_section_missing",
    "rule-google-secops-hourly.yaml": "google_secops_run_frequency",
    "rule-google-secops-meta-reserved.yaml": "google_secops_meta_key",
    "rule-exabeam-correlation-single.yaml": "exabeam_correlation",
    "rule-exabeam-threshold-operator.yaml": "exabeam_threshold_operator",
    "rule-exabeam-context-table-threshold.yaml": "exabeam_context_table_trigger",
    "rule-exabeam-delay.yaml": "exabeam_duration",
    "rule-exabeam-advanced-query.yaml": "exabeam_advanced_in_rule",
    "rule-splunk-frequency.yaml": "splunk_frequency",
    "rule-sentinel-entity-mappings.yaml": "sentinel_entity_mapping_limit",
    "rule-sentinel-entity-identifiers.yaml": "sentinel_entity_mapping_limit",
    "rule-sentinel-custom-details-limit.yaml": "sentinel_custom_details_limit",
    "rule-microsoft-defender-lookback-nrt.yaml": "microsoft_defender_lookback",
    "rule-microsoft-defender-entity-field.yaml": "microsoft_defender_entity_mapping",
    "rule-microsoft-defender-action-target.yaml": "microsoft_defender_action_target",
    "rule-microsoft-defender-unknown-key.yaml": "unknown_field",
    "rule-carbon-black-report.yaml": "carbon_black_report_removed",
    "rule-microsoft-defender-entity-identifiers.yaml": "microsoft_defender_entity_identifier",
    "rule-microsoft-defender-custom-details-limit.yaml": "microsoft_defender_custom_details_limit",
    "rule-microsoft-defender-placeholder-limit.yaml": "microsoft_defender_placeholder_limit",
    "rule-microsoft-defender-lookback-max.yaml": "microsoft_defender_lookback",
    "rule-datadog-method-hardcoded.yaml": "datadog_method_unsupported",
    "rule-datadog-window.yaml": "datadog_duration",
    "rule-datadog-window-order.yaml": "datadog_window_order",
    "rule-datadog-query-name.yaml": "datadog_query_name",
    "rule-datadog-two-measures.yaml": "datadog_measure",
    "rule-datadog-bucket-threshold.yaml": "datadog_detection_option",
    "rule-datadog-signal-group-by.yaml": "datadog_signal_group_by",
    "rule-datadog-condition-order.yaml": "datadog_condition",
    "rule-datadog-severity.yaml": "datadog_severity",
    "rule-datadog-case-name.yaml": "datadog_case_name",
    "rule-datadog-tag.yaml": "datadog_tag",
    "rule-datadog-third-party-case-query.yaml": "datadog_third_party",
    "rule-datadog-sequence-one-step.yaml": "datadog_sequence",
    "rule-datadog-schedule-timezone.yaml": "datadog_schedule",
    "rule-datadog-calculated-field-unscheduled.yaml": "datadog_calculated_field",
    "rule-datadog-rules-not-signals.yaml": "datadog_rule_reference",
    "rule-2.0-configurations.yaml": "rule_legacy_key",
    "rule-2.0-platforms.yaml": "rule_legacy_key",
    "rule-2.0-root-keys.yaml": "rule_legacy_key",
    "rule-2.0-legacy-body.yaml": "rule_legacy_key",
    "rule-2.0-missing-body.yaml": "missing_field",
    "rule-1.1-rule-body.yaml": "rule_body_requires_2_0",
    "rule-2.0-platform-unknown.yaml": "rule_platform_unknown",
    "rule-2.0-platform-on-rule.yaml": "unknown_key",
    "rule-2.0-block-no-status.yaml": "missing_field",
    "rule-2.0-block-no-alert-severity.yaml": "missing_field",
    "rule-2.0-block-contributors.yaml": "rule_legacy_key",
    "rule-2.0-block-schema.yaml": "rule_block_schema",
    "rule-2.0-contract.yaml": "unknown_key",
    "rule-2.0-requirements.yaml": "rule_requirement_duplicate",
    "rule-2.0-fidelity.yaml": "false_positive_duplicate",
    "rule-2.0-analysis.yaml": "empty_analysis_step",
    "rule-2.0-empty-analysis.yaml": "empty_analysis",
    "rule-2.0-searches.yaml": "search_language",
    "rule-2.0-search-query.yaml": "exabeam_parse_error",
    "rule-splunk-2.0-bad-enum.yaml": "schema_validation",
    "rule-splunk-2.0-unknown-key.yaml": "unknown_field",
    "rule-splunk-2.0-action-unknown.yaml": "splunk_action_unknown",
    "rule-splunk-2.0-param-unknown.yaml": "splunk_action_param_unknown",
    "rule-splunk-2.0-param-missing.yaml": "splunk_action_param_missing",
    "rule-splunk-2.0-param-invalid.yaml": "splunk_action_param_invalid",
    "rule-splunk-2.0-detection-type.yaml": "splunk_detection_type_reserved",
    "rule-splunk-2.0-es-name-long.yaml": "splunk_es_name_too_long",
    "rule-splunk-2.0-cron.yaml": "splunk_cron_invalid",
    "rule-splunk-2.0-time.yaml": "splunk_time_invalid",
    "rule-splunk-2.0-schedule-conflict.yaml": "splunk_schedule_conflict",
    "rule-splunk-2.0-trigger.yaml": "splunk_trigger_incomplete",
    "rule-splunk-2.0-trigger-unused.yaml": "splunk_trigger_unused",
    "rule-splunk-2.0-continuous-forced.yaml": "splunk_continuous_forced",
    "rule-splunk-2.0-rss-name.yaml": "splunk_rss_name",
    "rule-splunk-2.0-throttle-fields.yaml": "splunk_throttle_fields_missing",
    "rule-splunk-2.0-trigger-missing.yaml": "splunk_trigger_missing",
    "rule-splunk-2.0-advanced-unknown.yaml": "splunk_advanced_key_unknown",
    "rule-splunk-2.0-advanced-owned.yaml": "splunk_advanced_key_owned",
    "rule-splunk-legacy.yaml": "unknown_field",
}
