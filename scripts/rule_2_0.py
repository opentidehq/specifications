"""Conformance checks for `rule::2.0` documents (specs/objects/rule-2.0.md).

A reference reading of the spec's single-file rules, for the fixtures of this
repo. It is not the opentide validation engine. The payload of a platform block
goes to the checkers `rule::1.x` uses (`object_fixtures.validate_platform_blocks`):
this module checks only what the revision itself defines.

The cross-file codes (`invalid_ref`, `requirement_covered_by_objective`) need a
workspace; scripts/test_rfc_0012.py holds a reference reading of them.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from object_fixtures import (
    CheckError,
    UUID_HYPHENATED,
    Vocab,
    _require_non_empty_string,
    _require_token_list,
    _require_vocab_name,
    validate_platform_blocks,
)

ROOT = Path(__file__).resolve().parents[1]
PLATFORM_SPECS = ROOT / "specs" / "platforms"

ROOT_KEYS = frozenset({"name", "metadata", "references", "rule"})
RULE_KEYS = frozenset({"description", "requirements", "mitre_attack", "fidelity", "analysis", "detection"})
FIDELITY_KEYS = frozenset({"false_positives", "blind_spots"})
FALSE_POSITIVE_KEYS = frozenset({"name", "description", "frequency", "identify", "tuning", "platforms"})
BLIND_SPOT_KEYS = frozenset({"name", "description", "kind", "platforms", "covered_by", "mitigations"})
ANALYSIS_KEYS = frozenset({"responders", "playbook", "summary", "steps"})
STEP_KEYS = frozenset({"question", "guide", "searches", "verdicts", "false_positive"})
VERDICT_KEYS = frozenset({"benign", "suspicious", "malicious"})
SEARCH_KEYS = frozenset({"name", "description", "platform", "language", "parameters", "window", "query"})
WINDOW_KEYS = frozenset({"before", "after"})
FREQUENCIES = ("common", "occasional", "rare")
KINDS = ("evasion", "visibility", "assumption")

# 1.x root key -> where its content is in this revision (rule-2.0.md#where-1x-content-goes).
LEGACY_KEYS = {
    "description": "rule.description",
    "status": "status of each block of rule.detection",
    "severity": "nowhere: it is derived from the blocks' alert_severity",
    "techniques": "rule.mitre_attack",
    "platforms": "rule.detection",
    "configurations": "rule.detection",
    "detection_model": "rule.requirements",
    "response": "rule.analysis, and alert_severity on each block",
    "file": "nowhere",
}

# The envelope fields the payload checkers of 1.x do not know.
ENVELOPE_ONLY = ("alert_severity",)
SEARCH_LANGUAGE = {
    "sentinel": "kql",
    "microsoft_defender": "kql",
    "splunk": "spl",
    "sentinel_one": "powerquery",
    "crowdstrike": "cql",
    "carbon_black_cloud": "lucene",
    "graylog": "lucene",
    "harfanglab": "telemetry",
    "exabeam": "exabeam",
    "google_secops": "yaral",
    "datadog": "datadog",
}
ELASTIC_LANGUAGES = ("kuery", "lucene", "eql", "esql")

PARAMETER_NAME = re.compile(r"[a-z][a-z0-9_]*\Z")
PLACEHOLDER = re.compile(r"\{\{ *([a-z][a-z0-9_]*) *\}\}")
_DURATION = re.compile(r"P(?=[0-9T])(?:([0-9]+)W)?(?:([0-9]+)D)?(?:T(?=[0-9])(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+)S)?)?\Z")

# What a query language quotes with and comments with, for the position of a placeholder.
_QUOTES = {"spl": '"', "lucene": '"', "datadog": '"', "kuery": '"', "telemetry": '"', "exabeam": '"', "cql": '"', "esql": '"', "eql": '"'}
_LINE_COMMENT = frozenset({"kql", "cql", "yaral", "powerquery", "eql", "esql", "exabeam"})
_BLOCK_COMMENT = frozenset({"cql", "yaral", "eql", "esql"})


@lru_cache(maxsize=1)
def platforms() -> dict[str, frozenset[str]]:
    """Platform identifier -> the block schemas a platform spec defines."""
    index = (PLATFORM_SPECS / "index.md").read_text(encoding="utf-8")
    matrix = index.split("### Platform capability matrix", 1)[1].split("\n**", 1)[0]
    found: dict[str, set[str]] = {key: set() for key in re.findall(r"^\| `([a-z_]+)` \|", matrix, re.M)}
    for path in PLATFORM_SPECS.glob("*.md"):
        match = re.search(r"^schema_id: (platform::([a-z_]+)::[0-9]+\.[0-9]+)$", path.read_text(encoding="utf-8"), re.M)
        if match and match.group(2) in found:
            found[match.group(2)].add(match.group(1))
    return {key: frozenset(value) for key, value in found.items()}


def duration_seconds(value: Any) -> int | None:
    """Seconds of a `window` side, or None when it is not one (rule-2.0.md#window-searchwindow)."""
    match = _DURATION.match(value) if isinstance(value, str) else None
    if not match:
        return None
    total = sum(int(part or 0) * unit for part, unit in zip(match.groups(), (604800, 86400, 3600, 60, 1), strict=True))
    return total or None


def placeholders(query: str) -> list[tuple[str, int]]:
    """(name, offset) of each placeholder."""
    return [(match.group(1), match.start()) for match in PLACEHOLDER.finditer(query)]


def substitute(query: str, literals: dict[str, str]) -> str:
    """`query` with the string literal of each placeholder in its place."""
    return PLACEHOLDER.sub(lambda match: literals[match.group(1)], query)


def _quoted_spans(query: str, language: str) -> list[tuple[int, int]]:
    """Spans of quoted literals and comments. A placeholder's own text is skipped as one token."""
    spans: list[tuple[int, int]] = []
    quotes = _QUOTES.get(language, "\"'")
    at = 0
    while at < len(query):
        start = at
        if language in _LINE_COMMENT and query.startswith("//", at):
            at = query.find("\n", at)
            at = len(query) if at < 0 else at
            spans.append((start, at))
        elif language in _BLOCK_COMMENT and query.startswith("/*", at):
            end = query.find("*/", at + 2)
            at = len(query) if end < 0 else end + 2
            spans.append((start, at))
        elif language == "spl" and query.startswith("```", at):
            end = query.find("```", at + 3)
            at = len(query) if end < 0 else end + 3
            spans.append((start, at))
        elif query[at] in quotes:
            quote = query[at]
            verbatim = language == "kql" and at > 0 and query[at - 1] == "@"
            at += 1
            while at < len(query) and query[at] != quote:
                at += 2 if query[at] == "\\" and not verbatim else 1
            at += 1
            spans.append((start, at))
        else:
            at += 1
    return spans


def _add(errors: list[CheckError], code: str, message: str, path: str) -> None:
    errors.append(CheckError(code, message, path))


def _keys(value: dict[str, Any], allowed: frozenset[str], path: str, errors: list[CheckError]) -> None:
    for key in value:
        if key not in allowed:
            _add(errors, "unknown_key", f"{key!r} is not a key here", f"{path}.{key}" if path else str(key))


def _items(value: Any, path: str, errors: list[CheckError]) -> list[tuple[str, dict[str, Any]]]:
    """The mappings of an optional list, with their paths."""
    if value is None:
        return []
    if not isinstance(value, list):
        _add(errors, "invalid_type", "must be a list", path)
        return []
    out = []
    for index, item in enumerate(value):
        if isinstance(item, dict):
            out.append((f"{path}[{index}]", item))
        else:
            _add(errors, "invalid_type", "must be a mapping", f"{path}[{index}]")
    return out


def _mapping(value: Any, path: str, errors: list[CheckError]) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        _add(errors, "invalid_type", "must be a mapping", path)
        return {}
    return value


def _texts(item: dict[str, Any], fields: tuple[str, ...], path: str, errors: list[CheckError]) -> None:
    for field in fields:
        if item.get(field) is not None and not isinstance(item[field], str):
            _add(errors, "invalid_type", "must be a string", f"{path}.{field}")


def _unique(value: Any, seen: set[str], code: str, path: str, errors: list[CheckError]) -> None:
    """A required one-line label, unique in `seen`."""
    if not isinstance(value, str) or not value.strip():
        _add(errors, "missing_field", "must be a non-empty string", path)
        return
    text = value.strip()
    if "\n" in text:
        _add(errors, "invalid_type", "must be one line", path)
    if text in seen:
        _add(errors, code, f"{text!r} is used by an earlier entry", path)
    seen.add(text)


def _choice(value: Any, allowed: tuple[str, ...], path: str, errors: list[CheckError]) -> None:
    if value is not None and value not in allowed:
        _add(errors, "invalid_value", f"{value!r} is not one of {', '.join(allowed)}", path)


def _platform_list(value: Any, path: str, errors: list[CheckError]) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        _add(errors, "field_not_list", "must be a list of platform identifiers", path)
        return
    for index, item in enumerate(value):
        if item not in platforms():
            _add(errors, "rule_platform_unknown", f"{item!r} is not a platform", f"{path}[{index}]")


def _uuid_list(value: Any, path: str, errors: list[CheckError], duplicate: str | None = None) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        _add(errors, "field_not_list", "must be a list of UUIDs", path)
        return
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, str) or not UUID_HYPHENATED.fullmatch(item):
            _add(errors, "invalid_uuid", "must be a UUID", f"{path}[{index}]")
            continue
        if duplicate and item.lower() in seen:
            _add(errors, duplicate, "an earlier entry is the same UUID", f"{path}[{index}]")
        seen.add(item.lower())


def _fidelity(value: Any, vocabs: dict[str, Vocab], errors: list[CheckError]) -> set[str]:
    """Checks `rule.fidelity` and returns the names of the false positives."""
    base = "rule.fidelity"
    fidelity = _mapping(value, base, errors)
    _keys(fidelity, FIDELITY_KEYS, base, errors)
    names: set[str] = set()
    for path, item in _items(fidelity.get("false_positives"), f"{base}.false_positives", errors):
        _keys(item, FALSE_POSITIVE_KEYS, path, errors)
        _unique(item.get("name"), names, "false_positive_duplicate", f"{path}.name", errors)
        _texts(item, ("description", "identify", "tuning"), path, errors)
        _choice(item.get("frequency"), FREQUENCIES, f"{path}.frequency", errors)
        _platform_list(item.get("platforms"), f"{path}.platforms", errors)
    spots: set[str] = set()
    for path, item in _items(fidelity.get("blind_spots"), f"{base}.blind_spots", errors):
        _keys(item, BLIND_SPOT_KEYS, path, errors)
        _unique(item.get("name"), spots, "blind_spot_duplicate", f"{path}.name", errors)
        _texts(item, ("description",), path, errors)
        _choice(item.get("kind"), KINDS, f"{path}.kind", errors)
        _platform_list(item.get("platforms"), f"{path}.platforms", errors)
        _uuid_list(item.get("covered_by"), f"{path}.covered_by", errors)
        if item.get("mitigations") is not None:
            _require_token_list(item["mitigations"], vocabs.get("mitigations"), path=f"{path}.mitigations", errors=errors, allow_empty=True)
    return names


def _search_language(search: dict[str, Any], path: str, errors: list[CheckError]) -> str | None:
    """Reports the platform and language faults, and returns the language to check the query with."""
    platform, language = search.get("platform"), search.get("language")
    if platform is None:
        _add(errors, "missing_field", "platform is required", f"{path}.platform")
        return None
    if platform not in platforms():
        _add(errors, "rule_platform_unknown", f"{platform!r} is not a platform", f"{path}.platform")
        return None
    if platform == "elastic":
        if language is None:
            _add(errors, "search_language", f"language is one of {', '.join(ELASTIC_LANGUAGES)}", path)
            return None
        if language not in ELASTIC_LANGUAGES:
            _add(errors, "search_language", f"{language!r} is not one of {', '.join(ELASTIC_LANGUAGES)}", f"{path}.language")
            return None
        return str(language)
    if language is not None:
        _add(errors, "search_language", f"language is not set for {platform}", f"{path}.language")
    return SEARCH_LANGUAGE.get(platform)


def _search(search: dict[str, Any], path: str, names: set[str], vocabs: dict[str, Vocab], errors: list[CheckError]) -> None:
    _keys(search, SEARCH_KEYS, path, errors)
    _unique(search.get("name"), names, "search_name_duplicate", f"{path}.name", errors)
    _texts(search, ("description",), path, errors)
    language = _search_language(search, path, errors)

    parameters = _mapping(search.get("parameters"), f"{path}.parameters", errors)
    entities = vocabs.get("signal.entities")
    for name, entity in parameters.items():
        at = f"{path}.parameters.{name}"
        if not isinstance(name, str) or not PARAMETER_NAME.match(name):
            _add(errors, "search_parameter_name", f"{name!r} is not [a-z][a-z0-9_]*", at)
        if not isinstance(entity, str) or (entities is not None and not entities.has_scoped(entity)):
            _add(errors, "unknown_vocab_value", f"{entity!r} is not a stage-scoped entity type", at)

    if search.get("window") is not None:
        window = _mapping(search["window"], f"{path}.window", errors)
        _keys(window, WINDOW_KEYS, f"{path}.window", errors)
        sides = {side: window[side] for side in ("before", "after") if window.get(side) is not None}
        if not sides:
            _add(errors, "search_window", "a window sets before, after or both", f"{path}.window")
        for side, value in sides.items():
            if duration_seconds(value) is None:
                _add(errors, "search_window", f"{value!r} is not a duration of weeks to seconds longer than zero", f"{path}.window.{side}")

    query = search.get("query")
    if not isinstance(query, str) or not query.strip():
        _add(errors, "missing_field", "query is not blank", f"{path}.query")
        return
    found = placeholders(query)
    undeclared = sorted({name for name, _ in found} - set(parameters))
    for name in undeclared:
        _add(errors, "search_parameter_undeclared", f"{{{{{name}}}}} is not in parameters", f"{path}.query")
    if language is None:
        return
    spans = _quoted_spans(query, language)
    misplaced = [name for name, at in found if any(start < at < end for start, end in spans)]
    for name in misplaced:
        _add(errors, "search_placeholder_position", f"{{{{{name}}}}} is inside a quoted literal or a comment", f"{path}.query")
    if language == "exabeam" and not undeclared and not misplaced:
        from exabeam_language import analyze

        text = substitute(query, {name: '"x"' for name, _ in found})
        for diag in analyze(text, "search").errors:
            _add(errors, diag.code, diag.message, f"{path}.query")


def _analysis(value: Any, false_positives: set[str], vocabs: dict[str, Vocab], errors: list[CheckError]) -> None:
    base = "rule.analysis"
    if value is None:
        return
    analysis = _mapping(value, base, errors)
    _keys(analysis, ANALYSIS_KEYS, base, errors)
    if not any(analysis.get(key) not in (None, "", []) for key in ANALYSIS_KEYS):
        _add(errors, "empty_analysis", "analysis sets none of its fields", base)
    _texts(analysis, ("responders", "playbook", "summary"), base, errors)
    questions: set[str] = set()
    searches: set[str] = set()
    for path, step in _items(analysis.get("steps"), f"{base}.steps", errors):
        _keys(step, STEP_KEYS, path, errors)
        _unique(step.get("question"), questions, "analysis_question_duplicate", f"{path}.question", errors)
        _texts(step, ("guide",), path, errors)
        if not step.get("guide") and not step.get("searches"):
            _add(errors, "empty_analysis_step", "a step has a guide or a search", path)
        for at, search in _items(step.get("searches"), f"{path}.searches", errors):
            _search(search, at, searches, vocabs, errors)
        if step.get("verdicts") is not None:
            verdicts = _mapping(step["verdicts"], f"{path}.verdicts", errors)
            _keys(verdicts, VERDICT_KEYS, f"{path}.verdicts", errors)
            _texts(verdicts, tuple(sorted(VERDICT_KEYS)), f"{path}.verdicts", errors)
            if not any(verdicts.get(key) for key in VERDICT_KEYS):
                _add(errors, "empty_verdicts", "verdicts sets none of its fields", f"{path}.verdicts")
        named = step.get("false_positive")
        if named is not None and (not isinstance(named, str) or named.strip() not in false_positives):
            _add(errors, "unknown_false_positive", f"{named!r} is not a false positive of the rule", f"{path}.false_positive")


def _detection(value: Any, rule_name: Any, vocabs: dict[str, Vocab], errors: list[CheckError]) -> None:
    base = "rule.detection"
    payloads: dict[str, Any] = {}
    for platform, block in _mapping(value, base, errors).items():
        path = f"{base}.{platform}"
        if platform not in platforms():
            _add(errors, "rule_platform_unknown", f"{platform!r} is not a platform", path)
            continue
        if block is None:
            continue
        if not isinstance(block, dict):
            _add(errors, "invalid_type", "a platform block is a mapping", path)
            continue
        _require_non_empty_string(block.get("status"), code="missing_field", path=f"{path}.status", errors=errors)
        if block.get("alert_severity") is None:
            _add(errors, "missing_field", "alert_severity is required", f"{path}.alert_severity")
        else:
            _require_vocab_name(block["alert_severity"], vocabs.get("alert_severity"), path=f"{path}.alert_severity", errors=errors)
        if "contributors" in block:
            _add(errors, "rule_legacy_key", "authorship is metadata.contributors", f"{path}.contributors")
        if block.get("schema") is not None and block["schema"] not in platforms()[platform]:
            _add(errors, "rule_block_schema", f"{block['schema']!r} is not one of {', '.join(sorted(platforms()[platform]))}", f"{path}.schema")
        for key in ("contract", "release", "active"):
            if key in block:
                _add(errors, "unknown_key", f"{key!r} is reserved", f"{path}.{key}")
        payloads[platform] = {k: v for k, v in block.items() if k not in (*ENVELOPE_ONLY, "contributors")}
    for issue in validate_platform_blocks(payloads, rule_name):
        errors.append(CheckError(issue.code, issue.message, re.sub(r"^configurations\.", f"{base}.", issue.path)))


def validate_body(doc: dict[str, Any], vocabs: dict[str, Vocab]) -> list[CheckError]:
    """Everything of a `rule::2.0` document but `name` and `metadata`, which every revision shares."""
    errors: list[CheckError] = []
    for key in doc:
        if key in LEGACY_KEYS:
            _add(errors, "rule_legacy_key", f"{key} is a rule::1.x key; in rule::2.0 its place is {LEGACY_KEYS[key]}", str(key))
        elif key not in ROOT_KEYS:
            _add(errors, "unknown_key", f"{key!r} is not a key here", str(key))
    if not isinstance(doc.get("rule"), dict):
        _add(errors, "missing_field", "rule is a mapping, and required", "rule")
        return errors
    rule = doc["rule"]
    for key in rule:
        if key in LEGACY_KEYS and key not in RULE_KEYS:
            _add(errors, "rule_legacy_key", f"{key} is a rule::1.x key; in rule::2.0 its place is {LEGACY_KEYS[key]}", f"rule.{key}")
        elif key not in RULE_KEYS:
            _add(errors, "unknown_key", f"{key!r} is not a key here", f"rule.{key}")
    _require_non_empty_string(rule.get("description"), code="missing_field", path="rule.description", errors=errors)
    _uuid_list(rule.get("requirements"), "rule.requirements", errors, "rule_requirement_duplicate")
    if rule.get("mitre_attack") is not None:
        _require_token_list(rule["mitre_attack"], vocabs.get("att&ck"), path="rule.mitre_attack", errors=errors, id_mode=True, allow_empty=True)
    names = _fidelity(rule.get("fidelity"), vocabs, errors)
    _analysis(rule.get("analysis"), names, vocabs, errors)
    _detection(rule.get("detection"), doc.get("name"), vocabs, errors)
    return errors


def advisories(doc: dict[str, Any]) -> list[CheckError]:
    """The warnings a document alone shows: they never reject it."""
    found: list[CheckError] = []
    steps = ((doc.get("rule") or {}).get("analysis") or {}).get("steps") or []
    for step_index, step in enumerate(steps):
        for index, search in enumerate(step.get("searches") or []):
            path = f"rule.analysis.steps[{step_index}].searches[{index}]"
            if search.get("platform") in platforms() and search["platform"] not in (*SEARCH_LANGUAGE, "elastic"):
                _add(found, "search_not_runnable", f"{search['platform']} has no search language", f"{path}.platform")
            used = {name for name, _ in placeholders(str(search.get("query") or ""))}
            for name in search.get("parameters") or {}:
                if name not in used:
                    _add(found, "search_parameter_unused", f"no placeholder uses {name}", f"{path}.parameters.{name}")
    return found
