#!/usr/bin/env python3
"""Reference model of the drift comparison of specs/drift.md, for its fixtures.

A rule is in sync on a tenant exactly when the platform's deploy would skip
the write. This module restates each platform's deploy unchanged check, as
opentide's connectors make it, closely enough to check that every held body
under fixtures/drift/<platform>/ yields exactly its expected differences. It
is not an implementation of drift detection: opentide's parity test runs the
same fixtures through the connectors' own checks.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "drift"

Difference = tuple[str, str]


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _kind(expected: Any, held: Any) -> str:
    if expected is None:
        return "added"
    if held is None:
        return "missing"
    return "changed"


def _is_empty(value: Any) -> bool:
    return value is None or value is False or value in ("", [], {})


# --------------------------------------------------------------------------
# Datadog: the owned properties (datadog-1.0, RFC 0022 section 8.2).
# --------------------------------------------------------------------------

DATADOG_OWNED = (
    "name",
    "isEnabled",
    "queries",
    "cases",
    "options",
    "message",
    "tags",
    "groupSignalsBy",
    "hasExtendedTitle",
)
DATADOG_ANOMALY_DEFAULTS = {
    "bucketDuration": 300,
    "learningDuration": 24,
    "detectionTolerance": 5,
    "instantaneousBaselineTimeoutMinutes": 30,
}
DATADOG_NEW_VALUE_DEFAULTS = {"learningThreshold": 0, "instantaneousBaselineTimeoutMinutes": 30}


def _dd_default_like(value: Any) -> bool:
    if _is_number(value):
        return value == 0
    return _is_empty(value)


def _dd_same_scalar(ours: Any, theirs: Any) -> bool:
    if _is_number(ours) and _is_number(theirs):
        return float(ours) == float(theirs)
    if isinstance(ours, str) and isinstance(theirs, str):
        return ours.rstrip() == theirs.rstrip()
    return ours == theirs and type(ours) is type(theirs)


def _dd_covers(ours: Any, theirs: Any) -> bool:
    if theirs is None:
        return _dd_default_like(ours)
    if isinstance(ours, dict) and isinstance(theirs, dict):
        return all(_dd_covers(value, theirs.get(key)) for key, value in ours.items())
    if isinstance(ours, list) and isinstance(theirs, list):
        return len(ours) == len(theirs) and all(_dd_covers(a, b) for a, b in zip(ours, theirs, strict=True))
    return _dd_same_scalar(ours, theirs)


def _dd_with_defaults(compiled: dict[str, Any]) -> dict[str, Any]:
    body = json.loads(json.dumps(compiled))
    for query in body.get("queries") or []:
        if isinstance(query, dict):
            query.setdefault("hasOptionalGroupByFields", False)
    options = body.get("options")
    if isinstance(options, dict):
        travel = options.get("impossibleTravelOptions")
        if isinstance(travel, dict):
            travel.setdefault("detectIpTransition", False)
        for key, defaults in (
            ("anomalyDetectionOptions", DATADOG_ANOMALY_DEFAULTS),
            ("newValueOptions", DATADOG_NEW_VALUE_DEFAULTS),
        ):
            method = options.get(key)
            if isinstance(method, dict):
                method.setdefault("instantaneousBaseline", False)
                for name, value in defaults.items():
                    method.setdefault(name, value)
        if options.get("detectionMethod") == "anomaly_detection":
            options.pop("evaluationWindow", None)
    body.setdefault("groupSignalsBy", [])
    return body


def datadog(compiled: dict[str, Any], held: dict[str, Any], action: str) -> list[Difference]:
    """Datadog's unchanged check: a DISABLEMENT compares `isEnabled` alone."""
    if action == "disable":
        observed = held.get("isEnabled")
        return [] if observed is False else [("isEnabled", _kind(False, observed))]
    ours_body = _dd_with_defaults(compiled)
    found: list[Difference] = []
    for key in DATADOG_OWNED:
        ours, theirs = ours_body.get(key), held.get(key)
        if key == "tags":
            differs = {str(tag) for tag in ours or []} != {str(tag) for tag in theirs or []}
        elif ours is None:
            differs = theirs is not None and not _dd_default_like(theirs)
        else:
            differs = not _dd_covers(ours, theirs)
        if differs:
            found.append((key, _kind(ours, theirs)))
    return found


# --------------------------------------------------------------------------
# Sentinel: ARM replaces the whole resource (sentinel-1.0).
# --------------------------------------------------------------------------

SENTINEL_SERVER = ("etag", "id", "name", "type", "systemData")
SENTINEL_SERVER_PROPERTIES = ("lastModifiedUtc",)
SENTINEL_DURATIONS = ("queryFrequency", "queryPeriod", "suppressionDuration", "lookbackDuration")
_DURATION = re.compile(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$")


def _seconds(text: str) -> int | None:
    match = _DURATION.match(text)
    if not match or text in ("P", "PT"):
        return None
    days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
    return ((days * 24 + hours) * 60 + minutes) * 60 + seconds


def _below(level: str, key: str) -> str:
    return {
        ("rule", "properties"): "properties",
        ("properties", "incidentConfiguration"): "incident",
        ("incident", "groupingConfiguration"): "grouping",
    }.get((level, key), "other")


def _sn_arm_default(key: str, held: Any) -> bool:
    if key == "triggerOperator":
        return held == "GreaterThan"
    if key == "triggerThreshold":
        return _is_number(held) and held == 0
    return False


def _sn_same(level: str, key: str, sent: Any, held: Any) -> bool:
    if isinstance(sent, dict) and isinstance(held, dict):
        return not _sn_members(sent, held, _below(level, key), "")
    if isinstance(sent, list) and isinstance(held, list):
        return len(sent) == len(held) and all(
            _sn_same("other", "", a, b) for a, b in zip(sent, held, strict=True)
        )
    if (
        isinstance(sent, str)
        and isinstance(held, str)
        and level in ("properties", "grouping")
        and key in SENTINEL_DURATIONS
    ):
        a, b = _seconds(sent), _seconds(held)
        return a == b if a is not None and b is not None else sent == held
    if _is_number(sent) and _is_number(held):
        return float(sent) == float(held)
    return (sent == held and type(sent) is type(held)) or (_is_empty(sent) and _is_empty(held))


def _sn_members(sent: dict[str, Any], held: dict[str, Any], level: str, prefix: str) -> list[Difference]:
    found: list[Difference] = []
    for key, value in sent.items():
        if key not in held:
            if key == "enabled" or not _is_empty(value):
                found.append((prefix + key, "missing"))
            continue
        have = held[key]
        if level == "rule" and key == "properties" and isinstance(value, dict) and isinstance(have, dict):
            found.extend(_sn_members(value, have, "properties", "properties."))
        elif not _sn_same(level, key, value, have):
            found.append((prefix + key, _kind(value, have)))
    for key, have in held.items():
        if (
            key in sent
            or (level == "rule" and key in SENTINEL_SERVER)
            or (level == "properties" and key in SENTINEL_SERVER_PROPERTIES)
            or _is_empty(have)
            or (level == "properties" and _sn_arm_default(key, have))
        ):
            continue
        found.append((prefix + key, "added"))
    return found


def sentinel(compiled: dict[str, Any], held: dict[str, Any], action: str) -> list[Difference]:
    """Sentinel's unchanged check: every member sent is held, every other held member is ARM's."""
    del action  # a DISABLEMENT's body already says `enabled: false`
    return _sn_members(compiled, held, "rule", "")


# --------------------------------------------------------------------------
# Elastic: Kibana replaces the whole rule (elastic-1.0).
# --------------------------------------------------------------------------

ELASTIC_PRESERVED = (
    "actions",
    "exceptions_list",
    "response_actions",
    "timeline_id",
    "timeline_title",
    "concurrent_searches",
    "items_per_search",
    "meta",
    "output_index",
    "namespace",
    "throttle",
)
ELASTIC_KIBANA_WRITES = (
    "id",
    "created_at",
    "created_by",
    "updated_at",
    "updated_by",
    "revision",
    "version",
    "immutable",
    "rule_source",
    "execution_summary",
)
ELASTIC_DEFAULTS = {"max_signals": 100, "interval": "5m", "from": "now-6m", "to": "now"}


def _el_same(sent: Any, held: Any) -> bool:
    if isinstance(sent, dict) and isinstance(held, dict):
        return all(
            _el_same(value, held[key]) if key in held else _is_empty(value) for key, value in sent.items()
        ) and all(key in sent or _is_empty(value) for key, value in held.items())
    if isinstance(sent, list) and isinstance(held, list):
        return len(sent) == len(held) and all(_el_same(a, b) for a, b in zip(sent, held, strict=True))
    if _is_number(sent) and _is_number(held):
        return float(sent) == float(held)
    return sent == held and type(sent) is type(held)


def elastic(compiled: dict[str, Any], held: dict[str, Any], action: str) -> list[Difference]:
    """Elastic's unchanged check, on the body a deploy would send."""
    sent = dict(compiled)
    sent["enabled"] = action != "disable"
    for key in ELASTIC_PRESERVED:
        if key not in sent and key in held:
            sent[key] = held[key]
    found: list[Difference] = []
    for key, value in sent.items():
        if key in held:
            if not _el_same(value, held[key]):
                found.append((key, _kind(value, held[key])))
        elif not _is_empty(value):
            found.append((key, "missing"))
    for key, have in held.items():
        if (
            key in sent
            or key in ELASTIC_KIBANA_WRITES
            or _is_empty(have)
            or (key in ELASTIC_DEFAULTS and _el_same(ELASTIC_DEFAULTS[key], have))
        ):
            continue
        found.append((key, "added"))
    return found


CHECKS: dict[str, Callable[[dict[str, Any], dict[str, Any], str], list[Difference]]] = {
    "datadog": datadog,
    "sentinel": sentinel,
    "elastic": elastic,
}


def verdict(platform: str, compiled: dict[str, Any], held: dict[str, Any] | None, action: str) -> tuple[str, list[Difference]]:
    """The state and the differences of one expectation (specs/drift.md, States)."""
    if action == "delete":
        return ("in_sync" if held is None else "lingering"), []
    if held is None:
        return "missing", []
    found = CHECKS[platform](compiled, held, action)
    return ("drifted" if found else "in_sync"), found


def load(platform: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """A platform's compiled body and its cases, each with its held body read."""
    root = FIXTURES / platform
    expected = json.loads((root / "expected.json").read_text(encoding="utf-8"))
    compiled = json.loads((root / expected["compiled"]).read_text(encoding="utf-8"))
    cases = []
    for case in expected["cases"]:
        held = None if case["held"] is None else json.loads((root / case["held"]).read_text(encoding="utf-8"))
        cases.append({**case, "held_body": held})
    return compiled, cases
