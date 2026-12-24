"""The reference for specs/platforms/rapid7-1.0.md (draft): the block's checks and the requests deploy sends.

It derives every request golden under fixtures/platforms/rapid7/ from a rule fixture and the fixture
tenant, so a golden cannot drift from the spec's text. `python3 scripts/rapid7_reference.py --write`
rewrites the goldens; the tests compare without writing.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "fixtures" / "platforms" / "rapid7"
VALID = ROOT / "fixtures" / "platforms" / "rapid7"
SAMPLE_RRN = "rrn:cba:eu:00000000-0000-4000-8000-000000000000:detection-rule:9UB6ZVX1HZKF"

ACTIONS = {
    "alert": "CREATES_ALERTS",
    "investigation": "CREATES_INVESTIGATIONS",
    "notable": "TRACKS_NOTABLE_EVENTS",
    "assess": "ASSESS_ACTIVITY",
}
NO_PRIORITY = {"notable", "assess"}
PRIORITIES = {"info": "INFO", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
SEVERITY = {"Informational": "INFO", "Low": "LOW", "Medium": "MEDIUM", "High": "HIGH", "Critical": "CRITICAL"}
WINDOW = re.compile(r"^([1-9][0-9]*)([mh])$")
COUNT_MAX = 5000
GROUP_BY_MAX = 3
COUNT_BY_MAX = 1
HEADERS = {"X-Api-Key": "$RAPID7_API_KEY", "Content-Type": "application/json", "Accept-version": "strong-force-preview"}


def window_minutes(value: Any) -> int | None:
    match = WINDOW.match(str(value))
    if not match:
        return None
    count = int(match.group(1))
    return count * 60 if match.group(2) == "h" else count


def block_codes(block: dict[str, Any]) -> list[str]:
    """The block's constraints (spec, "Constraints"), in the order the spec lists them."""
    codes: list[str] = []
    query = str(block.get("query", "")).strip()
    if not re.match(r"^from\s*\(\s*event_type\s*=", query):
        codes.append("leql_rule_needs_from")
    elif not re.search(r"\)\s*where\s*\(", query):
        codes.append("leql_rule_needs_where")
    action = block.get("action", "alert")
    if action not in ACTIONS:
        codes.append("rapid7_action")
    priority = block.get("priority")
    if priority is not None:
        if priority not in PRIORITIES or action in NO_PRIORITY or (action == "investigation" and priority == "info"):
            codes.append("rapid7_priority")
    threshold = block.get("threshold")
    if threshold is not None:
        low, high = threshold.get("min"), threshold.get("max")
        bad = low is None and high is None
        for value in (low, high):
            if value is not None and not (isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= COUNT_MAX):
                bad = True
        if isinstance(low, int) and isinstance(high, int) and low > high:
            bad = True
        if bad:
            codes.append("rapid7_threshold")
        minutes = window_minutes(threshold.get("within"))
        if minutes is None or minutes > 24 * 60:
            codes.append("rapid7_window")
        if len(threshold.get("group_by") or []) > GROUP_BY_MAX:
            codes.append("rapid7_group_by")
        if len(threshold.get("count_by") or []) > COUNT_BY_MAX:
            codes.append("rapid7_count_by")
    return codes


def r7_name(rule: dict[str, Any]) -> str:
    return rule["configurations"]["rapid7"].get("name") or rule["name"]


def r7_description(rule: dict[str, Any]) -> str:
    """The rule's description with its white space collapsed, a blank line, then the marker line."""
    text = " ".join(str(rule.get("description", "")).split())
    return f"{text}\n\nopentide: {rule['metadata']['uuid'].lower()}"


def r7_priority(rule: dict[str, Any]) -> str | None:
    block = rule["configurations"]["rapid7"]
    action = block.get("action", "alert")
    if action in NO_PRIORITY:
        return None
    if block.get("priority"):
        return PRIORITIES[block["priority"]]
    derived = SEVERITY.get((rule.get("response") or {}).get("alert_severity"), "MEDIUM")
    if action == "investigation" and derived == "INFO":
        return "LOW"
    return derived


def r7_threshold(block: dict[str, Any]) -> dict[str, Any] | None:
    threshold = block.get("threshold")
    if threshold is None:
        return None
    low, high = threshold.get("min"), threshold.get("max")
    condition = f"{'' if low is None else low}..{'' if high is None else high}"
    return {
        "condition": condition,
        "timespan": str(threshold["within"]),
        "group_by": list(threshold.get("group_by") or []),
        "count_by": list(threshold.get("count_by") or []),
    }


def techniques(rule: dict[str, Any]) -> list[str]:
    seen: list[str] = []
    for technique in rule.get("techniques") or []:
        if technique not in seen:
            seen.append(technique)
    return seen


def build_body(rule: dict[str, Any], strategy: str = "RELEASE") -> dict[str, Any]:
    """The create body (spec, "Compiled body"): keys in this order, absent ones left out."""
    block = rule["configurations"]["rapid7"]
    action = block.get("action", "alert")
    if strategy == "PREVIEW" and action in {"alert", "investigation"}:
        action = "notable"
    body: dict[str, Any] = {
        "name": r7_name(rule),
        "description": r7_description(rule),
        "rule_action": "OFF" if strategy == "DISABLEMENT" else ACTIONS[action],
    }
    priority = None if action in NO_PRIORITY else r7_priority(rule)
    if priority is not None and strategy != "DISABLEMENT":
        body["priority_level"] = priority
    if block.get("recommendation"):
        body["recommendation"] = " ".join(str(block["recommendation"]).split())
    body["techniques"] = techniques(rule)
    body["match_value"] = str(block["query"]).strip()
    threshold = r7_threshold(block)
    if threshold is not None:
        body["threshold"] = threshold
    return body


def owned(body: dict[str, Any]) -> dict[str, Any]:
    return {key: body.get(key) for key in ("name", "description", "recommendation", "rule_action", "priority_level", "match_value", "threshold")}


def update_events(compiled: dict[str, Any], remote: dict[str, Any]) -> list[dict[str, Any]]:
    """One SET per owned field that differs, then REMOVE and ADD per technique (spec, "Update")."""
    events: list[dict[str, Any]] = []
    want, have = owned(compiled), owned(remote)
    for field in want:
        if want[field] != have[field] and want[field] is not None:
            events.append({"type": "SET", "field": field, "old_value": have[field], "new_value": want[field]})
    for technique in remote.get("techniques") or []:
        if technique not in compiled["techniques"]:
            events.append({"type": "REMOVE", "field": "technique", "old_value": technique})
    for technique in compiled["techniques"]:
        if technique not in (remote.get("techniques") or []):
            events.append({"type": "ADD", "field": "technique", "new_value": technique})
    return events


def load(name: str) -> dict[str, Any]:
    return yaml.safe_load((VALID / name).read_text(encoding="utf-8"))


def goldens() -> dict[str, Any]:
    complete = load("rule-rapid7-complete-1.0.yaml")
    minimal = load("rule-rapid7-minimal-1.0.yaml")
    remote = json.loads((GOLDEN / "rule-rapid7-complete-1.0.remote.json").read_text(encoding="utf-8"))
    path = f"/idr/v1/rules/{SAMPLE_RRN}"
    body = build_body(complete)
    uuid = complete["metadata"]["uuid"]
    return {
        "rule-rapid7-complete-1.0.create.api.json": {"method": "POST", "url": "https://eu.api.insight.rapid7.com/idr/v1/rules/create", "headers": HEADERS, "body": body},
        "rule-rapid7-minimal-1.0.create.api.json": {"method": "POST", "url": "https://eu.api.insight.rapid7.com/idr/v1/rules/create", "headers": HEADERS, "body": build_body(minimal)},
        "rule-rapid7-minimal-1.0.preview.api.json": {"method": "POST", "url": "https://eu.api.insight.rapid7.com/idr/v1/rules/create", "headers": HEADERS, "body": build_body(minimal, "PREVIEW")},
        "rule-rapid7-complete-1.0.update.api.json": {"method": "POST", "url": "https://eu.api.insight.rapid7.com/idr/v1/rules/update", "headers": HEADERS, "body": [{"rrn": SAMPLE_RRN, "events": update_events(body, remote)}]},
        "rule-rapid7-complete-1.0.disable.api.json": {"method": "POST", "url": "https://eu.api.insight.rapid7.com/idr/v1/rules/update", "headers": HEADERS, "body": [{"rrn": SAMPLE_RRN, "events": [{"type": "SET", "field": "rule_action", "old_value": body["rule_action"], "new_value": "OFF"}]}]},
        "rule-rapid7-complete-1.0.delete.api.json": {"method": "DELETE", "url": f"https://eu.api.insight.rapid7.com{path}", "headers": {k: v for k, v in HEADERS.items() if k != "Content-Type"}},
        "rule-rapid7-complete-1.0.lookup.api.json": {
            "method": "GET",
            "url": "https://eu.api.insight.rapid7.com/idr/v1/rules?size=100",
            "headers": {k: v for k, v in HEADERS.items() if k != "Content-Type"},
            "match": {"field": "rule.description", "line": f"opentide: {uuid}"},
        },
    }


def dump(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        for name, value in goldens().items():
            (GOLDEN / name).write_text(dump(value), encoding="utf-8")
    else:
        for name, value in goldens().items():
            print(name)
            print(dump(value))
