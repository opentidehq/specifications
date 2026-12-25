"""The reference for specs/platforms/rapid7-1.0.md (beta): the block's checks and the requests deploy sends.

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


def block_codes(rule: dict[str, Any]) -> list[str]:
    """The block's constraints (spec, "Constraints"), in the order the spec lists them."""
    block = rule["configurations"]["rapid7"]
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
    elif action == "investigation" and derived_priority(rule) == "INFO":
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


def derived_priority(rule: dict[str, Any]) -> str:
    """The priority of the rule's severity; no severity is the rule's default, Informational."""
    return SEVERITY[(rule.get("response") or {}).get("alert_severity") or "Informational"]


def r7_priority(rule: dict[str, Any]) -> str | None:
    """Spec, "Priority". A block that validates never derives INFO for an investigation."""
    block = rule["configurations"]["rapid7"]
    action = block.get("action", "alert")
    if action in NO_PRIORITY:
        return None
    if block.get("priority"):
        return PRIORITIES[block["priority"]]
    return derived_priority(rule)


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


OWNED = ("name", "description", "rule_action", "priority_level", "recommendation", "match_value", "threshold")
TOKEN = re.compile(r"""'''.*?'''|"[^"]*"|'[^']*'|/(?:\\/|[^/])*/i?|!?[=<>]=?=?|[()\[\],]|[^\s()\[\],=!<>"']+""", re.S)
FROM = re.compile(r"""^\s*from\s*\(\s*event_type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s)]+))\s*\)""", re.I)


def leql_tokens(query: str) -> list[str] | None:
    """The tokens deploy compares queries by (spec, "Reading a rule"): white space between tokens does not
    count, nor do quotes around the from clause's event type. None when the text does not tokenise whole."""
    match = FROM.match(query)
    head: list[str] = []
    rest = query
    if match:
        head = ["from", "(", "event_type", "=", next(g for g in match.groups() if g is not None), ")"]
        rest = query[match.end():]
    tokens = TOKEN.findall(rest)
    if TOKEN.sub("", rest).strip():
        return None
    return head + tokens


def same_query(a: str | None, b: str | None) -> bool:
    if a is None or b is None:
        return a == b
    ta, tb = leql_tokens(a), leql_tokens(b)
    if ta is None or tb is None:
        return a == b
    return ta == tb


def owned(body: dict[str, Any]) -> dict[str, Any]:
    return {key: body.get(key) for key in OWNED}


def read_remote(resource: dict[str, Any]) -> dict[str, Any]:
    """A RuleResource as deploy reads it (spec, "Reading a rule")."""
    rule = resource["rule"]
    if (rule.get("condition") or {}).get("type") != "LEQL":
        raise ValueError("rapid7_rule_unreadable")
    threshold = rule.get("threshold")
    if threshold is not None:
        threshold = {
            "condition": threshold.get("condition"),
            "timespan": threshold.get("timespan"),
            "group_by": list(threshold.get("group_by") or []),
            "count_by": list(threshold.get("count_by") or []),
        }
    codes: list[str] = []
    for technique in rule.get("techniques") or []:
        codes.append(technique["code"])
        codes.extend(sub["code"] for sub in technique.get("sub_techniques") or [])
    return {
        "name": rule.get("name"),
        "description": rule.get("description") or "",
        "rule_action": rule.get("rule_action"),
        "priority_level": rule.get("priority_level"),
        "recommendation": rule.get("recommendation") or "",
        "match_value": rule["condition"].get("value"),
        "threshold": threshold,
        "techniques": codes,
    }


def update_events(compiled: dict[str, Any], resource: dict[str, Any]) -> list[dict[str, Any]]:
    """One SET per owned field that differs, in the compiled body's order, then REMOVE and ADD per technique."""
    remote = read_remote(resource)
    events: list[dict[str, Any]] = []
    want, have = owned(compiled), owned(remote)
    want["recommendation"] = want["recommendation"] or ""
    for field in OWNED:
        if want[field] is None and (field == "priority_level" or have[field] is None):
            continue
        equal = same_query(want[field], have[field]) if field == "match_value" else want[field] == have[field]
        if not equal:
            events.append({"type": "SET", "field": field, "old_value": have[field], "new_value": want[field]})
    parents = {t.split(".", 1)[0] for t in compiled["techniques"]}
    for technique in remote["techniques"]:
        if technique not in compiled["techniques"] and technique not in parents:
            events.append({"type": "REMOVE", "field": "technique", "old_value": technique})
    for technique in compiled["techniques"]:
        if technique not in remote["techniques"]:
            events.append({"type": "ADD", "field": "technique", "new_value": technique})
    return events


def event_type(rule: dict[str, Any]) -> str:
    match = FROM.match(str(rule["configurations"]["rapid7"]["query"]))
    assert match
    return next(g for g in match.groups() if g is not None)


def where_clause(rule: dict[str, Any]) -> str:
    query = str(rule["configurations"]["rapid7"]["query"]).strip()
    match = FROM.match(query)
    assert match
    return query[match.end():].strip()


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
            "next": "&position=<position>, until position is null or absent",
            "read": {"rule_set": "CDR", "description_missing": "GET /idr/v1/rules/{rrn}"},
            "quota": "metadata.cdr.remaining",
            "match": {"field": "rule.description", "line": f"opentide: {uuid}"},
        },
        "rule-rapid7-complete-1.0.live.api.json": {
            "method": "POST",
            "url": "https://eu.rest.logs.insight.rapid7.com/query/logs",
            "after": "GET https://eu.rest.logs.insight.rapid7.com/management/logs: a log whose event_type is ingress_auth, case-insensitively",
            "headers": {"x-api-key": "$RAPID7_API_KEY", "Content-Type": "application/json"},
            "body": {"event_type": [event_type(complete)], "leql": {"statement": where_clause(complete), "during": {"time_range": "last 1 min"}}},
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
