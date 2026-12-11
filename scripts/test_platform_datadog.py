#!/usr/bin/env python3
"""Consistency tests for specs/platforms/datadog-1.0.md, its fixtures, and the specs that list Datadog.

The request bodies under fixtures/platforms/datadog/ are the goldens implementations compare against.
These tests derive each body from its source rule fixture and the fixture tenant by the spec's rules
(name, the query and case mapping, options in seconds and days, severity, the derived message and
tags, preview, update, disable, validation, the --live search), so a golden cannot drift from the text.
The create goldens were also produced by opentide 1.2.0's `deploy --dry-run --json` on that tenant.
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from object_fixtures import (
    DATADOG_ANOMALY_LEARNING,
    DATADOG_BUCKETS,
    DATADOG_WINDOWS,
    EXPECTED_INVALID_CODES,
    datadog_advisories,
    datadog_days,
    datadog_query_name,
    datadog_tag_problem,
    load_vocabularies,
    parse_datadog_condition,
    validate_datadog_block,
    validate_fixture_file,
)

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "platforms" / "datadog-1.0.md"
RFC = ROOT / "rfcs" / "0022-datadog-cloud-siem-platform.md"
INDEX = ROOT / "specs" / "platforms" / "index.md"
FIXTURES = ROOT / "fixtures"
GOLDEN = FIXTURES / "platforms" / "datadog"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
RULES_PATH = "/api/v2/security_monitoring/rules"
VALIDATION_PATH = "/api/v2/security_monitoring/rules/validation"
SEARCH_PATH = "/api/v2/logs/events/search"
SAMPLE_RULE_ID = "q7x-2mf-k9d"
SAMPLE_VERSION = 3
SAMPLE_NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)

SEVERITY = {"Informational": "info", "Low": "low", "Medium": "medium", "High": "high", "Critical": "critical"}
TACTICS = [
    ("Reconnaissance", "TA0043"),
    ("Resource Development", "TA0042"),
    ("Initial Access", "TA0001"),
    ("Execution", "TA0002"),
    ("Persistence", "TA0003"),
    ("Privilege Escalation", "TA0004"),
    ("Stealth", "TA0005"),
    ("Defense Impairment", "TA0112"),
    ("Credential Access", "TA0006"),
    ("Discovery", "TA0007"),
    ("Lateral Movement", "TA0008"),
    ("Collection", "TA0009"),
    ("Command and Control", "TA0011"),
    ("Exfiltration", "TA0010"),
    ("Impact", "TA0040"),
]
CONSTRAINTS = [
    "datadog_method_unsupported",
    "datadog_duration",
    "datadog_window_order",
    "datadog_query_name",
    "datadog_measure",
    "datadog_detection_option",
    "datadog_signal_group_by",
    "datadog_condition",
    "datadog_severity",
    "datadog_case_name",
    "datadog_tag",
    "datadog_third_party",
    "datadog_sequence",
    "datadog_schedule",
    "datadog_calculated_field",
    "datadog_rule_reference",
]
ADVISORIES = ["datadog_condition_mixed", "datadog_message_template"]
DEPLOY_CODES = [
    "datadog_notification_alias",
    "datadog_tenant_unauthorized",
    "datadog_tenant_unreachable",
    "datadog_site",
    "datadog_rate_limited",
    "datadog_rule_invalid",
    "datadog_create_unconfirmed",
    "datadog_concurrent_modification",
    "datadog_rule_missing",
    "datadog_rule_recreated",
    "datadog_rule_default",
    "datadog_request_failed",
    "datadog_rule_reference",
]
VALID = [
    "rule-datadog-threshold-1.0.yaml",
    "rule-datadog-count-distinct-1.0.yaml",
    "rule-datadog-new-value-1.0.yaml",
    "rule-datadog-anomaly-1.0.yaml",
    "rule-datadog-impossible-travel-1.0.yaml",
    "rule-datadog-third-party-1.2.yaml",
    "rule-datadog-sequence-1.2.yaml",
    "rule-datadog-scheduled-1.2.yaml",
    "rule-datadog-signal-correlation-1.2.yaml",
]
# golden -> (source fixture, call)
GOLDENS = {
    "rule-datadog-threshold-1.0.create.api.json": ("rule-datadog-threshold-1.0.yaml", "create"),
    "rule-datadog-threshold-1.0.validate.api.json": ("rule-datadog-threshold-1.0.yaml", "validate"),
    "rule-datadog-threshold-1.0.update.api.json": ("rule-datadog-threshold-1.0.yaml", "update"),
    "rule-datadog-threshold-1.0.disable.api.json": ("rule-datadog-threshold-1.0.yaml", "disable"),
    "rule-datadog-count-distinct-1.0.create.api.json": ("rule-datadog-count-distinct-1.0.yaml", "create"),
    "rule-datadog-new-value-1.0.create.api.json": ("rule-datadog-new-value-1.0.yaml", "create"),
    "rule-datadog-anomaly-1.0.create.api.json": ("rule-datadog-anomaly-1.0.yaml", "create"),
    "rule-datadog-impossible-travel-1.0.create.api.json": ("rule-datadog-impossible-travel-1.0.yaml", "create"),
    "rule-datadog-then-1.1.create.api.json": ("rule-datadog-then-1.1.yaml", "create"),
    "rule-datadog-new-value-threshold-1.1.create.api.json": ("rule-datadog-new-value-threshold-1.1.yaml", "create"),
    "rule-datadog-impossible-travel-location-1.1.create.api.json": ("rule-datadog-impossible-travel-location-1.1.yaml", "create"),
    "rule-datadog-third-party-1.2.create.api.json": ("rule-datadog-third-party-1.2.yaml", "create"),
    "rule-datadog-third-party-1.2.update.api.json": ("rule-datadog-third-party-1.2.yaml", "update"),
    "rule-datadog-sequence-1.2.create.api.json": ("rule-datadog-sequence-1.2.yaml", "create"),
    "rule-datadog-scheduled-1.2.create.api.json": ("rule-datadog-scheduled-1.2.yaml", "create"),
    "rule-datadog-signal-correlation-1.2.create.api.json": ("rule-datadog-signal-correlation-1.2.yaml", "create"),
}
# The deployment state the goldens are compiled against: the Datadog id each referenced rule holds on
# the fixture tenant (specs/platforms/datadog-1.0.md#rule-references).
STATE = {
    "00000000-0000-4000-8003-000000000110": SAMPLE_RULE_ID,
    "00000000-0000-4000-8003-000000000141": "k2p-8vn-4cx",
}
LIVE_GOLDEN = "rule-datadog-threshold-1.0.search.api.json"
# specs/deployment.md, the bundled statuses the fixtures use.
STRATEGY = {"PRODUCTION": "RELEASE", "STAGING": "PREVIEW"}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _codes(errors: list[Any]) -> set[str]:
    return {error.code for error in errors}


def _attack() -> dict[str, dict[str, Any]]:
    doc = tomllib.loads(_read(ROOT / "vocabularies" / "att&ck.vocab.toml"))
    return {key["id"]: key for key in doc["keys"]}


# --- the spec's derivations ------------------------------------------------------------------------


def dd_severity(rule: dict[str, Any], case: dict[str, Any]) -> str:
    """specs/platforms/datadog-1.0.md#severity."""
    if case.get("severity") is not None:
        return case["severity"]
    written = str((rule.get("response") or {}).get("alert_severity") or "").strip().lower()
    return {k.lower(): v for k, v in SEVERITY.items()}.get(written, "info")


def slug(text: str) -> str:
    out = ""
    for ch in text:
        if ch.isascii() and ch.isalnum():
            out += ch.lower()
        elif out and not out.endswith("-"):
            out += "-"
    return out.rstrip("-")


def plain_sources(searches: list[str]) -> list[str]:
    """specs/platforms/datadog-1.0.md#tags: the values of the plain `source:` terms, in order."""
    found: list[str] = []
    for search in searches:
        for match in re.finditer(r"(?:(?<=^)|(?<=[\s(+]))(-?)source:([^\s()\"\\]+)", search):
            before = search[: match.start()].rstrip()
            negated = match.group(1) == "-" or re.search(r"(?:^|[\s(])NOT$", before) is not None
            value = match.group(2)
            if not negated and not any(ch in value for ch in "*?") and value.lower() not in found:
                found.append(value.lower())
    return found


def derived_tags(rule: dict[str, Any], block: dict[str, Any], attack: dict[str, dict[str, Any]]) -> list[str]:
    tags = [f"source:{s}" for s in plain_sources([q["query"] for q in block["queries"]]) if datadog_tag_problem(f"source:{s}") is None]
    parents: list[str] = []
    for tid in rule.get("techniques") or []:
        parent = tid.split(".")[0]
        if parent not in parents:
            parents.append(parent)
    stages: set[str] = set()
    technique_tags = []
    for tid in parents:
        key = attack.get(tid)
        if key is None or key["name"].startswith(("Mobile : ", "Industrial : ")):
            continue
        technique_tags.append(f"technique:{tid.lower()}-{slug(key['name'])}")
        stages.update(stage.lower() for stage in key.get("tide.vocab.stages", []))
    stages = {"stealth" if s == "defense evasion" else "privilege escalation" if s == "priviledge escalation" else s for s in stages}
    tags += [f"tactic:{tid.lower()}-{slug(name)}" for name, tid in TACTICS if name.lower() in stages]
    tags += technique_tags
    if not any(tag[:9].lower() == "security:" for tag in block.get("tags") or []):
        tags.append("security:attack")
    tags.append(f"opentide_uuid:{rule['metadata']['uuid'].lower()}")
    return tags


def escape_template(text: str) -> str:
    return text.replace("{{", "{ {").replace("}}", "} }")


def derived_message(rule: dict[str, Any], block: dict[str, Any]) -> str:
    """specs/platforms/datadog-1.0.md#message."""
    detection = block.get("detection") or {}
    method = detection.get("method", "threshold")
    window = detection.get("window", "5m")
    lines = []
    for index, query in enumerate(block["queries"]):
        name = query.get("name") or datadog_query_name(index)
        text = escape_template(query["query"].strip()).replace("`", "'")
        if method == "third_party":
            lines.append(f"- Root query searches logs: `{text}`")
        else:
            lines.append(f"- Query `{name}` searches {query.get('from', 'logs')}: `{text}`")
    if method in ("new_value", "sequence"):
        lines.append(f"- Detection method: {method}.")
    else:
        shown = "30m" if method == "anomaly" else window
        lines.append(f"- Detection method: {method}, over a {shown} window.")
    previous = None
    for step in detection.get("steps") or []:
        line = f"- Step `{step['name']}`: `{escape_template(step['condition'].strip())}` over {step['window']}"
        lines.append(f"{line}, within {step['within']} of `{previous}`." if previous else f"{line}.")
        previous = step["name"]
    schedule = block.get("schedule")
    if schedule:
        lines.append(f"- Runs on the schedule `{escape_template(schedule['rrule'])}` ({escape_template(schedule['timezone'])}).")
    for case in block["cases"]:
        label = escape_template(case.get("name") or "A case")
        if case.get("condition"):
            lines.append(f"- {label}: `{escape_template(case['condition'].strip())}`")
        elif case.get("query"):
            lines.append(f"- {label}: query `{escape_template(case['query'].strip()).replace('`', chr(39))}`")
        else:
            lines.append(f"- {label}.")
    sections = [f"## Goal\n{escape_template(rule['description'].strip())}", "## Strategy\n" + "\n".join(lines)]
    procedure = (rule.get("response") or {}).get("procedure")
    if isinstance(procedure, dict):
        procedure = "\n\n".join(f"### {k}\n{str(v).strip()}" for k, v in procedure.items() if v is not None)
    if isinstance(procedure, str) and procedure.strip():
        sections.append(f"## Triage and response\n{escape_template(procedure.strip())}")
    return "\n\n".join(sections)


def compile_query(index: int, query: dict[str, Any], method: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if query.get("name"):
        out["name"] = query["name"]
    elif query.get("new_value") is None:
        out["name"] = datadog_query_name(index)
    text = query["query"].strip()
    if query.get("rules"):
        ids = " OR ".join(STATE[uuid] for uuid in query["rules"])
        text = f"@workflow.rule.id:({ids})" + ("" if text == "*" else f" ({text})")
    out["query"] = text
    source = query.get("from", "logs")
    out["dataSource"] = "security_signals" if source == "signals" else source
    metrics = distinct = None
    if method == "impossible_travel":
        aggregation, metrics = "geo_data", [(query.get("location") or "@network.client.geoip").strip()]
    elif query.get("new_value") is not None:
        aggregation, metrics = "new_value", list(query["new_value"])
    elif query.get("count_distinct"):
        aggregation, distinct = "cardinality", [query["count_distinct"]]
    elif query.get("sum"):
        aggregation, metrics = "sum", [query["sum"]]
    elif query.get("max"):
        aggregation, metrics = "max", [query["max"]]
    else:
        aggregation = "count"
    out["aggregation"] = aggregation
    out["groupByFields"] = list(query.get("group_by") or [])
    out["distinctFields"] = distinct or []
    if metrics is not None:
        out["metrics"] = metrics
    if query.get("keep_missing_groups") is True:
        out["hasOptionalGroupByFields"] = True
    return out


def compile_options(block: dict[str, Any]) -> dict[str, Any]:
    detection = block.get("detection") or {}
    signal = block.get("signal") or {}
    method = detection.get("method", "threshold")
    options: dict[str, Any] = {
        "detectionMethod": {"anomaly": "anomaly_detection", "sequence": "sequence_detection"}.get(method, method),
        "evaluationWindow": 0 if method in ("new_value", "sequence") else DATADOG_WINDOWS["30m" if method == "anomaly" else str(detection.get("window", "5m"))],
        "keepAlive": DATADOG_WINDOWS[str(signal.get("keep_alive", "1h"))],
        "maxSignalDuration": DATADOG_WINDOWS[str(signal.get("max_duration", "1d"))],
        "decreaseCriticalityBasedOnEnv": signal.get("downgrade_non_production") is True,
    }
    learning = detection.get("learning")
    if method == "new_value":
        if detection.get("learning_threshold") is not None:
            options["newValueOptions"] = {
                "forgetAfter": datadog_days(detection["forget_after"], 1),
                "learningMethod": "threshold",
                "learningThreshold": detection["learning_threshold"],
            }
        else:
            options["newValueOptions"] = {
                "forgetAfter": datadog_days(detection["forget_after"], 1),
                "learningMethod": "duration",
                "learningDuration": datadog_days(learning or "1d", 0),
            }
    elif method == "anomaly":
        anomaly: dict[str, Any] = {}
        if detection.get("bucket"):
            anomaly["bucketDuration"] = DATADOG_BUCKETS[detection["bucket"]]
        if learning:
            anomaly["learningDuration"] = DATADOG_ANOMALY_LEARNING[learning]
        if detection.get("tolerance") is not None:
            anomaly["detectionTolerance"] = detection["tolerance"]
        options["anomalyDetectionOptions"] = anomaly
    elif method == "impossible_travel":
        baseline = detection.get("baseline_user_locations")
        travel: dict[str, Any] = {"baselineUserLocations": learning is not None if baseline is None else baseline is True}
        if learning is not None:
            travel["baselineUserLocationsDuration"] = datadog_days(learning, 1)
        if detection.get("detect_ip_transitions") is True:
            travel["detectIpTransition"] = True
        options["impossibleTravelOptions"] = travel
    elif method == "sequence":
        steps = detection["steps"]
        options["sequenceDetectionOptions"] = {
            "steps": [{"name": s["name"], "condition": s["condition"].strip(), "evaluationWindow": DATADOG_WINDOWS[s["window"]]} for s in steps],
            "stepTransitions": [
                {"parent": a["name"], "child": b["name"], "evaluationWindow": DATADOG_WINDOWS[b["within"]]} for a, b in zip(steps, steps[1:])
            ],
        }
    return options


def notifications(entries: list[str], setup: dict[str, Any], strategy: str) -> list[str]:
    return [] if strategy == "PREVIEW" else [n if n.startswith("@") else setup["notifications"][n] for n in entries]


def build_body(rule: dict[str, Any], tenant: dict[str, Any], attack: dict[str, dict[str, Any]], strategy: str | None = None) -> dict[str, Any]:
    """specs/platforms/datadog-1.0.md#compiled-body."""
    block = rule["configurations"]["datadog"]
    strategy = strategy or STRATEGY[block["status"]]
    setup = tenant["setup"]
    method = (block.get("detection") or {}).get("method", "threshold")
    cases = []
    third_party_cases = []
    for case in block["cases"]:
        out: dict[str, Any] = {"name": case.get("name") or "", "status": dd_severity(rule, case)}
        if case.get("condition"):
            out["condition"] = case["condition"].strip()
        out["notifications"] = notifications(case.get("notify") or [], setup, strategy)
        cases.append(out)
        if method == "third_party":
            third_party_cases.append({"name": out["name"], "status": out["status"], "query": case["query"].strip(), "notifications": out["notifications"]})
    if method == "third_party":
        queries = [
            {"name": "", "query": c["query"], "dataSource": "logs", "aggregation": "none", "groupByFields": [], "distinctFields": []}
            for c in third_party_cases
        ]
    else:
        queries = [compile_query(i, q, method) for i, q in enumerate(block["queries"])]
    body: dict[str, Any] = {
        "name": block.get("name") or rule["name"],
        "type": "log_detection",
        "isEnabled": strategy != "DISABLEMENT",
        "queries": queries,
        "cases": cases,
    }
    if method == "third_party":
        body["thirdPartyCases"] = third_party_cases
    body["options"] = compile_options(block)
    if method == "third_party":
        detection = block["detection"]
        options: dict[str, Any] = {}
        if detection.get("signal_title"):
            options["signalTitleTemplate"] = detection["signal_title"]
        options["defaultStatus"] = detection.get("default_severity") or dd_severity(rule, {})
        options["defaultNotifications"] = notifications(detection.get("default_notify") or [], setup, strategy)
        options["rootQueries"] = [{"query": q["query"].strip(), "groupByFields": list(q.get("group_by") or [])} for q in block["queries"]]
        body["options"]["thirdPartyRuleOptions"] = options
    if block.get("schedule"):
        schedule = block["schedule"]
        body["schedulingOptions"] = {k: schedule[k] for k in ("rrule", "timezone", "start") if k in schedule}
    if block.get("calculated_fields"):
        body["calculatedFields"] = [{"name": f["name"], "expression": f["expression"]} for f in block["calculated_fields"]]
    signal = block.get("signal") or {}
    if signal.get("group_by"):
        body["groupSignalsBy"] = list(signal["group_by"])
    body["hasExtendedTitle"] = signal.get("group_in_notification_title") is True
    body["message"] = block["message"].rstrip() if block.get("message") else derived_message(rule, block)
    tags = list(block.get("tags") or []) + derived_tags(rule, block, attack) + list(setup.get("tags") or [])
    if strategy == "PREVIEW":
        tags.append("opentide_strategy:preview")
    body["tags"] = list(dict.fromkeys(tags))
    return body


def with_defaults(body: dict[str, Any]) -> dict[str, Any]:
    """specs/platforms/datadog-1.0.md#unchanged-rules: what Datadog holds for a property left out."""
    out = json.loads(json.dumps(body))
    for query in out["queries"]:
        query.setdefault("hasOptionalGroupByFields", False)
    travel = out["options"].get("impossibleTravelOptions")
    if travel is not None:
        travel.setdefault("detectIpTransition", False)
    if "schedulingOptions" not in out:
        out["schedulingOptions"] = None
        out.setdefault("calculatedFields", [])
    out.setdefault("groupSignalsBy", [])
    return out


def build_request(rule: dict[str, Any], tenant: dict[str, Any], attack: dict[str, dict[str, Any]], call: str) -> dict[str, Any]:
    body = build_body(rule, tenant, attack)
    if call == "create":
        return {"method": "POST", "path": RULES_PATH, "body": body}
    if call == "validate":
        return {"method": "POST", "path": VALIDATION_PATH, "body": body}
    if call == "update":
        update = with_defaults(body)
        del update["type"]
        update["version"] = SAMPLE_VERSION
        return {"method": "PUT", "path": f"{RULES_PATH}/{SAMPLE_RULE_ID}", "body": update}
    if call == "disable":
        return {"method": "PUT", "path": f"{RULES_PATH}/{SAMPLE_RULE_ID}", "body": {"isEnabled": False, "version": SAMPLE_VERSION}}
    raise ValueError(call)


def build_live_search(query: str, now: datetime = SAMPLE_NOW) -> dict[str, Any]:
    """specs/platforms/datadog-1.0.md#query-validation: a search, one minute, one event."""
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    return {
        "method": "POST",
        "path": SEARCH_PATH,
        "body": {
            "filter": {"query": query.strip(), "from": (now - timedelta(minutes=1)).strftime(stamp), "to": now.strftime(stamp)},
            "page": {"limit": 1},
            "sort": "-timestamp",
        },
    }


def _tenant() -> dict[str, Any]:
    return tomllib.loads(_read(GOLDEN / "tenant.toml"))["tenants"][0]


def _rule(name: str) -> dict[str, Any]:
    return yaml.safe_load(_read(FIXTURES / "valid" / name))


def expected_goldens() -> dict[str, dict[str, Any]]:
    attack = _attack()
    out = {golden: build_request(_rule(src), _tenant(), attack, call) for golden, (src, call) in GOLDENS.items()}
    out[LIVE_GOLDEN] = build_live_search("source:okta @evt.name:user.session.start @evt.outcome:FAILURE")
    return out


def _json_after(text: str, marker: str) -> Any:
    return json.loads(text.split(marker, 1)[1].split("```json\n", 1)[1].split("\n```", 1)[0])


def _yaml_after(text: str, marker: str) -> Any:
    return yaml.safe_load(text.split(marker, 1)[1].split("```yaml\n", 1)[1].split("\n```", 1)[0])


# --- tests -----------------------------------------------------------------------------------------


class SpecShapeTests(unittest.TestCase):
    def test_frontmatter_and_sections(self) -> None:
        text = _read(SPEC)
        self.assertIn("schema_id: platform::datadog::1.0", text)
        self.assertIn("status: normative", text)
        self.assertEqual(re.findall(r"^## (.+)$", text, flags=re.MULTILINE), SECTIONS)

    def test_code_tables(self) -> None:
        text = _read(SPEC)
        constraints = text[text.index("### Constraints") : text.index("### Advisories")]
        self.assertEqual(re.findall(r"^\| `(datadog_[a-z_]+)` \|", constraints, flags=re.MULTILINE), CONSTRAINTS)
        advisories = text[text.index("### Advisories") : text.index("### Name")]
        self.assertEqual(re.findall(r"^\| `(datadog_[a-z_]+)` \|", advisories, flags=re.MULTILINE), ADVISORIES)
        failures = text[text.index("### Deploy codes") : text.index("### Query validation")]
        self.assertEqual(re.findall(r"^\| `(datadog_[a-z_]+)` \|", failures, flags=re.MULTILINE), DEPLOY_CODES)
        validation = _read(ROOT / "specs" / "validation.md")
        for code in ADVISORIES:
            self.assertIn(f"| `{code}` | warning |", validation)

    def test_duration_tables(self) -> None:
        section = _read(SPEC).split("### Durations", 1)[1].split("\n### ", 1)[0]
        for written, seconds in DATADOG_WINDOWS.items():
            self.assertIn(f"| `{written}` | {seconds} |", section)
        for written, seconds in DATADOG_BUCKETS.items():
            self.assertIn(f"`{written}` ({seconds})", section)
        for written, hours in DATADOG_ANOMALY_LEARNING.items():
            self.assertIn(f"`{written}` ({hours})", section)

    def test_severity_table(self) -> None:
        section = _read(SPEC).split("### Severity", 1)[1].split("\n### ", 1)[0]
        for label, value in SEVERITY.items():
            self.assertIn(f"| `{label}` | `{value}` |", section)
        self.assertIn("| missing | `info` |", section)

    def test_rule_id_and_state(self) -> None:
        text = _read(SPEC)
        self.assertIn("Deploy MUST NOT bind a rule it finds by listing, by name, or by the `opentide_uuid` tag.", text)
        self.assertIn("No pattern is set on the id", text)


class GoldenTests(unittest.TestCase):
    def test_goldens_follow_the_spec(self) -> None:
        for golden, expected in expected_goldens().items():
            with self.subTest(golden=golden):
                written = json.loads(_read(GOLDEN / golden))
                self.assertEqual(written, expected)
                # Keys are sent in the order of the compiled-body table: dict equality ignores order.
                self.assertEqual(json.dumps(written), json.dumps(expected))

    def test_golden_set_is_complete(self) -> None:
        self.assertEqual(sorted(p.name for p in GOLDEN.glob("*.api.json")), sorted(expected_goldens()))

    def test_derivations(self) -> None:
        attack = _attack()
        threshold = _rule("rule-datadog-threshold-1.0.yaml")
        self.assertEqual(dd_severity(threshold, {}), "high")
        self.assertEqual(dd_severity({"response": {"alert_severity": "Informational"}}, {}), "info")
        self.assertEqual(dd_severity({}, {}), "info")
        self.assertEqual(
            derived_tags(threshold, threshold["configurations"]["datadog"], attack)[:3],
            ["source:okta", "tactic:ta0006-credential-access", "technique:t1110-brute-force"],
        )
        block = threshold["configurations"]["datadog"]
        self.assertIn("security:attack", derived_tags(threshold, block, attack))
        for named in ("security:compliance", "Security:Threat-Intel"):
            self.assertNotIn("security:attack", derived_tags(threshold, {**block, "tags": [named]}, attack))
        self.assertIn("security:attack", derived_tags(threshold, {**block, "tags": ["securityteam:x"]}, attack))
        self.assertEqual(plain_sources(["(source:cloudtrail OR source:Okta) -source:gcp"]), ["cloudtrail", "okta"])
        self.assertEqual(plain_sources(["source:web* @x:source:y", "source:(a OR b)"]), [])
        self.assertEqual(plain_sources(["NOT source:gcp source:aws"]), ["aws"])
        preview = build_body(threshold, _tenant(), attack, "PREVIEW")
        self.assertEqual(preview["cases"][0]["notifications"], [])
        self.assertEqual(preview["tags"][-1], "opentide_strategy:preview")
        self.assertIs(build_body(threshold, _tenant(), attack, "DISABLEMENT")["isEnabled"], False)
        self.assertEqual(escape_template("a {{b}} c"), "a { {b} } c")
        self.assertEqual(datadog_query_name(0), "a")
        self.assertEqual(datadog_query_name(25), "z")
        self.assertEqual(datadog_query_name(26), "q26")

    def test_spec_examples_match_the_fixtures(self) -> None:
        text = _read(SPEC)
        self.assertEqual(_json_after(text, "The complete fixture's first deploy sends:"), json.loads(_read(GOLDEN / GOLDENS_CREATE)))
        self.assertEqual(_json_after(text, "Its update, on a rule whose `GET` answered `version: 3`, sends:"), json.loads(_read(GOLDEN / "rule-datadog-threshold-1.0.update.api.json")))
        self.assertEqual(_json_after(text, "**`--live`** on a `.datadog` file"), json.loads(_read(GOLDEN / LIVE_GOLDEN)))

    def test_rfc_shows_the_complete_block_and_the_goldens(self) -> None:
        text = _read(RFC)
        complete = _rule("rule-datadog-threshold-1.0.yaml")
        self.assertEqual(_yaml_after(text, "### 2. Complete block"), {"configurations": complete["configurations"]})
        self.assertEqual(_json_after(text, "The first deploy of the complete block sends"), json.loads(_read(GOLDEN / GOLDENS_CREATE)))
        # RFC 0022 predates the two update defaults 1.2 added (RFC 0030): the rest of the update is unchanged.
        update = json.loads(_read(GOLDEN / "rule-datadog-threshold-1.0.update.api.json"))
        for key in ("schedulingOptions", "calculatedFields"):
            update["body"].pop(key)
        self.assertEqual(_json_after(text, "An update sends"), update)
        self.assertEqual(_json_after(text, "A `DISABLEMENT` sends"), json.loads(_read(GOLDEN / "rule-datadog-threshold-1.0.disable.api.json")))
        minimal = yaml.safe_load(_read(FIXTURES / "platforms" / "datadog.yaml"))
        self.assertEqual(_yaml_after(text, "### 3. Minimal block"), {"configurations": minimal["configurations"]})

    def test_complete_fixture_sets_every_key(self) -> None:
        block = _rule("rule-datadog-threshold-1.0.yaml")["configurations"]["datadog"]
        spec = _read(SPEC)
        for heading, keys in (
            ("### Block (DatadogConfig)", set(block)),
            ("### `queries[]` (DatadogQuery)", set().union(*(q.keys() for q in block["queries"]))),
            ("### `cases[]` (DatadogCase)", set(block["cases"][0])),
            ("### `signal` (DatadogSignal)", set(block["signal"])),
        ):
            table = spec.split(heading, 1)[1].split("\n### ", 1)[0]
            defined = set(re.findall(r"^\| `(\w+)` \|", table, flags=re.MULTILINE))
            with self.subTest(table=heading):
                # Measures, method settings and the 1.2 forms are one per query, method or rule form: the other fixtures carry them.
                missing = defined - keys - {
                    "count_distinct", "sum", "max", "new_value", "location", "rules", "query",
                    "signal_title", "default_severity", "default_notify", "steps", "schedule", "calculated_fields",
                }
                self.assertEqual(missing, set())


GOLDENS_CREATE = "rule-datadog-threshold-1.0.create.api.json"


class ListingTests(unittest.TestCase):
    def test_platform_index(self) -> None:
        text = _read(INDEX)
        self.assertIn("opentide ships fourteen detection platform integrations.", text)
        self.assertIn("| `datadog` | `platform::datadog::1.0` | [datadog-1.0.md](datadog-1.0.md) |", text)
        self.assertIn("| `datadog` | Datadog Cloud SIEM | yes* | yes‖‖‖ | Datadog search syntax |", text)

    def test_spec_index_and_llms(self) -> None:
        specs = _read(ROOT / "SPECS.md")
        self.assertIn("[specs/platforms/datadog-1.0.md](specs/platforms/datadog-1.0.md)", specs)
        self.assertIn("[specs/languages/datadog-1.0.md](specs/languages/datadog-1.0.md)", specs)
        llms = _read(ROOT / "llms.txt")
        self.assertIn("specs/platforms/datadog-1.0.md (schema_id: platform::datadog::1.0)", llms)
        self.assertIn("specs/languages/datadog-1.0.md", llms)
        self.assertIn("[0022](0022-datadog-cloud-siem-platform.md)", _read(ROOT / "rfcs" / "README.md"))
        meta = json.loads(_read(ROOT / "site" / "meta.json"))
        self.assertIn("specs/platforms/datadog-1.0", json.dumps(meta))
        self.assertIn("specs/languages/datadog-1.0", json.dumps(meta))

    def test_rule_specs_list_the_block_and_the_hunt_system(self) -> None:
        for name in ("rule-1.0.md", "rule-1.1.md"):
            text = _read(ROOT / "specs" / "objects" / name)
            self.assertIn("| `datadog` | DatadogConfig | `platform::datadog::1.0` |", text)
            self.assertIn("`datadog` is the Datadog search syntax", text)

    def test_deployment_state_keeps_the_id_verbatim(self) -> None:
        schema = json.loads(_read(ROOT / "schemas" / "deployment.state.1.0.schema.json"))
        self.assertEqual(schema["properties"]["platforms"]["properties"]["datadog"], {"$ref": "#/$defs/verbatimTenants"})
        self.assertIn("| `datadog` | The create-response `id`, verbatim", _read(ROOT / "specs" / "deployment-state.md"))

    def test_validation_lists_datadog(self) -> None:
        text = _read(ROOT / "specs" / "validation.md")
        self.assertIn("| `datadog` | yes: `POST /api/v2/security_monitoring/rules/validation`", text)


class CheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vocabs = load_vocabularies(ROOT / "vocabularies")

    def test_valid_fixtures_pass(self) -> None:
        for path in [FIXTURES / "platforms" / "datadog.yaml", *(FIXTURES / "valid" / name for name in VALID)]:
            with self.subTest(path=path.name):
                self.assertEqual(validate_fixture_file(path, self.vocabs), [])

    def test_invalid_fixtures_report_their_code(self) -> None:
        names = [name for name in EXPECTED_INVALID_CODES if name.startswith("rule-datadog-")]
        self.assertEqual(sorted(EXPECTED_INVALID_CODES[name] for name in names), sorted(CONSTRAINTS))
        for name in names:
            with self.subTest(name=name):
                path = FIXTURES / "invalid" / name
                self.assertIn(f"# Expected constraint code: {EXPECTED_INVALID_CODES[name]}.", _read(path).splitlines()[1])
                self.assertEqual(_codes(validate_fixture_file(path, self.vocabs)), {EXPECTED_INVALID_CODES[name]})

    def test_block_codes(self) -> None:
        def check(**keys: Any) -> list[tuple[str, str]]:
            block: dict[str, Any] = {"schema": "platform::datadog::1.0", "status": "STAGING", "queries": [{"query": "source:okta"}], "cases": [{"condition": "a > 5"}]}
            block.update(keys)
            return [(e.code, e.path.removeprefix("configurations.datadog.")) for e in validate_datadog_block(block)]

        self.assertEqual(check(), [])
        self.assertEqual(check(detection={"window": 0}), [("datadog_window_order", "detection.window")])
        self.assertEqual(check(detection={"window": 0}, signal={"keep_alive": 0, "max_duration": 0}), [])
        self.assertEqual(check(signal={"keep_alive": "1d", "max_duration": "1h"}), [("datadog_window_order", "signal.max_duration")])
        self.assertEqual(check(detection={"window": "1d"}), [("datadog_window_order", "detection.window")])
        self.assertEqual(check(detection={"window": "2h"}, signal={"keep_alive": "1h"}), [("datadog_window_order", "signal.keep_alive")])
        self.assertEqual(check(signal={"max_duration": "45m"}), [("datadog_duration", "signal.max_duration")])
        self.assertEqual(check(queries=[{"query": "x", "name": "a"}, {"query": "y", "name": "a"}]), [("datadog_query_name", "queries[1].name")])
        self.assertEqual(check(queries=[{"query": "x", "name": "b"}, {"query": "y"}], cases=[{"condition": "b > 1"}]), [("datadog_query_name", "queries[1]")])
        new_value = {"method": "new_value", "forget_after": "30d"}
        self.assertEqual(check(detection=new_value, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{}]), [])
        self.assertEqual(check(detection=new_value, queries=[{"query": "x", "name": "x", "new_value": ["@a"]}], cases=[{}]), [])
        self.assertEqual(check(detection={**new_value, "window": "5m"}, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{}]), [("datadog_detection_option", "detection.window")])
        self.assertEqual(check(detection=new_value, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{"condition": "a > 1"}]), [("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(detection={"method": "impossible_travel"}, queries=[{"query": "x"}], cases=[{"condition": "a > 1"}]), [("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(detection=new_value, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{}], signal={"keep_alive": 0, "max_duration": 0}), [])
        self.assertEqual(check(detection={**new_value, "learning": "7d", "forget_after": "1d"}, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{}]), [("datadog_detection_option", "detection.forget_after")])
        self.assertEqual(check(detection={**new_value, "learning_threshold": 1}, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{}]), [])
        self.assertEqual(check(detection={**new_value, "learning_threshold": 2}, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{}]), [("datadog_detection_option", "detection.learning_threshold")])
        self.assertEqual(check(detection={**new_value, "learning_threshold": 0, "learning": "1d"}, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{}]), [("datadog_detection_option", "detection.learning_threshold")])
        self.assertEqual(check(detection=new_value, queries=[{"query": "x"}], cases=[{}]), [("datadog_measure", "queries[0]")])
        self.assertEqual(check(detection=new_value, queries=[{"query": "x", "new_value": list("abcdef")}], cases=[{}]), [("datadog_measure", "queries[0].new_value")])
        self.assertEqual(check(detection={"method": "new_value"}, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{}]), [("datadog_detection_option", "detection")])
        self.assertEqual(check(detection={**new_value, "learning": "3h"}, queries=[{"query": "x", "new_value": ["@a"]}], cases=[{}]), [("datadog_duration", "detection.learning")])
        self.assertEqual(check(queries=[{"query": "x", "new_value": ["@a"]}]), [("datadog_measure", "queries[0].new_value")])
        anomaly = {"method": "anomaly", "bucket": "15m", "learning": "7d", "tolerance": 3}
        self.assertEqual(check(detection=anomaly, cases=[{"condition": "a > 0.995"}]), [])
        self.assertEqual(check(detection=anomaly, cases=[{"condition": "a > 5"}]), [("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(detection=anomaly, cases=[{"condition": "a < 0.99"}]), [("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(detection={**anomaly, "tolerance": 9}, cases=[{"condition": "a > 0.99"}]), [("datadog_detection_option", "detection.tolerance")])
        self.assertEqual(check(detection={**anomaly, "bucket": "2h"}, cases=[{"condition": "a > 0.99"}]), [("datadog_duration", "detection.bucket")])
        self.assertEqual(check(detection={"method": "anomaly"}, cases=[{}]), [])
        self.assertEqual(check(detection={**anomaly, "window": "15m"}, cases=[{"condition": "a > 0.99"}]), [("datadog_duration", "detection.window")])
        self.assertEqual(check(detection={**anomaly, "window": "30m"}, cases=[{"condition": "a > 0.99"}]), [])
        self.assertEqual(check(detection=anomaly, cases=[{"condition": "a > 0.9"}]), [("datadog_condition", "cases[0].condition")])
        travel = {"method": "impossible_travel"}
        self.assertEqual(check(detection=travel, cases=[{}]), [])
        self.assertEqual(check(detection={**travel, "learning": "0d"}, cases=[{}]), [("datadog_duration", "detection.learning")])
        self.assertEqual(check(detection=travel, queries=[{"query": "x", "max": "@n"}], cases=[{}]), [("datadog_measure", "queries[0].max")])
        self.assertEqual(check(detection=travel, queries=[{"query": "x", "location": "@network.client.ip"}], cases=[{}]), [])
        self.assertEqual(check(queries=[{"query": "x", "location": "@network.client.ip"}]), [("datadog_measure", "queries[0].location")])
        self.assertEqual(check(detection={**travel, "baseline_user_locations": True}, cases=[{}]), [])
        self.assertEqual(check(detection={**travel, "baseline_user_locations": False, "learning": "7d"}, cases=[{}]), [("datadog_detection_option", "detection.learning")])
        self.assertEqual(check(cases=[{"condition": "b > 1"}]), [("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(cases=[{"condition": "(a > 1)"}]), [])
        self.assertEqual(check(cases=[{"condition": "a > 1"}, {"name": "b", "condition": "a > 2"}]), [("datadog_case_name", "cases[0]")])
        self.assertEqual(check(cases=[{"name": "x", "condition": "a > 1"}, {"name": "x", "condition": "a > 2"}]), [("datadog_case_name", "cases[1].name")])
        self.assertEqual(check(cases=[{"name": " ", "condition": "a > 1"}, {"name": "y", "condition": "a > 2"}]), [("datadog_case_name", "cases[0].name")])
        self.assertEqual(check(cases=[{"condition": "a > 1.5"}]), [("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(detection={"window": 0}, signal={"keep_alive": 0, "max_duration": 0}, queries=[{"query": "x"}, {"query": "y"}], cases=[{"condition": "a > 1 THEN b > 1"}]), [("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(queries=[{"query": "x"}, {"query": "y"}], cases=[{"condition": "a > b"}]), [])
        self.assertEqual(check(queries=[{"query": "x"}, {"query": "y", "name": "unused"}]), [("datadog_condition", "queries[1].name")])
        self.assertEqual(check(queries=[{"query": "x"}, {"query": "y"}]), [("datadog_condition", "queries[1]")])
        self.assertEqual(
            check(tags=["team:identity", "1st", "Team:SecOps", "a b", "x" * 201, "env:", ":x", "é:x"]),
            [("datadog_tag", f"tags[{n}]") for n in (3, 4, 5, 6, 7)],
        )
        self.assertEqual(check(signal={"group_by": ["@usr.email"]}, queries=[{"query": "x", "group_by": ["@usr.email"]}]), [])
        self.assertEqual(check(thresold=1), [("unknown_field", "thresold")])
        self.assertEqual(check(cases=[{"condition": "a > 5", "status": "high"}]), [("unknown_field", "cases[0].status")])
        self.assertEqual(check(detection={"method": "hardcoded"}), [("datadog_method_unsupported", "detection.method")])
        self.assertEqual(check(detection={"method": "signal_correlation"}), [("datadog_method_unsupported", "detection.method")])
        third = {"detection": {"method": "third_party"}, "queries": [{"query": "source:x", "group_by": ["@host"]}]}
        self.assertEqual(check(**third, cases=[{"query": "@severity:high", "severity": "high"}]), [])
        self.assertEqual(check(**third, cases=[{"condition": "a > 1"}]), [("datadog_third_party", "cases[0]"), ("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(**third, cases=[{"query": "x", "condition": "a > 1"}]), [("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(detection={"method": "third_party"}, queries=[{"query": "x", "name": "a"}], cases=[{"query": "x"}]), [("datadog_third_party", "queries[0].name")])
        self.assertEqual(check(cases=[{"condition": "a > 1", "query": "x"}]), [("datadog_third_party", "cases[0].query")])
        steps = [{"name": "first", "condition": "a > 0", "window": "5m"}, {"name": "second", "condition": "b > 0", "window": "5m", "within": "1h"}]
        seq = {"queries": [{"query": "x"}, {"query": "y"}], "cases": [{"condition": "second > 0"}]}
        self.assertEqual(check(detection={"method": "sequence", "steps": steps}, **seq), [])
        self.assertEqual(check(detection={"method": "sequence", "steps": steps[:1]}, **seq)[:1], [("datadog_sequence", "detection.steps")])
        self.assertEqual(check(detection={"method": "sequence"}, **seq)[:1], [("datadog_detection_option", "detection")])
        self.assertEqual(check(detection={"method": "sequence", "steps": [steps[0], {**steps[1], "within": None}]}, **seq)[:1], [("datadog_sequence", "detection.steps[1]")])
        self.assertEqual(check(detection={"method": "sequence", "steps": steps}, queries=seq["queries"], cases=[{"condition": "a > 0"}]), [("datadog_condition", "cases[0].condition")])
        self.assertEqual(check(schedule={"rrule": "FREQ=HOURLY;INTERVAL=1", "timezone": "UTC"}), [])
        self.assertEqual(check(schedule={"rrule": "FREQ=HOURLY", "timezone": "Mars/Base"}), [("datadog_schedule", "schedule.timezone")])
        self.assertEqual(check(schedule={"rrule": "RRULE:FREQ=HOURLY", "timezone": "UTC"}), [("datadog_schedule", "schedule.rrule")])
        self.assertEqual(check(calculated_fields=[{"name": "dom", "expression": "lower(@x)"}]), [("datadog_calculated_field", "calculated_fields")])
        self.assertEqual(check(queries=[{"query": "x", "rules": ["00000000-0000-4000-8003-000000000110"]}]), [("datadog_rule_reference", "queries[0].rules")])
        self.assertEqual(check(queries=[{"query": "x", "from": "signals", "rules": ["00000000-0000-4000-8003-000000000110"]}]), [])

    def test_condition_grammar(self) -> None:
        self.assertEqual(parse_datadog_condition("failed > 10 && success > 0"), ([("failed", ">", "10"), ("success", ">", "0")], ["&&"]))
        self.assertEqual(parse_datadog_condition("a >= 0.995"), ([("a", ">=", "0.995")], []))
        self.assertEqual(parse_datadog_condition("(a > 1 || b > c) && a > 2"), ([("a", ">", "1"), ("b", ">", "c"), ("a", ">", "2")], ["(", "||", ")", "&&"]))
        self.assertEqual(parse_datadog_condition("a > 4 THEN b > 0"), ([("a", ">", "4"), ("b", ">", "0")], ["THEN"]))
        for bad in (
            "3 < a", "a = 1", "a == 1", "a != 1", "a > 1 &&", "A > 1", "a > 1.", "a > 1 b > 2", "", "a > -1", "a > 1e3",
            "a > 1 then b > 1", "a > 1 THEN b > 1 THEN a > 2", "(a > 1 THEN b > 1)", "(a > 1", "a > 1)", "a > 1 and b > 1", "!(a > 1)",
        ):
            with self.subTest(condition=bad), self.assertRaises(ValueError):
                parse_datadog_condition(bad)

    def test_advisories(self) -> None:
        mixed = {
            "cases": [
                {"condition": "a > 1 || b > 1 && c > 1"},
                {"condition": "a > 1 && b > 1"},
                {"condition": "(a > 1 || b > 1) && c > 1"},
                {"condition": "a > 1 || b > 1 THEN c > 1 && a > 2"},
                {"condition": "(a > 1 || b > 1 && c > 1)"},
            ]
        }
        self.assertEqual(
            [(e.code, e.path) for e in datadog_advisories(mixed)],
            [("datadog_condition_mixed", f"configurations.datadog.cases[{n}].condition") for n in (0, 4)],
        )


if __name__ == "__main__":
    unittest.main()
