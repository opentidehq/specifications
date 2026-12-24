"""The `platform::splunk::2.0` contract of specs/platforms/splunk-2.0.md, as code.

The reference mapping (a block to the saved search deploy sends), the checks the spec names, and the
request goldens under fixtures/platforms/splunk-2.0/. The action catalog and the default of every
owned setting are data, in fixtures/platforms/splunk-2.0/catalog.json: an implementation reads the
same file.

    python scripts/splunk_saved_search.py            # check that every golden is what the mapping sends
    python scripts/splunk_saved_search.py --write    # write them

It is a checker, not opentide: SPL is not parsed here, so the advisories that need a query's output
fields are not computed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import tomllib
import urllib.parse
from pathlib import Path
from typing import Any

import yaml

from exclusion_fixtures import applicable, compile_platform

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = ROOT / "fixtures" / "platforms"
KIT = PLATFORMS / "splunk-2.0"
CATALOG_FILE = KIT / "catalog.json"
SCHEMA_1 = "platform::splunk::1.0"
SCHEMA_2 = "platform::splunk::2.0"
BASE = "configurations.splunk"
IDENTITY = "action.opentide.param.rule_id"
ES_SUFFIX = " - Rule"
ES_NAME_MAX = 99
# Names an `[actions.<name>]` table cannot take: opentide's identity key, the settings that make a
# correlation search, and the pseudo-action that is not an entry of `actions`.
RESERVED_ACTIONS = ("opentide", "correlationsearch", "triggered_alerts")

SHARED_KEYS = {"schema", "enabled", "name", "status", "flags", "tenants", "contributors", "exclusions"}
BLOCK_KEYS = SHARED_KEYS | {
    "description", "query", "run_as", "schedule", "realtime", "trigger", "actions", "enterprise_security", "advanced",
}
SEVERITIES = {"info": "1", "low": "2", "medium": "3", "high": "4", "critical": "5"}
MODES = {"once": "1", "each_result": "0"}
STATUS_CODES = {"unassigned": "0", "new": "1", "in progress": "2", "pending": "3", "resolved": "4", "closed": "5"}
WHEN = ("always", "number of events", "number of hosts", "number of sources", "custom")
COMPARATORS = ("greater than", "less than", "equal to", "not equal to", "drops by", "rises by")
ARTIFACTS = ("asset", "identity", "file", "url")
RISK_OBJECT = {"risk_object_field", "risk_object_type", "risk_score"}
DECLARED_TYPES = ("string", "int", "bool", "list")
DISABLED_STATUSES = {"DISABLED"}  # the statuses the bundled deployment.toml maps to DISABLEMENT
# 1.0-only setup keys: a 2.0 rule on a tenant that sets one gets `splunk_tenant_setting_ignored`.
V1_SETUP = ("correlation_searches", "allow_skew", "schedule_offset", "frequency_scheduling", "actions_enabled", "default_actions")

DURATION = re.compile(r"\d+[smhd]")
SKEW = re.compile(r"0|(?:100|\d{1,2})%|\d+[smhd]")
SHARE = re.compile(r"\d+%")  # a threshold of `drops by` and `rises by`
SAFE_NAME = re.compile(r"[A-Za-z0-9_.-]+")  # what Splunk's RSS script takes as a file name
# The conf spellings the REST handler refuses (V7), each a field's own setting.
CONF_SPELLINGS = {"counttype", "relation", "quantity", "enableSched"}
_UNIT = (
    r"(?:us|ms|cs|ds|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|w[0-7]?|weeks?|mon|months?"
    r"|q|qtrs?|quarters?|y|yrs?|years?)"
)
TIME = re.compile(rf"now|\d+(?:\.\d+)?|(?=[-+@])(?:[-+]\d*{_UNIT})?(?:@{_UNIT}(?:[-+]\d*{_UNIT})*)?")
CRON_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
CRON_STEPS = (60, 24, 30, 11, 7)  # the largest step Splunk takes in each field
MONTH_DAYS = (31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
SECTION_KEYS = {
    "schedule": {"cron", "earliest", "latest", "index_earliest", "index_latest", "window", "priority", "skew", "continuous"},
    "realtime": {"window"},
    "trigger": {"when", "comparator", "threshold", "condition", "mode", "throttle"},
    "trigger.throttle": {"period", "fields", "group_name"},
    "enterprise_security": {"label", "type", "annotations"},
}


def catalog() -> dict[str, Any]:
    return json.loads(CATALOG_FILE.read_text(encoding="utf-8"))


CATALOG = catalog()
OWNED = {
    "name", "search", "description", "disabled", *CATALOG["saved_search_defaults"], *CATALOG["correlation_search_defaults"],
}


def is_v2(block: Any) -> bool:
    return isinstance(block, dict) and block.get("schema") == SCHEMA_2


# --- the action catalog ---------------------------------------------------------------------------


def actions_catalog(config: dict[str, Any] | None = None) -> dict[str, Any]:
    """The bundled actions with the workspace's `[actions.<name>]` tables laid over them."""
    merged = {name: {**entry, "params": dict(entry["params"])} for name, entry in CATALOG["actions"].items()}
    for name, table in ((config or {}).get("actions") or {}).items():
        if not isinstance(table, dict):
            continue
        declared = {}
        for key, spec in (table.get("params") or {}).items():
            default = text(spec["default"]) if "default" in spec else ""
            declared[key] = {**spec, "default": default, "scope": "search"}
        if name in merged:
            merged[name]["params"] = {**declared, **merged[name]["params"]}
        else:
            merged[name] = {**table, "custom": table.get("custom", True), "params": declared}
    return merged


# --- the mapping ----------------------------------------------------------------------------------


def compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def text(value: Any) -> str:
    """A value as Splunk stores it: booleans 1/0, lists comma-joined."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, list):
        return ",".join(text(item) for item in value)
    return str(value)


ENCODE = {
    "json": compact,
    "status": lambda value: STATUS_CODES[value],
    "drilldowns": compact,
    "profiles": lambda value: compact({f"profile://{name}": {} for name in value}),
    "artifacts": compact,
    "text": lambda value: compact({"version": 1, "data": value}),
    "risk": compact,
    "entities": compact,
}


def flatten(table: dict[str, Any], whole: set[str], prefix: str = "") -> dict[str, Any]:
    """Nested maps joined with dots (`include: {search: true}` is `include.search`), except a
    parameter whose own value is a structure."""
    flat: dict[str, Any] = {}
    for key, value in table.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict) and path not in whole:
            flat.update(flatten(value, whole, path + "."))
        else:
            flat[path] = value
    return flat


def written_params(entry: dict[str, Any], params: Any) -> dict[str, Any]:
    whole = {key for key, spec in entry["params"].items() if spec["type"] in ENCODE}
    return flatten(params or {}, whole)


def version(value: str | None) -> tuple[int, ...] | None:
    return tuple(int(part) for part in value.split(".")) if value else None


def newer(since: str | None, tenant: str | None) -> bool:
    """`since` is after the tenant's version, compared on the parts `since` gives."""
    wanted, held = version(since), version(tenant)
    return bool(wanted and held and held[: len(wanted)] < wanted)


def action_settings(name: str, entry: dict[str, Any], params: Any, splunk: str | None) -> dict[str, str]:
    """Every search-scope and fixed parameter at its value or default; a tenant-scope one only when written."""
    written = written_params(entry, params)
    stem = f"action.{name}.param." if entry["custom"] else f"action.{name}."
    out: dict[str, str] = {}
    for key, spec in entry["params"].items():
        if newer(spec.get("since"), splunk) or (spec["scope"] == "tenant" and key not in written):
            continue
        out[stem + key] = ENCODE.get(spec["type"], text)(written[key]) if key in written else spec["default"]
    for key in CATALOG["common"]:
        if key in written:
            out[f"action.{name}.{key}"] = text(written[key])
    return out


def saved_search_name(rule: dict[str, Any]) -> str:
    block = rule["configurations"]["splunk"]
    name = (block.get("name") or rule["name"]).strip()
    if "enterprise_security" in block and not name.endswith(ES_SUFFIX):
        name += ES_SUFFIX
    return name


def compile_rule(
    rule: dict[str, Any], tenant: dict[str, Any], config: dict[str, Any], today: dt.date | None = None
) -> tuple[str, dict[str, str]]:
    """The saved-search name and the settings a 2.0 rule sends to one tenant (create adds `name`)."""
    block = rule["configurations"]["splunk"]
    assert is_v2(block)
    setup = tenant["setup"]
    known = actions_catalog(config)
    # The rule's own exclusions; exclusions.toml is not read here.
    today = today or dt.datetime.now(dt.timezone.utc).date()
    entries = applicable(rule, "splunk", tenant["name"], today, [])
    form = {
        "search": compile_platform("splunk", block["query"].strip(), entries),
        "description": (block.get("description") or rule.get("description") or "").strip(),
        IDENTITY: rule["metadata"]["uuid"].lower(),
        "disabled": "1" if block["status"] in DISABLED_STATUSES else "0",
        **CATALOG["saved_search_defaults"],
    }
    if setup.get("enterprise_security"):
        form.update(CATALOG["correlation_search_defaults"])
    form["dispatchAs"] = block.get("run_as", form["dispatchAs"])
    if "schedule" in block:
        schedule = block["schedule"]
        form["is_scheduled"] = "1"
        for key, setting in (
            ("cron", "cron_schedule"),
            ("earliest", "dispatch.earliest_time"),
            ("latest", "dispatch.latest_time"),
            ("index_earliest", "dispatch.index_earliest"),
            ("index_latest", "dispatch.index_latest"),
            ("window", "schedule_window"),
            ("priority", "schedule_priority"),
            ("skew", "allow_skew"),
        ):
            if key in schedule:
                form[setting] = text(schedule[key])
        if "continuous" in schedule:
            form["realtime_schedule"] = "0" if schedule["continuous"] else "1"
    if "realtime" in block:
        window = (block["realtime"] or {}).get("window")
        form["is_scheduled"] = "1"
        form["cron_schedule"] = "* * * * *"
        form["dispatch.earliest_time"] = f"rt-{window}" if window else "rt"
        form["dispatch.latest_time"] = f"rt-0{window[-1]}" if window else "rt"
    trigger = block.get("trigger") or {}
    for key, setting in (
        ("when", "alert_type"),
        ("comparator", "alert_comparator"),
        ("threshold", "alert_threshold"),
        ("condition", "alert_condition"),
    ):
        if key in trigger:
            form[setting] = text(trigger[key])
    if "mode" in trigger:
        form["alert.digest_mode"] = MODES[trigger["mode"]]
    if "throttle" in trigger:
        form["alert.suppress"] = "1"
        for key in ("period", "fields", "group_name"):
            if key in trigger["throttle"]:
                form[f"alert.suppress.{key}"] = text(trigger["throttle"][key])
    names = []
    for action, params in (block.get("actions") or {}).items():
        if action == "triggered_alerts":
            form["alert.track"] = "1"
            if "severity" in (params or {}):
                form["alert.severity"] = SEVERITIES[params["severity"]]
            if "expires" in (params or {}):
                form["alert.expires"] = params["expires"]
            continue
        names.append(action)
        form.update(action_settings(action, known[action], params, setup.get("version")))
    form["actions"] = ",".join(names)
    if "enterprise_security" in block:
        section = block["enterprise_security"] or {}
        form["action.correlationsearch.enabled"] = "1"
        form["action.correlationsearch.label"] = section.get("label") or (block.get("name") or rule["name"]).strip()
        form["action.correlationsearch.detection_type"] = "ebd"
        form["action.correlationsearch.metadata"] = compact(
            {"detection_id": rule["metadata"]["uuid"].lower(), "detection_version": str(rule["metadata"]["version"])}
        )
        if section.get("annotations"):
            form["action.correlationsearch.annotations"] = compact(section["annotations"])
    for key, value in (block.get("advanced") or {}).items():
        form[key] = text(value)
    return saved_search_name(rule), form


# --- the checks -----------------------------------------------------------------------------------


def _error(code: str, message: str, path: str) -> Any:
    from object_fixtures import CheckError  # local import: that module calls this one

    return CheckError(code, message, path)


def _cron_values(field: str, low: int, high: int, widest: int) -> set[int] | None:
    """The values a cron field names, or None when Splunk refuses it."""
    named: set[int] = set()
    for part in field.split(","):
        body, slash, step = part.partition("/")
        if body == "*":
            first, last = low, high
        else:
            ends = body.split("-")
            if len(ends) > 2 or not all(end.isdigit() and low <= int(end) <= high for end in ends):
                return None
            first, last = int(ends[0]), int(ends[-1])
            if first > last or (slash and len(ends) == 1):
                return None
        if slash and not (step.isdigit() and 0 < int(step) <= widest):
            return None
        named.update(range(first, last + 1, int(step) if slash else 1))
    return named


def cron_valid(cron: Any) -> bool:
    """Five fields, each `*`, a number, a range, a list or a step, inside its field's range, and a
    day that some month of the expression has."""
    if not isinstance(cron, str) or len(cron.split()) != 5:
        return False
    fields = [_cron_values(*each) for each in zip(cron.split(), *zip(*CRON_RANGES, strict=True), CRON_STEPS, strict=True)]
    if None in fields:
        return False
    return min(fields[2]) <= max(MONTH_DAYS[month - 1] for month in fields[3])


def time_valid(value: Any) -> bool:
    return isinstance(value, str) and (value == "" or TIME.fullmatch(value) is not None)


def _seconds(value: str) -> float | None:
    """A time as seconds from the run, when it is empty, `now` or an offset without a snap."""
    if value in ("", "now"):
        return 0
    match = re.fullmatch(r"([-+]\d+)([smhd])(@\2)?", value)
    return int(match[1]) * _SECONDS[match[2]] if match else None


def times_reversed(earliest: str, latest: str) -> bool:
    """`latest` is not after `earliest`, for the pairs that can be told without a clock."""
    if earliest and earliest == latest:
        return True
    if all(re.fullmatch(r"\d+(\.\d+)?", value) for value in (earliest, latest)):
        return float(earliest) >= float(latest)
    first, last = _seconds(earliest), _seconds(latest)
    # A snap moves a time back by less than its own unit: compare whole offsets only.
    return bool(earliest) and "@" not in earliest + latest and first is not None and last is not None and first >= last


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) and item.strip() for item in value)


def _risk_object_fault(item: dict[str, Any]) -> str | None:
    score = item["risk_score"]
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        return ".risk_score must be 0 to 100"
    return None


def _param_fault(spec: dict[str, Any], value: Any) -> str | None:
    """Why `value` does not fit a parameter, or None."""
    kind, allowed = spec["type"], spec.get("allowed")
    if kind in ("string", "text") and not isinstance(value, str):
        return "takes text"
    if kind == "bool" and not isinstance(value, bool):
        return "takes true or false"
    if kind == "int" and (isinstance(value, bool) or not isinstance(value, int)):
        return "takes a whole number"
    if kind in ("list", "profiles") and not _strings(value):
        return "takes a list of non-blank text"
    if allowed and value not in allowed:
        return f"takes one of {', '.join(str(item) for item in allowed)}"
    if kind == "json" and not isinstance(value, (dict, list)):
        return "takes a map or a list"
    if kind == "artifacts" and not (
        isinstance(value, dict) and set(value) <= set(ARTIFACTS) and all(_strings(fields) for fields in value.values())
    ):
        return f"takes a map of {', '.join(ARTIFACTS)} to lists of fields"
    if kind == "drilldowns":
        if not isinstance(value, list):
            return "takes a list"
        for index, item in enumerate(value):
            if not (
                isinstance(item, dict)
                and {"name", "search"} <= set(item) <= {"name", "search", "earliest_offset", "latest_offset"}
                and all(isinstance(part, str) for part in item.values())
            ):
                return f"[{index}] takes name, search, and optional earliest_offset and latest_offset"
    if kind == "entities":
        if not (isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict) and set(value[0]) == RISK_OBJECT):
            return "takes one entity (risk_object_field, risk_object_type, risk_score)"
        if not all(isinstance(value[0][key], str) and value[0][key].strip() for key in RISK_OBJECT - {"risk_score"}):
            return "[0] has a blank field or type"
        fault = _risk_object_fault(value[0])
        return f"[0]{fault}" if fault else None
    if kind == "risk":
        if not isinstance(value, list):
            return "takes a list"
        for index, item in enumerate(value):
            keys = set(item) if isinstance(item, dict) else set()
            if keys - {"risk_message"} == RISK_OBJECT:
                fault = _risk_object_fault(item)
                if fault:
                    return f"[{index}]{fault}"
                named = tuple(value for key, value in item.items() if key != "risk_score")
            elif keys == {"threat_object_field", "threat_object_type"}:
                named = tuple(item.values())
            else:
                return f"[{index}] is a risk object (field, type, score) or a threat object (field, type)"
            if not all(isinstance(part, str) and part.strip() for part in named):
                return f"[{index}] has a blank field or type"
    return None


def _action_errors(actions: Any, known: dict[str, Any]) -> list[Any]:
    base = f"{BASE}.actions"
    if not isinstance(actions, dict):
        return [_error("schema_validation", "actions is a map of action names", base)]
    errors = []
    for name, params in actions.items():
        path = f"{base}.{name}"
        if params is not None and not isinstance(params, dict):
            errors.append(_error("schema_validation", "an action is a map of its parameters", path))
            continue
        params = params or {}
        if name == "triggered_alerts":
            for key in set(params) - {"severity", "expires"}:
                errors.append(_error("splunk_action_param_unknown", f"triggered_alerts has no parameter {key!r}", f"{path}.{key}"))
            if "severity" in params and params["severity"] not in SEVERITIES:
                errors.append(_error("splunk_action_param_invalid", f"severity takes one of {', '.join(SEVERITIES)}", f"{path}.severity"))
            if "expires" in params and not (isinstance(params["expires"], str) and DURATION.fullmatch(params["expires"])):
                errors.append(_error("splunk_time_invalid", "expires is a whole number of s, m, h or d", f"{path}.expires"))
            continue
        if name not in known:
            errors.append(
                _error("splunk_action_unknown", f"{name} is not a Splunk action this workspace knows; declare it under [actions.{name}]", path)
            )
            continue
        entry = known[name]
        written = written_params(entry, params)
        for key, value in written.items():
            spec = entry["params"].get(key) or CATALOG["common"].get(key)
            if spec is None or spec.get("scope") == "fixed":
                errors.append(_error("splunk_action_param_unknown", f"{name} has no parameter {key!r}", f"{path}.{key}"))
                continue
            fault = _param_fault(spec, value)
            if fault:
                errors.append(_error("splunk_action_param_invalid", f"{name}.{key} {fault}", f"{path}.{key}"))
        for key, spec in entry["params"].items():
            if spec.get("required") and written.get(key) in (None, "", []):
                errors.append(_error("splunk_action_param_missing", f"{name} needs {key}", f"{path}.{key}"))
    return errors


def validate_block(block: dict[str, Any], rule_name: Any = None, config: dict[str, Any] | None = None) -> list[Any]:
    """The errors a 2.0 block gives on its own, whatever tenant it is routed to."""
    errors: list[Any] = []

    def add(code: str, message: str, path: str) -> None:
        errors.append(_error(code, message, f"{BASE}.{path}"))

    def choice(table: dict[str, Any], key: str, allowed: Any, path: str) -> None:
        if key in table and table[key] not in allowed:
            add("schema_validation", f"{key} is one of {', '.join(allowed)}", f"{path}{key}")

    def when_duration(value: Any, path: str) -> None:
        if not (isinstance(value, str) and DURATION.fullmatch(value)):
            add("splunk_time_invalid", "a whole number of s, m, h or d", path)

    for key in block.keys() - BLOCK_KEYS:
        add("unknown_field", f"{key!r} is not a {SCHEMA_2} key", key)
    if not isinstance(block.get("status"), str):
        add("missing_field", "status is required", "status")
    if not (isinstance(block.get("query"), str) and block["query"].strip()):
        add("missing_field", "query is non-blank SPL", "query")
    for key in ("name", "description"):
        if key in block and not isinstance(block[key], str):
            add("schema_validation", f"{key} is text", key)
    choice(block, "run_as", ("owner", "user"), "")
    sections: dict[str, dict[str, Any]] = {}
    for path, keys in SECTION_KEYS.items():
        parent, _, key = path.rpartition(".")
        holder = sections.get(parent, {}) if parent else block
        if key not in holder:
            continue
        table = holder[key]
        if table is None and path in ("realtime", "enterprise_security"):
            table = {}
        if not isinstance(table, dict):
            add("schema_validation", f"{key} is a map", path)
            continue
        sections[path] = table
        for extra in table.keys() - keys:
            add("unknown_field", f"{path} has no key {extra!r}", f"{path}.{extra}")

    if "schedule" in sections:
        schedule = sections["schedule"]
        if "realtime" in block:
            add("splunk_schedule_conflict", "a search is scheduled or real-time, not both", "realtime")
        if "cron" not in schedule:
            add("missing_field", "schedule needs cron", "schedule.cron")
        elif not cron_valid(schedule["cron"]):
            add("splunk_cron_invalid", "cron is five cron fields", "schedule.cron")
        for key in ("earliest", "latest", "index_earliest", "index_latest"):
            if key in schedule and not time_valid(schedule[key]):
                add("splunk_time_invalid", f"{schedule[key]!r} is not a Splunk time modifier", f"schedule.{key}")
        for early, late in (("earliest", "latest"), ("index_earliest", "index_latest")):
            pair = schedule.get(early, ""), schedule.get(late, "")
            if all(map(time_valid, pair)) and times_reversed(*pair):
                add("splunk_time_invalid", f"{late} must be after {early}", f"schedule.{late}")
        window = schedule.get("window", 0)
        whole = isinstance(window, int) and not isinstance(window, bool) and 0 <= window <= 44640
        if window != "auto" and not whole:
            add("schema_validation", "window is auto, or 0 to 44640 minutes", "schedule.window")
        choice(schedule, "priority", ("default", "higher", "highest"), "schedule.")
        if isinstance(schedule.get("skew"), bool) or not SKEW.fullmatch(str(schedule.get("skew", "0"))):
            add("schema_validation", "skew is 0, a percentage up to 100%, or a number of s, m, h or d", "schedule.skew")
        if not isinstance(schedule.get("continuous", False), bool):
            add("schema_validation", "continuous is true or false", "schedule.continuous")
    if "window" in sections.get("realtime", {}):
        when_duration(sections["realtime"]["window"], "realtime.window")

    trigger = sections.get("trigger", {})
    choice(trigger, "when", WHEN, "trigger.")
    choice(trigger, "comparator", COMPARATORS, "trigger.")
    choice(trigger, "mode", MODES, "trigger.")
    if "threshold" in trigger:
        threshold = trigger["threshold"]
        whole = isinstance(threshold, int) and not isinstance(threshold, bool) and threshold >= 0
        share = isinstance(threshold, str) and SHARE.fullmatch(threshold) and trigger.get("comparator") in ("drops by", "rises by")
        if not whole and not share:
            add("schema_validation", "threshold is a whole number, or a percentage of drops by and rises by", "trigger.threshold")
    kind = trigger.get("when", "always")
    read = {"custom": {"condition"}, "always": set()}.get(kind, {"comparator", "threshold"})
    for key in ("comparator", "threshold", "condition"):
        if key in read and trigger.get(key) in (None, ""):
            add("splunk_trigger_incomplete", f"`when: {kind}` needs {key}", f"trigger.{key}")
        if key not in read and key in trigger:
            add("splunk_trigger_unused", f"`when: {kind}` never reads {key}", f"trigger.{key}")
    if "trigger.throttle" in sections:
        throttle = sections["trigger.throttle"]
        if "period" not in throttle:
            add("missing_field", "throttle needs period", "trigger.throttle.period")
        else:
            when_duration(throttle["period"], "trigger.throttle.period")
        if "fields" in throttle and not _strings(throttle["fields"]):
            add("schema_validation", "fields is a list of field names", "trigger.throttle.fields")

        if trigger.get("mode") == "each_result" and "fields" not in throttle:
            add("splunk_throttle_fields_missing", "a throttle of `mode: each_result` needs fields, or [\"*\"] for all of them", "trigger.throttle.fields")
    actions = block.get("actions") if isinstance(block.get("actions"), dict) else {}
    if "schedule" in sections and actions and "when" not in trigger and trigger.get("mode") != "each_result":
        add("splunk_trigger_missing", "without `when`, Splunk runs the actions on every run, results or not", "trigger.when")
    summary = actions.get("summary_index", False)
    if summary is not False and not (summary or {}).get("force_realtime_schedule") and not sections.get("schedule", {}).get("continuous"):
        add("splunk_continuous_forced", "summary_index turns continuous scheduling on: write schedule.continuous: true, or force_realtime_schedule: true", "schedule.continuous")
    if "rss" in actions:
        feed = saved_search_name({"name": rule_name or "", "configurations": {"splunk": block}})
        if not SAFE_NAME.fullmatch(feed):
            add("splunk_rss_name", f"Splunk writes no feed for {feed!r}: a name of letters, digits, `.`, `_` and `-` only", "name")

    errors.extend(_action_errors(block.get("actions") or {}, actions_catalog(config)))

    if "enterprise_security" in sections:
        section = sections["enterprise_security"]
        if section.get("type") == "finding":
            add("splunk_detection_type_reserved", "finding-based detections are not deployed by 2.0", "enterprise_security.type")
        else:
            choice(section, "type", ("event",), "enterprise_security.")
        annotations = section.get("annotations", {})
        if not (isinstance(annotations, dict) and all(_strings(values) for values in annotations.values())):
            add("schema_validation", "annotations is a map of frameworks to lists", "enterprise_security.annotations")
        name = saved_search_name({"name": rule_name or "", "configurations": {"splunk": block}})
        if len(name) > ES_NAME_MAX:
            add("splunk_es_name_too_long", f"{len(name)} characters with the suffix, over {ES_NAME_MAX}", "name")

    advanced = block.get("advanced") or {}
    if not isinstance(advanced, dict):
        add("schema_validation", "advanced is a map of settings", "advanced")
        advanced = {}
    for key, value in advanced.items():
        if key in OWNED or key.startswith("action."):
            add("splunk_advanced_key_owned", f"{key} belongs to a field, or to actions", f"advanced.{key}")
        elif key in CONF_SPELLINGS or (key.startswith("alert.") and key != "alert.managedBy") or not re.fullmatch(r"[A-Za-z_][\w.]*", key):
            add("splunk_advanced_key_unknown", f"{key} is not a setting Splunk's REST handler takes", f"advanced.{key}")
        if isinstance(value, (dict, list)):
            add("schema_validation", "a setting is one scalar value", f"advanced.{key}")
    return errors


def validate_config(config: dict[str, Any]) -> list[Any]:
    """The `[actions.<name>]` tables and `setup.version` of a `platforms/splunk.toml`."""
    errors = []
    tenants = {tenant.get("name") for tenant in config.get("tenants", [])}
    for index, tenant in enumerate(config.get("tenants", [])):
        held = tenant.get("setup", {}).get("version")
        if held is not None and not (isinstance(held, str) and re.fullmatch(r"\d+\.\d+(\.\d+)*", held)):
            errors.append(_error("schema_validation", 'version is a Splunk version, such as "10.6"', f"tenants[{index}].setup.version"))
    for name, table in (config.get("actions") or {}).items():
        path = f"actions.{name}"

        def bad(message: str, where: str = path) -> None:
            errors.append(_error("splunk_action_config", message, where))

        if name in RESERVED_ACTIONS or not re.fullmatch(r"[A-Za-z0-9_]+", name):
            bad(f"{name!r} cannot name a workspace action")
            continue
        for key in table.keys() - {"label", "custom", "tenants", "params"}:
            bad(f"unknown key {key!r}", f"{path}.{key}")
        bundled = CATALOG["actions"].get(name)
        if bundled:
            for key in table.keys() & {"label", "custom", "tenants"}:
                errors.append(_error("splunk_action_redefined", f"{name} is a catalog action: only params may be added", f"{path}.{key}"))
        for tenant in table.get("tenants", []):
            if tenant not in tenants:
                bad(f"{tenant!r} is not a tenant of this file", f"{path}.tenants")
        for key, spec in (table.get("params") or {}).items():
            where = f"{path}.params.{key}"
            if (bundled and key in bundled["params"]) or key in CATALOG["common"]:
                errors.append(_error("splunk_action_redefined", f"the catalog already has {name}.{key}", where))
            elif not isinstance(spec, dict) or spec.get("type") not in DECLARED_TYPES or spec.keys() - {"type", "default", "allowed", "required"}:
                bad(f"a parameter has a type ({', '.join(DECLARED_TYPES)}) and optional default, allowed, required", where)
            elif "default" in spec and _param_fault(spec, spec["default"]):
                bad(f"its default {_param_fault(spec, spec['default'])}", where)
    return errors


def routed(rule: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
    """The tenants a rule's block names (all of them when it names none). Strategies are not read."""
    wanted = rule["configurations"]["splunk"].get("tenants")
    return [tenant for tenant in config.get("tenants", []) if not wanted or tenant["name"] in wanted]


def validate_routing(rules: list[dict[str, Any]], config: dict[str, Any]) -> list[Any]:
    """The errors that need the tenants: what is installed where, and two rules under one name."""
    errors: list[Any] = []
    known = actions_catalog(config)
    held: dict[tuple[str, str], str] = {}
    for rule in rules:
        block = rule["configurations"]["splunk"]
        for tenant in routed(rule, config):
            setup, where = tenant["setup"], tenant["name"]
            security = bool(setup.get("enterprise_security"))
            if "enterprise_security" in block and not security:
                errors.append(
                    _error("splunk_enterprise_security_required", f"tenant {where} does not run Enterprise Security", f"{BASE}.enterprise_security")
                )
            for action in block.get("actions") or {}:
                entry = known.get(action)
                if entry is None:
                    continue
                path = f"{BASE}.actions.{action}"
                if entry.get("enterprise_security") and not security:
                    errors.append(_error("splunk_enterprise_security_required", f"tenant {where} does not run Enterprise Security", path))
                if ("tenants" in entry and where not in entry["tenants"]) or newer(entry.get("since"), setup.get("version")):
                    errors.append(_error("splunk_action_unavailable", f"tenant {where} does not have {action}", path))
            key = (where, saved_search_name(rule))
            if held.setdefault(key, rule["metadata"]["uuid"]) != rule["metadata"]["uuid"]:
                errors.append(_error("splunk_name_collision", f"{key[1]!r} on {where} is rule {held[key]}'s too", f"{BASE}.name"))
    return errors


# --- the goldens ----------------------------------------------------------------------------------

COLLECTION = "https://<tenant:url>:<tenant:port>/servicesNS/nobody/<tenant:app>/saved/searches"
HEADERS = {"Authorization": "Splunk <tenant:token>", "Content-Type": "application/x-www-form-urlencoded"}
# rule fixture: (tenant of tenant.toml, the calls)
GOLDENS = {
    "complete": ("soc-es", ("create", "update", "disable", "delete")),
    "minimal": ("core", ("create", "update")),
}


def request(name: str, form: dict[str, str], call: str) -> dict[str, Any]:
    entity = f"{COLLECTION}/{urllib.parse.quote(name, safe='')}"
    if call == "create":
        return {"method": "POST", "url": COLLECTION, "body": {"name": name, **form}, "headers": HEADERS}
    if call == "delete":
        return {"method": "DELETE", "url": entity, "body": None, "headers": {"Authorization": HEADERS["Authorization"]}}
    body = {**form, "disabled": "1"} if call == "disable" else form
    return {"method": "POST", "url": entity, "body": body, "headers": HEADERS}


def load_config() -> dict[str, Any]:
    return tomllib.loads((KIT / "tenant.toml").read_text(encoding="utf-8"))


def load_rule(which: str) -> dict[str, Any]:
    return yaml.safe_load((PLATFORMS / f"splunk-2.0-{which}.yaml").read_text(encoding="utf-8"))


def goldens() -> dict[Path, str]:
    """Each golden's path and the text it must hold."""
    config = load_config()
    tenants = {tenant["name"]: tenant for tenant in config["tenants"]}
    out = {}
    for which, (tenant, calls) in GOLDENS.items():
        name, form = compile_rule(load_rule(which), tenants[tenant], config)
        for call in calls:
            path = KIT / f"rule-splunk-2.0-{which}.{call}.api.json"
            out[path] = json.dumps(request(name, form, call), indent=2, ensure_ascii=False) + "\n"
    return out


def stale_goldens() -> list[Path]:
    return [path for path, wanted in goldens().items() if not path.is_file() or path.read_text(encoding="utf-8") != wanted]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check or write the Splunk 2.0 request goldens.")
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    stale = stale_goldens()
    if write:
        for path in stale:
            path.write_text(goldens()[path], encoding="utf-8")
    print(("written: " if write else "stale: ") + (", ".join(path.name for path in stale) or "none"))
    return 1 if stale and not write else 0


if __name__ == "__main__":
    sys.exit(main())
