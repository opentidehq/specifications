"""Reference compiler for the draft Wiz Defend block (specs/platforms/wiz-1.0.md, RFC 0038), beta.

It turns a rule fixture and a tenant into the GraphQL requests deploy sends, by the spec's rules, so
the goldens under fixtures/platforms/wiz/ cannot drift from the text. Every request has the shape Wiz's
own Terraform provider sends (wizsec/wiz 1.28.19776); none has been sent to a Wiz tenant.
"""

from __future__ import annotations

import ipaddress
import json
import re
from fractions import Fraction
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "fixtures" / "platforms" / "wiz"

PATH = "/graphql"
SEVERITY = {"Informational": "INFORMATIONAL", "Low": "LOW", "Medium": "MEDIUM", "High": "HIGH", "Critical": "CRITICAL"}
SEVERITIES = tuple(SEVERITY.values())
KINDS = ("event", "runtime")
CATALOGUE = json.loads((GOLDEN / "catalogue.json").read_text(encoding="utf-8"))
RAW_RECORDS = json.loads((GOLDEN / "raw-records.json").read_text(encoding="utf-8"))["records"]
MARKER = "opentide: "  # the last line of every description deploy writes, then the uuid
PAGE = 100
# The stand-in Wiz id of a deployed rule in the update, disable, delete and read goldens.
SAMPLE_ID = "5f2a9c1e-7b3d-4e8a-9c61-0d4b2e7f8a13"

CREATE = """mutation createCloudEventRule($input: CreateCloudEventRuleInput!) {
  createCloudEventRule(input: $input) {
    rule {
      id
    }
  }
}"""
UPDATE = """mutation updateCloudEventRule($input: UpdateCloudEventRuleInput!) {
  updateCloudEventRule(input: $input) {
    rule {
      id
    }
  }
}"""
DELETE = """mutation deleteCloudEventRule($input: DeleteCloudEventRuleInput!) {
  deleteCloudEventRule(input: $input) {
    _stub
  }
}"""
LOOKUP = """query CloudEventRulesTable($first: Int, $after: String) {
  cloudEventRules(first: $first, after: $after) {
    nodes {
      id
      builtin
      deletedAt
      description
    }
    pageInfo {
      endCursor
      hasNextPage
    }
  }
}"""
# The provider's own read document (`cloudEventRule(id)`), field for field.
READ = """query CloudEventRule($id: ID!) {
  cloudEventRule(id: $id) {
    id
    name
    description
    severity
    cloudProviders
    targetEventNames
    opaMatcher
    generateFindings
    generateIssues
    createdAt
    updatedAt
    deletedAt
    builtin
    enabled
    version
    project {
      id
    }
    builtInId
    sourceType
    filters
    params {
      ... on CloudEventRuleParams {
        targetEventNames
        cloudProviders
        opaMatcher
        filters
      }
      ... on WorkloadRuntimeRuleParams {
        workloadRuntimeRuleEngineParams {
          actorConditions
          eventConditions
        }
      }
    }
  }
}"""

# Block key (snake_case) -> Wiz input name, for the runtime conditions. `filters` is never renamed.
RUNTIME_NAMES = {
    "type": "type",
    "process_command_lines": "processCommandLines",
    "process_image_names": "processImageNames",
    "process_image_paths": "processImagePaths",
    "container_names": "containerNames",
    "kubernetes_namespaces": "kubernetesNamespaces",
    "kubernetes_pod_names": "kubernetesPodNames",
    "dns": "dns",
    "outbound_ip": "outboundIP",
    "outbound_port": "outboundPort",
    "listening_port": "listeningPort",
    "operator": "operator",
    "value": "value",
    "ip": "ip",
    "cidr_mask": "cidrMask",
}
RUNTIME_EVENTS = {"exec": "execEventConditions", "dns": "dnsConditions", "connect": "ipConnectConditions", "listen": "listenEventConditions"}


def _camel(value: Any) -> Any:
    if isinstance(value, list):
        return [_camel(item) for item in value]
    if isinstance(value, dict):
        return {RUNTIME_NAMES[key]: _camel(item) for key, item in value.items()}
    return value


def block(rule: dict[str, Any]) -> dict[str, Any]:
    return rule["configurations"]["wiz"]


def severity(rule: dict[str, Any]) -> str:
    """The block's `severity`, else `response.alert_severity` in Wiz's upper case."""
    own = block(rule).get("severity")
    return own if own is not None else SEVERITY[rule["response"]["alert_severity"]]


def marker(rule: dict[str, Any]) -> str:
    return MARKER + rule["metadata"]["uuid"].lower()


def description(rule: dict[str, Any]) -> str:
    """The rule's description, then a blank line and the marker as the last line."""
    return rule["description"].strip() + "\n\n" + marker(rule)


def body(rule: dict[str, Any], preview: bool = False) -> dict[str, Any]:
    """Every field deploy owns, in the provider's names and nesting; the same for a create and a patch."""
    b = block(rule)
    providers = list(b["cloud_providers"])
    out: dict[str, Any] = {
        "name": b.get("name") or rule["name"],
        "description": description(rule),
        "severity": severity(rule),
        "enabled": True,
        "generateIssues": False if preview else b.get("issues", True),
        "generateFindings": b.get("findings", True),
        "cloudProviders": providers,
    }
    if b.get("kind", "event") == "event":
        params: dict[str, Any] = {"cloudProviders": providers, "targetEventNames": list(b["events"])}
        if b.get("filters") is not None:
            params["filters"] = b["filters"]
        out["cloudEventRuleParams"] = params
    else:
        runtime = b["runtime"]
        engine: dict[str, Any] = {"operatingSystem": runtime["os"]}
        if runtime.get("actor"):
            engine["actorConditions"] = {"conditions": _camel(runtime["actor"])}
        events = {RUNTIME_EVENTS[key]: _camel(runtime[key]) for key in RUNTIME_EVENTS if runtime.get(key)}
        if events:
            engine["eventConditions"] = events
        out["workloadRuntimeRuleParams"] = {"workloadRuntimeRuleEngineParamsInput": engine}
    return out


def request(operation: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    return {"method": "POST", "path": PATH, "body": {"operationName": operation, "query": query, "variables": variables}}


def create(rule: dict[str, Any], tenant: dict[str, Any], preview: bool = False) -> dict[str, Any]:
    payload = body(rule, preview)
    project = tenant["setup"].get("project_id")
    if project:
        payload["projectId"] = project
    return request("createCloudEventRule", CREATE, {"input": payload})


def update(rule: dict[str, Any], rule_id: str = SAMPLE_ID) -> dict[str, Any]:
    return request("updateCloudEventRule", UPDATE, {"input": {"id": rule_id, "patch": body(rule)}})


def disable(rule_id: str = SAMPLE_ID) -> dict[str, Any]:
    return request("updateCloudEventRule", UPDATE, {"input": {"id": rule_id, "patch": {"enabled": False}}})


def delete(rule_id: str = SAMPLE_ID) -> dict[str, Any]:
    return request("deleteCloudEventRule", DELETE, {"input": {"id": rule_id}})


def lookup(after: str | None = None) -> dict[str, Any]:
    """One page of the tenant's whole listing. One listing serves every rule of the run without a binding."""
    return request("CloudEventRulesTable", LOOKUP, {"first": PAGE, "after": after})


def read(rule_id: str = SAMPLE_ID) -> dict[str, Any]:
    return request("CloudEventRule", READ, {"id": rule_id})


# Unicode's White_Space property, which `str.isspace` widens with U+001C to U+001F.
WHITE = "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"


def has_marker(text: str | None, want: str) -> bool:
    """The last line that is not blank, without trailing white space, is exactly `want` (proof V1).

    Lines end at a line feed; white space is Unicode's White_Space property.
    """
    lines = [line.rstrip(WHITE) for line in (text or "").rstrip(WHITE).split("\n")]
    return bool(lines) and lines[-1] == want


def decide(pages: list[dict[str, Any]], want: str) -> tuple[str, list[str]]:
    """The staging decision over a listing (proof V2): ("adopt", [id]), ("create", []), ("duplicate", ids), ("failed", [])."""
    if not pages or pages[-1]["pageInfo"]["hasNextPage"] or not all(p["pageInfo"]["hasNextPage"] for p in pages[:-1]):
        return ("failed", [])
    nodes = [n for p in pages for n in p["nodes"]]
    if len({n["id"] for n in nodes}) != len(nodes):
        return ("failed", [])
    hits = [n["id"] for n in nodes if not n["builtin"] and not n.get("deletedAt") and has_marker(n.get("description"), want)]
    if not hits:
        return ("create", [])
    return ("adopt", hits) if len(hits) == 1 else ("duplicate", hits)


def exclude(filters: dict[str, Any] | None, entries: list[list[list[str]]]) -> dict[str, Any] | None:
    """The rule's filters with each `cidr` entry on `actor.IP` taken out (proof V3).

    An event with no address is kept whatever Wiz answers for a range test on an absent field, because
    the guard `actor.IP.isSet: false` holds for it.

    An entry is the network lists of its `cidr` conditions, which must all hold: it adds one `or` of
    the guard and one range leaf per condition. No entry leaves the filters as they are.
    """
    if not entries:
        return filters
    guards = [{"or": [{"actor": {"IP": {"isSet": False}}}, *({"actor": {"IPCIDR": {"isNotInRange": nets}}} for nets in entry)]} for entry in entries]
    return {"and": ([filters] if filters else []) + guards}


def goldens(rules: dict[str, dict[str, Any]], tenant: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Golden file name -> request, for the rule fixtures by file name."""
    event, runtime, minimal = rules["rule-wiz-event-1.0.yaml"], rules["rule-wiz-runtime-1.0.yaml"], rules["rule-wiz-minimal-1.0.yaml"]
    return {
        "rule-wiz-event-1.0.create.api.json": create(event, tenant),
        "rule-wiz-event-1.0.preview.api.json": create(event, tenant, preview=True),
        "rule-wiz-event-1.0.update.api.json": update(event),
        "rule-wiz-event-1.0.disable.api.json": disable(),
        "rule-wiz-event-1.0.delete.api.json": delete(),
        "rule-wiz-event-1.0.lookup.api.json": lookup(),
        "rule-wiz-event-1.0.read.api.json": read(),
        "rule-wiz-runtime-1.0.create.api.json": create(runtime, tenant),
        "rule-wiz-minimal-1.0.create.api.json": create(minimal, tenant),
    }


def dumps(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def problems(rule: dict[str, Any]) -> list[tuple[str, str]]:
    """(code, path) for each constraint of the spec a block breaks, in the order the spec lists them.

    Errors only: a rule with any is refused. `warnings` gives what never refuses a rule.
    """
    b, base = block(rule), "configurations.wiz"
    found: list[tuple[str, str]] = []
    kind = b.get("kind", "event")
    if kind not in KINDS:
        return [("wiz_kind", f"{base}.kind")]
    if "matcher" in b:
        found.append(("wiz_matcher_unsupported", f"{base}.matcher"))
    if b.get("severity") is not None and b["severity"] not in SEVERITIES:
        found.append(("wiz_severity", f"{base}.severity"))
    providers = b.get("cloud_providers")
    if not providers:
        found.append(("wiz_cloud_providers", f"{base}.cloud_providers"))
    else:
        found += [("wiz_cloud_providers", f"{base}.cloud_providers.{i}") for i, p in enumerate(providers) if p not in CATALOGUE["enums"]["CloudProvider"]]
    if kind == "event":
        if "runtime" in b:
            found.append(("wiz_kind_field", f"{base}.runtime"))
        if not b.get("events"):
            found.append(("wiz_events", f"{base}.events"))
        if b.get("filters") is not None:
            found += [(code, f"{base}.filters{path}") for code, path in filter_problems(b["filters"])]
    else:
        for key in ("events", "filters"):
            if key in b:
                found.append(("wiz_kind_field", f"{base}.{key}"))
        runtime = b.get("runtime") or {}
        if not any(runtime.get(key) for key in RUNTIME_EVENTS):
            found.append(("wiz_runtime_event", f"{base}.runtime"))
        for pattern, path in _runtime_patterns(runtime, f"{base}.runtime"):
            if read_regex(pattern)[0] == "broken":
                found.append(("wiz_filter_regex", path))
    return found


# The typed filter check (proof V4): the catalogue holds each filter key's value shape (`keys`), each
# filter kind's operators and their shapes (`kinds`), and the enums (`null`: not decoded exactly, so
# any string). A dotted key's prefixes are its groups.
GROUPS = {".".join(key.split(".")[:i]) for key in CATALOGUE["keys"] for i in range(1, key.count(".") + 1)}
RFC3339 = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?(Z|[+-]([0-9]{2}):([0-9]{2}))")
DEPTH = 128


def is_rfc3339(value: str) -> bool:
    """An RFC 3339 time with ASCII digits in range (a leap second allowed), upper-case `T` and `Z`."""
    m = RFC3339.fullmatch(value)
    if m is None:
        return False
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    offset = m.group(9) is None or (int(m.group(9)) <= 23 and int(m.group(10)) <= 59)
    return 1 <= month <= 12 and 1 <= day <= days[month - 1] and hour <= 23 and minute <= 59 and second <= 60 and offset


def depth(value: Any) -> int:
    """How many objects and lists deep a value is nested (a scalar is 0)."""
    if isinstance(value, dict):
        return 1 + max((depth(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((depth(v) for v in value), default=0)
    return 0


def filter_problems(node: Any, prefix: str = "", path: str = "") -> list[tuple[str, str]]:
    """A group: every key is a filter key (or, at the top, `and` and `or`), and no group is empty."""
    if not prefix and not path and depth(node) > DEPTH:
        return [("wiz_filter", ".")]
    if not isinstance(node, dict) or not node:
        return [("wiz_filter", path or ".")]
    found: list[tuple[str, str]] = []
    for key, value in node.items():
        here, full = f"{path}.{key}", f"{prefix}{key}"
        if "." in key:
            found.append(("wiz_filter_key", here))
            continue
        if not prefix and key in ("and", "or"):
            if not isinstance(value, list) or not value:
                found.append(("wiz_filter", here))
            else:
                for index, item in enumerate(value):
                    found += filter_problems(item, "", f"{here}.{index}")
        elif full in CATALOGUE["keys"]:
            found += _value(CATALOGUE["keys"][full], value, here)
        elif full in GROUPS:
            found += filter_problems(value, f"{full}.", here)
        else:
            found.append(("wiz_filter_key", here))
    return found


def _leaf(node: Any, kind: str, path: str) -> list[tuple[str, str]]:
    ops = CATALOGUE["kinds"].get(kind) or {}
    if not isinstance(node, dict) or not node:
        return [("wiz_filter", path)]
    found: list[tuple[str, str]] = []
    # A required field must be present; the catalogue does not record them yet (opentide#5172),
    # and a JSON-path leaf's `path` is the one the spec names.
    if "path" in ops and "path" not in node:
        found.append(("wiz_filter", path))
    for op, value in node.items():
        if op not in ops:
            found.append(("wiz_filter_operator", f"{path}.{op}"))
        else:
            shaped = _value(ops[op], value, f"{path}.{op}")
            found += shaped
            if op == "matchesRegex" and isinstance(value, list):
                found += [("wiz_filter_regex", f"{path}.{op}.{i}") for i, item in enumerate(value) if isinstance(item, str) and read_regex(item)[0] == "broken"]
            elif op == "path" and kind == JSON_PATH and not shaped and read_path(value)[0] == "broken":
                found.append(("wiz_filter_path", f"{path}.{op}"))
    return found


def _value(shape: Any, value: Any, path: str) -> list[tuple[str, str]]:
    bad = [("wiz_filter_value", path)]
    if isinstance(shape, list) and shape[0] == "list":
        if not isinstance(value, list) or not value:
            return bad
        return [problem for index, item in enumerate(value) for problem in _value(shape[1], item, f"{path}.{index}")]
    if isinstance(shape, list) and shape[0] == "object":
        return _leaf(value, shape[1], path)
    if isinstance(shape, list) and shape[0] == "enum":
        values = CATALOGUE["enums"].get(shape[1])
        return [] if isinstance(value, str) and (values is None or value in values) else bad
    ok = {
        "string": isinstance(value, str),
        "bool": isinstance(value, bool),
        "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        "int": isinstance(value, int) and not isinstance(value, bool) and -(2**63) <= value < 2**63,
        "datetime": isinstance(value, str) and is_rfc3339(value),
        "interface {}": isinstance(value, (str, int, float, bool)),
        "json": True,
    }.get(shape, False)
    return [] if ok else bad


# Raw record paths (proof V7). RFC 9535's member name shorthand, index and quoted name.
JSON_PATH = "CloudEventJSONPathFilter"
_FIRST = "A-Za-z_\x80-\ud7ff\ue000-\U0010ffff"
_NAME = f"[{_FIRST}][{_FIRST}0-9]*"
_HEX = "[0-9A-Fa-f]"
_UNICODE = f"u(?:(?:[0-9A-CEFa-cef]{_HEX}|[Dd][0-7]){_HEX}{{2}}|[Dd][89ABab]{_HEX}{{2}}\\\\u[Dd][C-Fc-f]{_HEX}{{2}})"


def _quoted(quote: str) -> str:
    """The inside of a quoted name: RFC 9535's unescaped characters and escapes."""
    return f"(?:[^{quote}\\\\\x00-\x1f\ud800-\udfff]|\\\\(?:[bfnrt/\\\\{quote}]|{_UNICODE}))*"


_QUOTED = f"""(?:'{_quoted("'")}'|"{_quoted('"')}")"""
_SEGMENT = re.compile(rf"\.{_NAME}|\[(?:0|[1-9][0-9]*)\]|\[{_QUOTED}\]")
_FIRST_NAME = re.compile(rf"\$(?:\.({_NAME})|\[({_QUOTED})\])(?=\Z|\.|\[)")


def _broken_path(path: str) -> int | None:
    """The first place of what no JSONPath dialect takes, else None."""
    if not path.strip(WHITE):
        return 0
    places: list[int] = []
    opens: list[int] = []
    quote, i = "", 0
    filtered = 0  # the depth of the bracket holding a `?`: inside it only balance is read
    while i < len(path):
        c = path[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c < " " and not filtered:
            places.append(i)
        elif c == "?" and opens and not filtered:
            filtered = len(opens)
        elif c == "[":
            if not opens and path[i + 1 : i + 2] == "]":
                places.append(i)
            opens.append(i)
        elif c == "]":
            if opens:
                opens.pop()
                if len(opens) < filtered:
                    filtered = 0
            else:
                places.append(i)
        elif c in "'\"" and opens:  # a quoted name: only inside a bracket
            quote = c
        i += 1
    places += opens[:1]  # an unclosed quote is inside an unclosed bracket, which comes first
    if not quote and path.endswith("."):
        places.append(len(path) - 1)
    return min(places, default=None)


def _unusual_path(path: str) -> int | None:
    """The first place where a path that is not broken leaves the plain form, else None."""
    if path != path.strip(WHITE):
        return 0 if path[0] in WHITE else len(path.rstrip(WHITE))
    if not path.startswith("$"):
        return 0
    i = 1
    while i < len(path):
        segment = _SEGMENT.match(path, i)
        if segment:
            i = segment.end()
            continue
        if path[i] == ".":
            return i if path[i + 1 : i + 2] == "." else i + 1
        if path[i] != "[":
            return i
        quote = path[i + 1 : i + 2]
        if quote not in ("'", '"'):
            return i + 1
        read = re.compile(f"\\[{quote}{_quoted(quote)}").match(path, i)
        assert read  # it matches the two characters at least
        end = read.end()
        return end + 1 if path[end : end + 1] == quote else end
    return None


def read_path(path: str) -> tuple[str, int | None]:
    """("plain", None), ("broken", offset) or ("unusual", offset), in characters."""
    for cls, find in (("broken", _broken_path), ("unusual", _unusual_path)):
        offset = find(path)
        if offset is not None:
            return (cls, offset)
    return ("plain", None)


def first_name(path: str) -> str | None:
    """The top-level field a path starts with, if it starts with `$` and one whole name with no escape."""
    m = _FIRST_NAME.match(path)
    if m is None:
        return None
    if m.group(1) is not None:
        return m.group(1)
    inner = m.group(2)[1:-1]
    # A quoted name with an escape is not read: its first name is not checked (Source of a path).
    return None if "\\" in inner else inner


# Regular expressions (proof V8).
def _class_end(pattern: str, start: int) -> int | None:
    """Past the `]` that closes the class opening at `start`, or None."""
    i = start + 1
    if pattern[i : i + 1] == "^":
        i += 1
    if pattern[i : i + 1] == "]":
        i += 1
    while i < len(pattern):
        posix = re.compile(r"\[:\^?[A-Za-z]+:\]").match(pattern, i)
        if pattern.startswith("\\Q", i):
            end = pattern.find("\\E", i + 2)
            i = len(pattern) if end < 0 else end + 2
        elif pattern[i] == "\\":
            i += 2
        elif posix:
            i = posix.end()
        elif pattern[i] == "]":
            return i + 1
        else:
            i += 1
    # JavaScript closes a class at its first unescaped `]`, so `[]` and `[^]` are classes there.
    i = start + 1
    while i < len(pattern):
        if pattern[i] == "]":
            return i + 1
        i += 2 if pattern[i] == "\\" else 1
    return None


def read_regex(pattern: str) -> tuple[str, int | None]:
    """("plain", None), ("broken", offset) or ("unusual", offset), in characters."""
    if not pattern:
        return ("unusual", 0)
    broken: list[int] = []
    unusual: list[int] = []
    opens: list[int] = []
    free = False
    nothing_before = True  # at the start of the pattern, or right after `|`
    i = 0
    while i < len(pattern):
        c, first, nothing_before = pattern[i], nothing_before, False
        if c == "\\":
            if i + 1 == len(pattern):
                broken.append(i)
                break
            if pattern[i + 1] == "Q":
                end = pattern.find("\\E", i + 2)
                i = len(pattern) if end < 0 else end + 2
                continue
            if pattern[i + 1] in "123456789" or pattern.startswith("\\k<", i):
                unusual.append(i)
            i += 2
        elif c == "[":
            end = _class_end(pattern, i)
            if end is None:
                broken.append(i)
                break
            i = end
        elif pattern.startswith("(?#", i):
            end = pattern.find(")", i + 3)
            if end < 0:
                broken.append(i)
                break
            i = end + 1
        elif c == "(":
            opens.append(i)
            if pattern.startswith(("(?=", "(?!", "(?<=", "(?<!", "(?>"), i):
                unusual.append(i)
            flags = re.compile(r"\(\?([A-Za-z^-]*)[:)]").match(pattern, i)
            free = free or bool(flags and "x" in flags.group(1).split("-")[0])
            i += 2 if pattern.startswith("(?", i) else 1
        elif c == ")":
            if opens:
                opens.pop()
            else:
                broken.append(i)
            i += 1
        elif c in "*+?":
            if first:
                broken.append(i)
            if pattern[i + 1 : i + 2] == "+":
                unusual.append(i)
                i += 1
            i += 1
        else:
            nothing_before = c == "|"
            i += 1
    broken += opens[:1]
    if broken and not free:
        return ("broken", min(broken))
    if broken or unusual:
        return ("unusual", min(broken + unusual))
    return ("plain", None)


def _runtime_patterns(node: Any, path: str) -> list[tuple[str, str]]:
    """(pattern, path) for every REGEXP and NOT_REGEXP condition under `runtime`."""
    if isinstance(node, list):
        return [hit for i, item in enumerate(node) for hit in _runtime_patterns(item, f"{path}.{i}")]
    if not isinstance(node, dict):
        return []
    if node.get("operator") in ("REGEXP", "NOT_REGEXP") and isinstance(node.get("value"), str):
        return [(node["value"], f"{path}.value")]
    return [hit for key, item in node.items() for hit in _runtime_patterns(item, f"{path}.{key}")]


# Warnings (proofs V9 and V10). A leaf is (filter key, filter kind, operators, path).
Leaf = tuple[str, str, dict[str, Any], str]
# Kinds over a field with several values: two operators may hold for different ones. The `everyIp`
# keys hold several addresses too.
# The kinds whose field holds one value: the string, boolean, int, float and date-time filters, the
# enum filters of `equals` and `notEquals`, and the JSON path (read for `isSet` only).
SINGLE = {
    "CloudEventStringFilter", "CommonStringFilter", "CloudEventBooleanFilter", "CloudEventIntFilter",
    "CloudEventFloatFilter", "CloudEventDateTimeFilter", "CommonDateFilter", JSON_PATH,
} | {
    kind for kind, ops in CATALOGUE["kinds"].items()
    if {"equals", "notEquals"} <= set(ops) <= {"equals", "notEquals", "isSet"}
    and all(isinstance(ops[op], list) and ops[op][-1][0] == "enum" for op in ("equals", "notEquals"))
}
NEVER_ABSENT = {"isInRange", "before", "after", "inLast", "beforeLast"}
NEVER_EMPTY = {"equals", "startsWith", "endsWith", "contains", "containsAll"}


def warnings(rule: dict[str, Any]) -> list[tuple[str, str]]:
    """(code, path) for each warning of the spec. A filter of the wrong shape (an error) is not read."""
    b, base = block(rule), "configurations.wiz"
    kind = b.get("kind", "event")
    found: list[tuple[str, str]] = []
    if kind == "runtime":
        for pattern, path in _runtime_patterns(b.get("runtime"), f"{base}.runtime"):
            if read_regex(pattern)[0] == "unusual":
                found.append(("wiz_filter_regex_unusual", path))
    elif kind == "event" and b.get("filters") is not None:
        errors = {code for code, _ in filter_problems(b["filters"])}
        if errors <= {"wiz_filter_path", "wiz_filter_regex"}:
            found += _open_values(b["filters"], "", f"{base}.filters")
            _scope(b["filters"], f"{base}.filters", [], found)
    return found


def _conjunction(group: dict[str, Any], prefix: str, path: str, leaves: list[Leaf], ors: list[tuple[list[Any], str]]) -> None:
    """What holds together with a group: its keys, its key groups and its `and` lists, not inside `or`."""
    for key, value in group.items():
        here, full = f"{path}.{key}", f"{prefix}{key}"
        if not prefix and key == "and":
            for i, item in enumerate(value):
                _conjunction(item, "", f"{here}.{i}", leaves, ors)
        elif not prefix and key == "or":
            ors.append((value, here))
        elif full in CATALOGUE["keys"]:
            shape = CATALOGUE["keys"][full]
            if isinstance(shape, list) and shape[0] == "object":
                _leaves(full, shape[1], value, here, leaves)
        else:
            _conjunction(value, f"{full}.", here, leaves, ors)


def _leaves(key: str, kind: str, node: dict[str, Any], path: str, leaves: list[Leaf]) -> None:
    """A leaf, and the leaves a kind such as a technology's holds."""
    leaves.append((key, kind, node, path))
    for op, value in node.items():
        shape = CATALOGUE["kinds"][kind][op]
        if isinstance(shape, list) and shape[0] == "object" and shape[1] != "DurationFilter":
            _leaves(f"{key}.{op}", shape[1], value, f"{path}.{op}", leaves)


def _scope(group: dict[str, Any], path: str, above: list[Leaf], found: list[tuple[str, str]]) -> bool:
    """Adds a group's warnings, `above` holding together with it. True when it never matches."""
    own: list[Leaf] = []
    ors: list[tuple[list[Any], str]] = []
    _conjunction(group, "", path, own, ors)
    context = above + own
    never = False
    alone: set[str] = set()
    for leaf in own:
        _, kind, node, at = leaf
        if kind == JSON_PATH:
            if "path" in node and path_origin(node["path"], context):
                found.append(("wiz_filter_path_origin", f"{at}.path"))
            if "path" in node and read_path(node["path"])[0] == "unusual":
                found.append(("wiz_filter_path_unusual", f"{at}.path"))
        for op, value in node.items():
            if op == "matchesRegex":
                found += [("wiz_filter_regex_unusual", f"{at}.{op}.{i}") for i, item in enumerate(value) if read_regex(item)[0] == "unusual"]
        if never_matches([leaf]):
            found.append(("wiz_filter_never_matches", at))
            alone.add(at)
            never = True
    merged: dict[tuple[str, str], list[Leaf]] = {}
    for leaf in context:
        # Two raw record paths are two fields: only leaves of one path merge.
        merged.setdefault((leaf[0], leaf[2].get("path", "") if leaf[1] == JSON_PATH else ""), []).append(leaf)
    local = {leaf[3] for leaf in own}
    for leaves in merged.values():
        paths = {leaf[3] for leaf in leaves}
        if len(leaves) > 1 and paths & local and not paths & alone and never_matches(leaves):
            found.append(("wiz_filter_never_matches", path))
            never = True
    for items, at in ors:
        dead = [_scope(item, f"{at}.{i}", context, found) for i, item in enumerate(items)]
        if all(dead):
            found.append(("wiz_filter_never_matches", at))
            never = True
    return never


def _open(shape: Any, value: Any, path: str) -> list[tuple[str, str]]:
    """The values of open enums in a value of this shape."""
    if isinstance(shape, list) and shape[0] == "list":
        return [hit for i, item in enumerate(value) for hit in _open(shape[1], item, f"{path}.{i}")]
    if isinstance(shape, list) and shape[0] == "object":
        return [hit for op, item in value.items() for hit in _open(CATALOGUE["kinds"][shape[1]][op], item, f"{path}.{op}")]
    if isinstance(shape, list) and shape[0] == "enum" and CATALOGUE["enums"].get(shape[1]) is None:
        return [("wiz_filter_value_open", path)]
    return []


def _open_values(group: dict[str, Any], prefix: str, path: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for key, value in group.items():
        here, full = f"{path}.{key}", f"{prefix}{key}"
        if not prefix and key in ("and", "or"):
            found += [hit for i, item in enumerate(value) for hit in _open_values(item, "", f"{here}.{i}")]
        elif full in CATALOGUE["keys"]:
            found += _open(CATALOGUE["keys"][full], value, here)
        else:
            found += _open_values(value, f"{full}.", here)
    return found


def path_origin(path: str, context: list[Leaf]) -> bool:
    """Whether a raw record path's source is not named by its context, or does not have its first name."""
    allowed = [set(node["equals"]) for key, _, node, _ in context if key == "origin" and "equals" in node]
    if not allowed:
        return True
    origins = set.intersection(*allowed)
    records = {origin: record["fields"] for record in RAW_RECORDS for origin in record["origins"]}
    name = first_name(path)
    # No origin left is a filter that never matches, which its own warning says.
    return bool(origins) and name is not None and all(o in records and name not in records[o] for o in origins)


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _same(a: Any, b: Any) -> bool:
    """Byte for byte: the same type and value."""
    return type(a) is type(b) and a == b


def _may_equal(a: Any, b: Any) -> bool:
    """Whether one value of a record could equal both, in either reading of letter case."""
    def fold(v: Any) -> str:
        if isinstance(v, float) and v.is_integer():
            v = int(v)
        return str(v).upper().casefold()

    return fold(a) == fold(b)


def _excluded(value: Any, conditions: list[tuple[str, Any]]) -> bool:
    """Whether no event with this `equals` value passes the other operators."""
    for op, wanted in conditions:
        items = _list(wanted)
        if op == "notEquals" and any(_same(value, item) for item in items):
            return True
        if not isinstance(value, str):
            continue
        if op == "doesNotStartWith" and value.startswith(tuple(items)):
            return True
        if op == "doesNotEndWith" and value.endswith(tuple(items)):
            return True
        if op == "doesNotContain" and any(item in value for item in items):
            return True
        if op not in ("startsWith", "endsWith", "contains", "containsAll") or not all(s.isascii() for s in [value, *items]):
            continue
        low, parts = value.lower(), [item.lower() for item in items]
        passes = {
            "startsWith": low.startswith(tuple(parts)),
            "endsWith": low.endswith(tuple(parts)),
            "contains": any(part in low for part in parts),
            "containsAll": all(part in low for part in parts),
        }[op]
        if not passes:
            return True
    return False


def _instant(value: str) -> Fraction:
    """Seconds of an RFC 3339 time, by Howard Hinnant's days-from-civil, so that year 0 is read."""
    m = RFC3339.fullmatch(value)
    assert m
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    year -= month <= 2
    days = year * 365 + year // 4 - year // 100 + year // 400 + (153 * ((month + 9) % 12) + 2) // 5 + day
    offset = 0 if m.group(9) is None else (int(m.group(9)) * 3600 + int(m.group(10)) * 60) * (1 if m.group(8)[0] == "+" else -1)
    return days * 86400 + hour * 3600 + minute * 60 + second - offset + Fraction("0" + (m.group(7) or ""))


def _network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _inside(inner: str, outer: str) -> bool:
    a, b = _network(inner), _network(outer)
    return a is not None and b is not None and a.version == b.version and a.subnet_of(b)  # type: ignore[arg-type]


def _disjoint(one: list[str], two: list[str]) -> bool:
    """Whether no address is in both lists. A range that does not parse may hold anything."""
    a, b = [_network(t) for t in one], [_network(t) for t in two]
    if None in a or None in b:
        return False
    # An IPv4-mapped IPv6 range may be read as its IPv4 addresses.
    if any(n.version == 6 and n.overlaps(ipaddress.ip_network("::ffff:0:0/96")) for n in a + b):  # type: ignore[union-attr, arg-type]
        return False
    return not any(x.version == y.version and x.overlaps(y) for x in a for y in b)  # type: ignore[union-attr, arg-type]


def _single_valued(key: str, kind: str) -> bool:
    """Whether a leaf's field holds one value."""
    if key == "actor.IPCIDR":  # the only range that does
        return True
    if kind not in SINGLE or key.lower().startswith("everyip"):
        return False
    parts = key.split(".")
    for i in range(1, len(parts)):  # a part of a kind: only the status details' hold one value
        shape = CATALOGUE["keys"].get(".".join(parts[:i]))
        if isinstance(shape, list) and shape[0] == "object" and shape[1] != "CloudEventStatusDetailsFilter":
            return False
    return True


def never_matches(leaves: list[Leaf]) -> bool:
    """The spec's cases, over one leaf or the leaves of one key that hold together."""
    conditions = [(op, value) for _, _, node, _ in leaves for op, value in node.items()]
    key, kind, node = leaves[0][:3]
    if not _single_valued(key, kind) or (kind == JSON_PATH and read_path(node.get("path", ""))[0] != "plain"):
        return False

    def of(name: str) -> list[list[Any]]:
        return [_list(value) for op, value in conditions if op == name]

    unset = any(value is False for op, value in conditions if op == "isSet")
    if unset and any(
        op in NEVER_ABSENT or (op in NEVER_EMPTY and all(isinstance(item, str) and item for item in _list(value)))
        for op, value in conditions
    ):
        return True
    if kind == JSON_PATH:  # a plain path may still reach a list
        return False
    alive = [[v for v in values if not _excluded(v, conditions)] for values in of("equals")]
    if any(not values for values in alive):
        return True
    if alive and not any(all(any(_may_equal(v, w) for w in other) for other in alive[1:]) for v in alive[0]):
        return True
    for positive, negative, holds in (
        ("startsWith", "doesNotStartWith", str.startswith),
        ("endsWith", "doesNotEndWith", str.endswith),
        ("contains", "doesNotContain", str.__contains__),
    ):
        banned = [item for values in of(negative) for item in values]
        if any(all(any(holds(v, item) for item in banned) for v in values) for values in of(positive)):
            return True
    outside = [item for values in of("isNotInRange") for item in values]
    inside = of("isInRange")
    if any(all(any(_inside(a, b) for b in outside) for a in values) for values in inside):
        return True
    if any(_disjoint(a, b) for i, a in enumerate(inside) for b in inside[i + 1 :]):
        return True
    if any(low[0] > high[0] for low in of("greaterThan") for high in of("lessThan")):
        return True
    return any(_instant(low[0]) > _instant(high[0]) for low in of("after") for high in of("before"))
