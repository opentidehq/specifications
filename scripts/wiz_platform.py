"""Reference compiler for the draft Wiz Defend block (specs/platforms/wiz-1.0.md, RFC 0038), beta.

It turns a rule fixture and a tenant into the GraphQL requests deploy sends, by the spec's rules, so
the goldens under fixtures/platforms/wiz/ cannot drift from the text. Every request has the shape Wiz's
own Terraform provider sends (wizsec/wiz 1.28.19776); none has been sent to a Wiz tenant.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "fixtures" / "platforms" / "wiz"

PATH = "/graphql"
SEVERITY = {"Informational": "INFORMATIONAL", "Low": "LOW", "Medium": "MEDIUM", "High": "HIGH", "Critical": "CRITICAL"}
SEVERITIES = tuple(SEVERITY.values())
KINDS = ("event", "runtime")
CATALOGUE = json.loads((GOLDEN / "catalogue.json").read_text(encoding="utf-8"))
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
    """(code, path) for each constraint of the spec a block breaks, in the order the spec lists them."""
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
            found += _value(ops[op], value, f"{path}.{op}")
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
        "datetime": isinstance(value, str) and is_rfc3339(value),
        "interface {}": isinstance(value, (str, int, float, bool)),
        "json": True,
    }.get(shape, False)
    return [] if ok else bad
