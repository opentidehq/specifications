"""Reference compiler for the draft Wiz Defend block (specs/platforms/wiz-1.0.md, RFC 0038).

It turns a rule fixture and a tenant into the GraphQL requests deploy sends, by the spec's rules, so
the goldens under fixtures/platforms/wiz/ cannot drift from the text. Nothing here has been sent to a
Wiz tenant: every request is **Unverified** until the test plan of RFC 0038 has run.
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
# Wiz `CloudEventOrigin`, as the provider 1.28.19776 ships it (79 values).
ORIGINS = (
    "WIZ_SENSOR", "WIZ_ADMISSION_CONTROLLER", "WIZ_FILE_INTEGRITY_MONITORING", "AWS_GUARD_DUTY",
    "AWS_CLOUDTRAIL", "AZURE_DEFENDER_FOR_CLOUD", "AZURE_ACTIVITY_LOGS", "GCP_SECURITY_COMMAND_CENTER",
    "GCP_AUDIT_LOGS", "WIZ_AGENTLESS_FILE_INTEGRITY_MONITORING", "AZURE_ACTIVE_DIRECTORY", "GOOGLE_WORKSPACE_AUDIT_LOGS",
    "WIN_SENTINEL_ONE", "WIZ_CODE_ANALYZER", "WIN_SALT", "WIN_NONAME",
    "WIN_CROWD_STRIKE", "WIN_TRACEABLE", "WIZ_CLI", "WIZ_IDE_EXTENSION",
    "WIZ_THREAT_DETECTION", "WIZ_KUBERNETES_AUDIT_LOGS_COLLECTOR", "WIZ_CUSTOM_INTEGRATION", "WIN_AKAMAI_GUARDICORE",
    "OKTA_SYSTEM_LOGS", "WIN_SNOWFLAKE", "WIN_FALCO", "OCI_AUDIT_LOGS",
    "WIZ_VCS_FETCHER", "AWS_VPC_FLOW_LOGS", "GITHUB_AUDIT_LOGS", "WIN_FIRE_TAIL",
    "AZURE_STORAGE_ACCOUNT", "AZURE_KEY_VAULT", "AWS_RESOLVER_QUERY_LOGS", "AWS_S3_DATA_EVENTS",
    "GCP_STORAGE_DATA_ACCESS_LOGS", "AWS_CLOUDTRAIL_NETWORK_ACTIVITY", "WIZ_BROWSER_EXTENSION", "WIN_SALT_SECURITY",
    "AWS_EKS_AUDIT_LOGS", "GCP_VPC_FLOW_LOGS", "AZURE_VIRTUAL_NETWORK_FLOW_LOGS", "WORKLOAD_LOGS",
    "WIZ_SENSOR_RUNTIME_EVENTS", "WIZ_AGENTLESS_MALWARE_SCANNING", "AZURE_AKS_AUDIT_LOGS", "WIZ_WORKLOAD_HTTP_LOGS",
    "WIZ_WORKLOAD_SSH_LOGS", "WIZ_ATTACK_SURFACE_SCANNING", "WIZ_WORKLOAD_VIRTUAL_APPLIANCE_LOGS", "GCP_GKE_AUDIT_LOGS",
    "WIZ_WORKLOAD_DATABASE_LOGS", "WIZ_WORKLOAD_DNS_LOGS", "WIZ_WORKLOAD_WINDOWS_LOGS", "WIZ_WORKLOAD_CI_CD_LOGS",
    "WIN_ALMA_SECURITY", "AWS_BEDROCK_INVOCATION", "WIZ_AUDIT_LOGS", "GITLAB_AUDIT_LOGS",
    "GCP_CLOUD_DNS_LOGS", "GCP_VERTEX_AI_REQUEST_RESPONSE_LOGS", "WIZ_SENSOR_TLS_ACTIVITY", "AZURE_DNS_QUERY_LOGS",
    "OCI_VCN_FLOW_LOGS", "ANTHROPIC_CLAUDE_COMPLIANCE_API_LOGS", "GITHUB_PUSH_EVENTS", "SALESFORCE_LOGIN_HISTORY",
    "OFFICE_365_UNIFIED_AUDIT_LOG", "WIZ_SUPPLY_CHAIN_GATEWAY", "SALESFORCE_EVENT_LOG_FILE", "SALESFORCE_SETUP_AUDIT_TRAIL",
    "DATABRICKS_AUDIT_LOGS", "GOOGLE_WORKSPACE_REPORTS_API_AUDIT_LOGS", "GOOGLE_WORKSPACE_ALERT_CENTER_API", "SLACK_AUDIT_LOGS",
    "WIZ_WORKLOAD_AI_INVOCATION_LOGS", "ATLASSIAN_AUDIT_LOGS", "MICROSOFT_POWER_PLATFORM_AUDIT_LOGS",
)
MARKER = "opentide_uuid"
PAGE = 100
# The stand-in Wiz id of a deployed rule in the update, disable, delete and read goldens.
SAMPLE_ID = "5f2a9c1e-7b3d-4e8a-9c61-0d4b2e7f8a13"

CREATE = """mutation CreateCloudEventRule($input: CreateCloudEventRuleInput!) {
  createCloudEventRule(input: $input) {
    rule {
      id
    }
  }
}"""
UPDATE = """mutation UpdateCloudEventRule($input: UpdateCloudEventRuleInput!) {
  updateCloudEventRule(input: $input) {
    rule {
      id
    }
  }
}"""
DELETE = """mutation DeleteCloudEventRule($input: DeleteCloudEventRuleInput!) {
  deleteCloudEventRule(input: $input) {
    _stub
  }
}"""
LOOKUP = """query CloudEventRulesByMarker($first: Int, $after: String, $filterBy: CloudEventRuleFilters) {
  cloudEventRules(first: $first, after: $after, filterBy: $filterBy) {
    nodes {
      id
      builtin
      tags {
        key
        value
      }
    }
    pageInfo {
      endCursor
      hasNextPage
    }
    totalCount
  }
}"""
READ = """query CloudEventRule($id: ID!) {
  cloudEventRule(id: $id) {
    id
    name
    description
    severity
    enabled
    builtin
    deletedAt
    generateIssues
    generateFindings
    cloudProviders
    targetEventNames
    filters
    tags {
      key
      value
    }
    project {
      id
    }
    params {
      ... on WorkloadRuntimeRuleParams {
        workloadRuntimeRuleEngineParams {
          operatingSystem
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


def tags(rule: dict[str, Any], tenant: dict[str, Any], preview: bool) -> list[dict[str, str]]:
    """The marker first, one tag per ATT&CK technique, the strategy on a preview, then the tenant's and the block's tags.

    A block tag replaces a tenant tag of the same key. Every value is a string.
    """
    out = [{"key": MARKER, "value": rule["metadata"]["uuid"].lower()}]
    out += [{"key": "mitre_attack", "value": technique} for technique in rule.get("techniques") or []]
    if preview:
        out.append({"key": "opentide_strategy", "value": "preview"})
    merged = {**(tenant["setup"].get("tags") or {}), **(block(rule).get("tags") or {})}
    out += [{"key": key, "value": str(value)} for key, value in merged.items()]
    return out


def body(rule: dict[str, Any], tenant: dict[str, Any], preview: bool = False) -> dict[str, Any]:
    """Every field deploy owns, in the create input's names (the update renames `origin` to `origins`)."""
    b = block(rule)
    out: dict[str, Any] = {
        "name": b.get("name") or rule["name"],
        "description": rule["description"].strip(),
        "severity": severity(rule),
        "enabled": True,
        "generateIssues": False if preview else b.get("issues", True),
        "generateFindings": b.get("findings", True),
        "cloudProviders": list(b["cloud_providers"]),
        "tags": tags(rule, tenant, preview),
    }
    if b.get("kind", "event") == "event":
        out["targetEventNames"] = list(b["events"])
        if b.get("origins"):
            out["origin"] = list(b["origins"])
        if b.get("filters") is not None:
            out["filters"] = b["filters"]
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
    payload = body(rule, tenant, preview)
    project = tenant["setup"].get("project_id")
    if project:
        payload["projectId"] = project
    return request("CreateCloudEventRule", CREATE, {"input": payload})


def update(rule: dict[str, Any], tenant: dict[str, Any], rule_id: str = SAMPLE_ID) -> dict[str, Any]:
    patch = body(rule, tenant)
    if "origin" in patch:
        patch["origins"] = patch.pop("origin")
    return request("UpdateCloudEventRule", UPDATE, {"input": {"id": rule_id, "patch": patch}})


def disable(rule_id: str = SAMPLE_ID) -> dict[str, Any]:
    return request("UpdateCloudEventRule", UPDATE, {"input": {"id": rule_id, "patch": {"enabled": False}}})


def delete(rule_id: str = SAMPLE_ID) -> dict[str, Any]:
    return request("DeleteCloudEventRule", DELETE, {"input": {"id": rule_id}})


def lookup(rule: dict[str, Any], after: str | None = None) -> dict[str, Any]:
    marker = {"key": MARKER, "value": rule["metadata"]["uuid"].lower()}
    return request("CloudEventRulesByMarker", LOOKUP, {"first": PAGE, "after": after, "filterBy": {"tags": {"equals": [marker]}}})


def read(rule_id: str = SAMPLE_ID) -> dict[str, Any]:
    return request("CloudEventRule", READ, {"id": rule_id})


def goldens(rules: dict[str, dict[str, Any]], tenant: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Golden file name -> request, for the rule fixtures by file name."""
    event, runtime, minimal = rules["rule-wiz-event-1.0.yaml"], rules["rule-wiz-runtime-1.0.yaml"], rules["rule-wiz-minimal-1.0.yaml"]
    return {
        "rule-wiz-event-1.0.create.api.json": create(event, tenant),
        "rule-wiz-event-1.0.preview.api.json": create(event, tenant, preview=True),
        "rule-wiz-event-1.0.update.api.json": update(event, tenant),
        "rule-wiz-event-1.0.disable.api.json": disable(),
        "rule-wiz-event-1.0.delete.api.json": delete(),
        "rule-wiz-event-1.0.lookup.api.json": lookup(event),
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
    if not b.get("cloud_providers"):
        found.append(("wiz_cloud_providers", f"{base}.cloud_providers"))
    if kind == "event":
        if "runtime" in b:
            found.append(("wiz_kind_field", f"{base}.runtime"))
        if not b.get("events"):
            found.append(("wiz_events", f"{base}.events"))
        found += [("wiz_origin", f"{base}.origins.{i}") for i, origin in enumerate(b.get("origins") or []) if origin not in ORIGINS]
        if b.get("filters") is not None:
            found += [(code, f"{base}.filters{path}") for code, path in filter_problems(b["filters"])]
    else:
        for key in ("events", "origins", "filters"):
            if key in b:
                found.append(("wiz_kind_field", f"{base}.{key}"))
        runtime = b.get("runtime") or {}
        if not any(runtime.get(key) for key in RUNTIME_EVENTS):
            found.append(("wiz_runtime_event", f"{base}.runtime"))
    for key, value in (b.get("tags") or {}).items():
        if key.lower() in (MARKER, "mitre_attack", "opentide_strategy"):
            found.append(("wiz_tag_reserved", f"{base}.tags.{key}"))
        elif not isinstance(value, (str, int, float, bool)):
            found.append(("wiz_tag", f"{base}.tags.{key}"))
    return found


# The filter operators and their value shapes (specs/platforms/wiz-1.0.md#filters). The catalogue of
# keys is generated from the Wiz Terraform provider; this reference knows only the connectives and
# the operator names, which is enough for the fixtures.
LIST_OPERATORS = {
    "equals", "notEquals", "startsWith", "doesNotStartWith", "endsWith", "doesNotEndWith",
    "contains", "doesNotContain", "containsAll", "matchesRegex", "isInRange", "isNotInRange",
}
SCALAR_OPERATORS = {"isSet", "before", "after", "inLast", "beforeLast", "greaterThan", "lessThan", "path"}
OPERATORS = LIST_OPERATORS | SCALAR_OPERATORS


def filter_problems(node: Any, path: str = "") -> list[tuple[str, str]]:
    if not isinstance(node, dict) or not node:
        return [("wiz_filter", path or ".")]
    found: list[tuple[str, str]] = []
    # A leaf (operators and their values) holds no object: a group of keys holds only objects.
    leaf = any(key in OPERATORS for key in node) or not any(isinstance(value, dict) for key, value in node.items() if key not in ("and", "or"))
    for key, value in node.items():
        here = f"{path}.{key}"
        if key in ("and", "or"):
            if not isinstance(value, list) or not value:
                found.append(("wiz_filter", here))
            else:
                for index, item in enumerate(value):
                    found += filter_problems(item, f"{here}.{index}")
        elif leaf:
            if key not in OPERATORS:
                found.append(("wiz_filter_operator", here))
            elif key == "equals" and isinstance(value, bool):
                continue
            elif key in LIST_OPERATORS and (not isinstance(value, list) or not value):
                found.append(("wiz_filter_value", here))
        elif re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", key):
            found += filter_problems(value, here)
        else:
            found.append(("wiz_filter_key", here))
    return found
