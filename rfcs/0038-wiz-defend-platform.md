# RFC 0038: Wiz Defend threat detection rules

- **RFC:** 0038
- **Title:** Wiz Defend threat detection rules: cloud event filters and runtime sensor rules
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** accepted
- **Accepted:** 2026-12-25, as a beta, by the maintainer
- **Created:** 2026-12-24 (researched 2026-12-19 and 2026-12-20; number reserved 2026-12-19). Stress-tested and rewritten as a beta 2026-12-25
- **Extends:** question 1, adds `specs/platforms/wiz-1.0.md`
- **Issue:** [opentidehq/specifications#396](https://github.com/opentidehq/specifications/issues/396)
- **Related:** [RFC 0041](0041-pull-request-staging.md) (pull-request staging, which this platform meets from its first version), [RFC 0022](0022-datadog-cloud-siem-platform.md) (a state-backed platform whose vendor assigns the id), [RFC 0025](0025-exclusions-on-every-platform.md) (exclusions), [RFC 0045](0045-detection-mir.md) (the MIR, whose verification rules this platform adopts), [RFC 0048](0048-linting.md) (linting), [RFC 0040](0040-query-contracts.md) (query contracts), [RFC 0037](0037-rapid7-siem-leql.md) (the other platform built from public sources as a beta)
- **Implementation:** opentide 1.7.0, as a **beta**, built without a tenant

<Callout type="warn">
**Nothing here has touched a Wiz tenant, and the design does not wait for one.** Wiz publishes its API reference (docs.wiz.io) only to customers. Every vendor fact comes from Wiz's public Terraform provider, `wizsec/wiz` 1.28.19776, read down to the code that fills each request. The platform ships as a beta that sends only what that provider sends, and resolves every open point so that a wrong guess fails loudly ([Not verified on a tenant](../specs/platforms/wiz-1.0.md#not-verified-on-a-tenant)). Its decisions are proved in Verus ([section 9](#9-verification)).
</Callout>

## Summary

Add the fifteenth detection platform, `wiz` (display name **Wiz Defend**, schema `platform::wiz::1.0`), as a beta. Wiz Defend is Wiz's cloud detection and response product, built from Gem Security, which Wiz acquired in April 2024. Its custom detections are **threat detection rules**, called *cloud event rules* in Wiz's API, and this block is one of them, of two kinds:

- **`event`**: a rule over Wiz's normalised cloud events from CloudTrail, Azure activity logs, GCP audit logs, Kubernetes audit logs, Okta, GitHub and the 70 other origins Wiz ingests. It names the event names it targets, and a **filter tree** in Wiz's own filter language, verbatim, checked offline against a typed catalogue generated from Wiz's provider.
- **`runtime`**: a rule for the Wiz Runtime Sensor on a workload: conditions on the acting process or container, and on the process start, DNS, outbound connection and listening port events.

Deploy writes through Wiz's GraphQL API (`createCloudEventRule`, `updateCloudEventRule`, `deleteCloudEventRule`) with the provider's own documents and input shapes, and reads back with `cloudEventRule(id)`. Wiz assigns the rule id, which deployment state keeps; the last line of the description, `opentide: <uuid>`, is the marker that pull-request staging finds a rule by in a full listing. Correlation rules, file integrity monitoring, built-in rule tuning, tags and Rego matchers are left out of 1.0. The change is additive: no existing block, file or command changes.

## Motivation

Wiz is the largest cloud security platform, and since March 2026 part of Google, which keeps the brand. Its detections run where its customers' cloud logs already are, so teams that use Wiz Defend write their cloud detections there and not in their SIEM. Today those rules are clicked together in Wiz's console or kept in Terraform, with no review, no tests, no ATT&CK coverage and no staging. opentide covers fourteen SIEM and EDR platforms and none of the cloud detection products.

Four choices shape the block:

| Choice | Decision | Why |
|--------|----------|-----|
| What a rule is written in | Wiz's filter tree, verbatim | It is a closed language: its keys, operators and enum values are a published input type, so opentide can check every rule fully offline. A rule copied from Wiz's console deploys unchanged. |
| What deploy sends | only the shapes Wiz's provider sends | The provider is Wiz's own client, used by customers every day. A field it declares and never fills (`tags`, `origin`, `releaseStage`) is a field nobody has shown Wiz accepts as opentide would use it. |
| Rego (`opaMatcher`) | refused in 1.0 (`wiz_matcher_unsupported`) | A rule is either a filter tree or one Rego matcher, never both (the provider: `filters` "Cannot be used simultaneously with `opa_matcher`", and the reverse). Wiz has not published the input document a matcher reads or the rule it must define; the one public example is a third-party lab file (see [the evidence on Rego](#the-evidence-on-rego)). |
| Identity | Wiz's id in deployment state, the marker as the description's last line | Wiz assigns the id. The provider never sends tags, so the marker lives in a field it does send, and the match is made in opentide over a full listing. |

## Research

Sources, all read on 2026-12-25 unless dated otherwise:

- `[provider]` Wiz's Terraform provider `wizsec/wiz`, from Wiz's own registry `tf.app.wiz.io` (136 versions; 1.28.19776 is the newest on 2026-12-19, 2026-12-24 and 2026-12-25). Its binary holds the GraphQL documents it sends, its resource documentation, its generated input types (read from the Go runtime's type information), and the functions that fill each input (read from the Go line table and their machine code).
- `[provider docs]` the `wiz_threat_detection_rule` resource (since 1.4.590) and `wiz_threat_detection_rules` data source documentation embedded in the binary.
- `[public]` Wiz's announcements of Wiz Defend (2 December 2024), the Gem acquisition, Google's acquisition of Wiz (closed March 2026); the Wiz Defend integration of Palo Alto's Cortex XSOAR content (`demisto/content`, Packs/Wiz), which reads detections and never writes rules.
- Not reachable: docs.wiz.io (customer login), app.wiz.io (refused from the research sandbox). A third-party project guesses a `verifyCloudEventRule` mutation; the provider has none.

### Transport and authentication

| Item | Value | Source |
|------|-------|--------|
| Endpoint | `POST https://api.<data_center>.app.wiz.io/graphql`; Wiz for Government `app.wiz.us` | provider |
| Authentication | OAuth 2.0 client credentials, `POST https://auth.app.wiz.io/oauth/token`, `audience=wiz-api`, bearer token | provider (`WIZ_CLIENT_ID`, `WIZ_CLIENT_SECRET`, `CUSTOM_WIZ_AUTH_URL`) |
| Least privilege | `read:cloud_event_rules`, `create:`, `update:`, `delete:cloud_event_rules` (or `write:`) | provider docs |
| Error shape | GraphQL `errors[]` with `extensions.code`; HTTP status for transport | GraphQL convention |
| Rate limits | not published | none |

### What the provider sends

The provider's `createCloudEventRule`, `updateCloudEventRule` and `deleteCloudEventRule` documents are the ones deploy sends. Its create and update builders fill these fields, and no others:

| Input | Fields the provider fills | Declared but never filled |
|-------|---------------------------|---------------------------|
| `CreateCloudEventRuleInput` | `name`, `description`, `severity`, `enabled`, `generateFindings`, `generateIssues`, `securitySubCategories`, `projectId`, `cloudProviders` (always, even empty), `cloudEventRuleParams` (`cloudProviders`, `targetEventNames`, `opaMatcher`, `filters`), `workloadRuntimeRuleParams.workloadRuntimeRuleEngineParamsInput`, `fileIntegrityMonitoringRuleParams` | `tags`, `origin`, `releaseStage`, `sensorForensicsCollectionPolicyId`, `correlationRuleParams`, and the top-level `filters` and `targetEventNames` |
| `UpdateCloudEventRulePatch` | the same, `securitySubCategory` for the categories; a built-in rule gets only `severity` | `tags`, `origins`, `releaseStage`, `generateIssuesIsDynamic` |

Every field of the patch is a pointer with `omitempty`, so a patch cannot say "clear this field": an omitted field stays as it was. The read document selects `deletedAt` and `builtin`; the list document (`CloudEventRulesTable`) selects `description` and `builtin` but not `tags`, and never asks for `totalCount`.

### Enums

`CloudEventRuleSeverity` (`INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`); `CloudProvider` (50); `CloudEventOrigin` (79); `WorkloadRuntimeRuleOperatingSystem` (`LINUX`, `WINDOWS`); the runtime string operators (`EQUALS`, `NOT_EQUALS`, `CONTAINS`, `STARTS_WITH`, `ENDS_WITH`, `REGEXP`, `NOT_REGEXP`), integer operators (`EQUALS`, `NOT_EQUALS`, `LESS_THAN`, `LESS_THAN_EQUALS`, `GREATER_THAN`, `GREATER_THAN_EQUALS`), IP operators (`EQUALS`, `NOT_EQUALS`) and actor types (`CONTAINER`, `HOST`); `CloudEventRuleReleaseStage` (`RELEASED`, `EXPERIMENTAL`), which may be Wiz's own preview but which the provider never sends.

### The five vocabularies a rule meets

| Vocabulary | What it is | In 1.0 |
|------------|------------|--------|
| The normalised cloud event | 68 top-level fields; actor 28, resource 41, network connection 21 | read through the filter keys |
| The filter language (`CloudEventFilters`) | 120 top-level keys, 373 in all, 66 filter kinds, 36 enums | the block's `filters`, checked key, operator, shape and enum value |
| The Rego input of a matcher | a separate document Wiz has not published | refused |
| The raw provider record (`rawAuditLogRecord`) | each origin's own schema (CloudTrail, Azure, GCP, Kubernetes, Okta, GitHub) | reached through `rawAuditLogRecordPath`; since platform-wiz 1.3 a path's syntax and its first name are checked, the rest of it with the samples (opentide#5232) |
| The sensor's runtime events | 11 event types | 4 reachable by a custom rule: exec, DNS, connect, listen |

## Stress test

The draft of 2026-12-24 was checked against everything public, and every point it was unsure of was built as a small prototype ([sources](#prototypes)). What changed:

| Draft said | Found | Now |
|------------|-------|-----|
| filters and event names at the top level of a create; origins in `origin` | the provider never fills them; it nests filters and event names in `cloudEventRuleParams` and never sends origins | `cloudEventRuleParams`; the origins are the filter key `origin` |
| the marker is the tag `opentide_uuid`, found by `filterBy.tags.equals` and counted against `totalCount` | the provider never sends tags, never filters the list by them and never asks for `totalCount` | the marker is the description's last line, matched in opentide over one full listing per run |
| tags carry ATT&CK, the strategy and the tenant's tags | same | no tags in 1.0 |
| an exclusion `cidr` becomes `isNotInRange` | an IP range filter has no `isSet`, so on an event with no address the negation's answer is Wiz's choice | a guard `actor.IP.isSet: false` keeps those events whatever Wiz answers; only `actor.IP`, which holds one address |
| filter keys checked by name, operators by a list | the old check missed 18.5% of mistakes | a typed check of key, operator, shape and enum value |
| the runtime operating systems are unknown | the provider ships the enum | `LINUX`, `WINDOWS` |
| an omitted patch field: unknown | every patch field is `omitempty` | every owned field is sent; clearing `filters` is refused (`wiz_field_not_clearable`) |

### Prototypes

| Prototype | Result |
|-----------|--------|
| The typed filter check, mirroring the provider's Go types | 3,000 random valid trees accepted; 25,496 trees with one mistake each (wrong casing, wrong shape, a string for a boolean, an unknown enum value, an empty group): every one caught. The draft's check caught 20,782 (81.5%) |
| The same check in the spec's reference, from the catalogue | the same 25,496 caught but 29, all values of the one enum left open; it refused 2 valid trees, whose values came from a misread enum (below) |
| The enum reader | 4 of 36 enums misread by a heuristic decoder (`WIZ_LENSOR` for `WIZ_SENSOR`, `AzgreDevOps`, `KUBERNETEKS`, a stray `Kubernetes`), found by comparing with the lists the provider ships. Hence the census the spec requires, and open enums |
| The staging decision | 200,000 random listings (built-in rules, deleted rules, case variants, near-miss uuids, repeated ids, pages that do not end, failed pages): `decide` agreed with an independent statement of the rule in all 200,000 |
| The exclusion negation | 144 cases (rule × entries × event × Wiz's answer on an absent field): the guarded form wrong in 0, the draft's in 8, each an event with no address dropped |
| Verus | 36 verified, 0 errors: the marker, the staging decision, the exclusion compile and the typed filter check. 17 planted mistakes, each refused by a proof |

## Detailed design

The normative text is [wiz-1.0](../specs/platforms/wiz-1.0.md). This section restates it with examples and reasons; where they differ, the spec wins.

### 1. Affected specs

| Path | Change |
|------|--------|
| `specs/platforms/wiz-1.0.md` | New, 1.0 |
| `specs/platforms/index.md` | With the build (the spec update that ships it, as for Rapid7): the fifteenth platform, beta, its row in the capability matrix |
| `specs/objects/rule-1.0.md`, `rule-1.1.md` | With the build: `configurations.wiz` (and so `rule.detection.wiz` in `rule::2.0`). Additive, schema ids unchanged |
| `specs/deployment-state.md`, its shard and inflight schemas | With the build: `platforms.wiz.<tenant>`, a Wiz id (a lower-case UUID), the marker and listing. Schema ids unchanged |
| `specs/exclusions.md` | With the build: the `wiz` row of the modes, inline, `cidr` on `actor.IP` only |
| `specs/validation.md`, `specs/drift.md` | With the build: `--live` `supported: false`, the advisory `wiz_filter_value_open`; the read-back |
| Vocabularies | None change |

### 2. Complete block

Every key of an event block, shared keys included. It equals the `configurations` of [rule-wiz-event-1.0.yaml](../fixtures/platforms/wiz/rule-wiz-event-1.0.yaml) (a test). `runtime` belongs to the other kind and is shown in the [runtime block](#runtime-block).

```yaml
configurations:
  wiz:
    schema: platform::wiz::1.0
    enabled: true
    name: AWS console sign-in without MFA from an unexpected country
    status: PRODUCTION
    tenants: [wiz-eu]
    flags: []
    contributors: [Detection Engineering]
    kind: event
    severity: HIGH
    cloud_providers: [AWS]
    events: [ConsoleLogin]
    filters:
      origin:
        equals: [AWS_CLOUDTRAIL]
      actor:
        MFA:
          equals: false
        IPMetaCountryCode:
          notEquals: [FR, DE, NL]
      rawAuditLogRecordPath:
        path: $.responseElements.ConsoleLogin
        equals: [Success]
    issues: true
    findings: true
```

### 3. Minimal block

The smallest block that deploys, [rule-wiz-minimal-1.0.yaml](../fixtures/platforms/wiz/rule-wiz-minimal-1.0.yaml):

```yaml
configurations:
  wiz:
    schema: platform::wiz::1.0
    status: PRODUCTION
    cloud_providers: [AWS]
    events: [StopLogging]
```

It sends an event rule on every `StopLogging` call from any origin, with the severity of `response.alert_severity` (`Medium` → `MEDIUM`), issues and findings on, and the rule's name and description with the marker line.

#### Runtime block

[rule-wiz-runtime-1.0.yaml](../fixtures/platforms/wiz/rule-wiz-runtime-1.0.yaml): a reverse shell through bash's `/dev/tcp` in a production namespace.

```yaml
configurations:
  wiz:
    schema: platform::wiz::1.0
    status: PRODUCTION
    kind: runtime
    cloud_providers: [AWS]
    runtime:
      os: LINUX
      actor:
        - kubernetes_namespaces:
            - {operator: STARTS_WITH, value: prod-}
      exec:
        - process_command_lines:
            - {operator: CONTAINS, value: /dev/tcp/}
```

### 4. Block fields

| Key | Type | Required | Default | Allowed values | Wiz property | Notes |
|-----|------|----------|---------|----------------|--------------|-------|
| `schema` | string | no | `platform::wiz::1.0` | `platform::wiz::1.0` | none | Shared |
| `enabled` | boolean | no | `true` | | none | Shared |
| `name` | string | no | the rule's `name` | | `name` | |
| `status` | string | yes | | a status of `deployment.toml` | none | Shared |
| `tenants`, `flags`, `contributors` | lists of strings | no | | | none | Shared |
| `kind` | string | no | `event` | `event`, `runtime` | the input group | |
| `severity` | string | no | from `response.alert_severity` | the five | `severity` | |
| `cloud_providers` | list of strings | yes | | `CloudProvider` (50) | `cloudProviders` | Wiz requires it |
| `events` | list of strings | `event`: yes | | event names | `cloudEventRuleParams.targetEventNames` | |
| `filters` | object | no | none | the filter language | `cloudEventRuleParams.filters` | Verbatim; the origins are its key `origin` |
| `runtime` | object | `runtime`: yes | | below | `workloadRuntimeRuleParams` | |
| `issues` | boolean | no | `true` | | `generateIssues` | `false` under `PREVIEW` |
| `findings` | boolean | no | `true` | | `generateFindings` | |

| `runtime` key | Wiz input | Each item |
|---------------|-----------|-----------|
| `os` | `operatingSystem` | `LINUX`, `WINDOWS` |
| `actor` | `actorConditions.conditions` | `type`, `process_command_lines`, `process_image_names`, `process_image_paths`, `container_names`, `kubernetes_namespaces`, `kubernetes_pod_names`, each a list of `{operator, value}` |
| `exec` | `eventConditions.execEventConditions` | `process_command_lines`, `process_image_names`, `process_image_paths` |
| `dns` | `eventConditions.dnsConditions` | `dns` |
| `connect` | `eventConditions.ipConnectConditions` | `outbound_ip` (`operator`, `ip`, `cidr_mask`), `outbound_port` |
| `listen` | `eventConditions.listenEventConditions` | `listening_port` |

Why `filters` keeps Wiz's names and `runtime` does not: `filters` is Wiz's language, with 373 keys whose casing is irregular (`MFA`, `IPMetaCountryCode`, `IPCIDR`). Renaming them would make every rule copied from Wiz fail and would need a second catalogue. `runtime` is a small fixed structure the block owns, so it follows opentide's snake_case.

### 5. Validation

Each invalid fixture's first line names its code and path; `scripts/wiz_platform.py` reports exactly that code at that path (a test).

| Code | Source | Trigger | Message gist | Failing example | Fixture |
|------|--------|---------|--------------|-----------------|---------|
| `wiz_kind` | opentide | `kind` outside the two | "not a kind of platform::wiz::1.0" | `kind: correlation` | [wiz-kind.yaml](../fixtures/platforms/wiz/invalid/wiz-kind.yaml) |
| `wiz_severity` | Wiz enum | a severity outside the five | "not a Wiz severity" | `severity: SEVERE` | [wiz-severity.yaml](../fixtures/platforms/wiz/invalid/wiz-severity.yaml) |
| `wiz_cloud_providers` | Wiz (required input, enum) | missing, empty, or outside `CloudProvider` | "Wiz requires a cloud provider" | `cloud_providers: []` | [wiz-cloud-providers.yaml](../fixtures/platforms/wiz/invalid/wiz-cloud-providers.yaml) |
| `wiz_events` | opentide | an event rule with no event name | "an event rule names the events it targets" | `events: []` | [wiz-events.yaml](../fixtures/platforms/wiz/invalid/wiz-events.yaml) |
| `wiz_kind_field` | opentide | a key of the other kind | "events belongs to kind: event" | `events` on a runtime rule | [wiz-kind-field.yaml](../fixtures/platforms/wiz/invalid/wiz-kind-field.yaml) |
| `wiz_runtime_event` | opentide | a runtime rule with no event condition | "a runtime rule needs exec, dns, connect or listen" | only `actor` | [wiz-runtime-event.yaml](../fixtures/platforms/wiz/invalid/wiz-runtime-event.yaml) |
| `wiz_filter` | Wiz input type | an empty group, leaf, `and` or `or` | "an empty filter matches everything" | `or: []` | [wiz-filter.yaml](../fixtures/platforms/wiz/invalid/wiz-filter.yaml) |
| `wiz_filter_key` | catalogue | a key Wiz does not have at that place | "not a filter key of actor" | `actor.ip-address` | [wiz-filter-key.yaml](../fixtures/platforms/wiz/invalid/wiz-filter-key.yaml) |
| `wiz_filter_operator` | catalogue | an operator the kind does not take | "MFA is a boolean filter: equals, notEquals, isSet" | `MFA: {is: false}` | [wiz-filter-operator.yaml](../fixtures/platforms/wiz/invalid/wiz-filter-operator.yaml) |
| `wiz_filter_value` | catalogue | a value of the wrong shape, or outside a closed enum | "notEquals takes a list"; "not a Wiz origin; did you mean AWS_CLOUDTRAIL" | `notEquals: FR`; `origin: {equals: [AWS_CLOUD_TRAIL]}` | [wiz-filter-value.yaml](../fixtures/platforms/wiz/invalid/wiz-filter-value.yaml), [wiz-filter-enum.yaml](../fixtures/platforms/wiz/invalid/wiz-filter-enum.yaml) |
| `wiz_filter_path` | opentide | a raw record path no JSONPath dialect takes | "not a path any JSONPath dialect takes" | `path: $.responseElements[` | [wiz-filter-path.yaml](../fixtures/platforms/wiz/invalid/wiz-filter-path.yaml) |
| `wiz_filter_regex` | opentide | a regular expression no common dialect takes | "not a regular expression any common dialect takes" | `matchesRegex: ['admin(']` | [wiz-filter-regex.yaml](../fixtures/platforms/wiz/invalid/wiz-filter-regex.yaml) |
| `wiz_matcher_unsupported` | opentide | a `matcher` (Rego) | "Rego matchers wait for Wiz's contract (RFC 0038)" | `matcher: package wiz …` | [wiz-matcher.yaml](../fixtures/platforms/wiz/invalid/wiz-matcher.yaml) |
| `wiz_filter_value_open` (warning) | catalogue | a value of an enum the generator leaves open | "this enum's values are not known offline" | `unit: …` | |
| `wiz_rule_adopted` (deploy, log) | opentide | the listing found one rule | "adopted" | | |
| `wiz_rule_duplicated`, `wiz_rule_lookup_failed` (deploy) | opentide | the listing found several, or could not be trusted | | | |
| `wiz_field_not_clearable` (deploy) | opentide | a bound rule's block lost `filters`, which a patch cannot clear | "delete the rule in Wiz or keep a filter" | | |
| `wiz_rule_recreated`, `wiz_create_unconfirmed`, `wiz_request_failed`, `wiz_tenant_unauthorized`, `wiz_rule_builtin` (deploy) | opentide | the [lifecycle](#8-deploy-lifecycle) answers | | | |
| `unknown_field`, `missing_field`, `external_id_in_rule` | generic | an unknown root key (`origins`, `tags`), a missing `status`, a legacy id | | `rule_id: …` | |

### 6. Requests and derived fields

| YAML | Wiz input |
|------|-----------|
| `name`, `severity` | `name`, `severity` |
| the rule's `description` | `description`, then a blank line and `opentide: <uuid>` |
| `cloud_providers` | `cloudProviders`, and again in `cloudEventRuleParams` for an event rule |
| `events` | `cloudEventRuleParams.targetEventNames` |
| `filters` | `cloudEventRuleParams.filters`, unchanged |
| `runtime` | `workloadRuntimeRuleParams.workloadRuntimeRuleEngineParamsInput` |
| `issues`, `findings` | `generateIssues`, `generateFindings` |
| the tenant's `project_id` | `projectId`, on create only |

The create the complete block sends ([golden](../fixtures/platforms/wiz/rule-wiz-event-1.0.create.api.json)), as `opentide deploy --dry-run --json` would print it:

```json
{
  "method": "POST",
  "path": "/graphql",
  "body": {
    "operationName": "createCloudEventRule",
    "query": "mutation createCloudEventRule($input: CreateCloudEventRuleInput!) {\n  createCloudEventRule(input: $input) {\n    rule {\n      id\n    }\n  }\n}",
    "variables": {
      "input": {
        "name": "AWS console sign-in without MFA from an unexpected country",
        "description": "A successful AWS console sign-in without multi-factor authentication, from\nan address outside the countries the organisation works from.\n\nopentide: 00000000-0000-4000-8003-000000000380",
        "severity": "HIGH",
        "enabled": true,
        "generateIssues": true,
        "generateFindings": true,
        "cloudProviders": [
          "AWS"
        ],
        "cloudEventRuleParams": {
          "cloudProviders": [
            "AWS"
          ],
          "targetEventNames": [
            "ConsoleLogin"
          ],
          "filters": {
            "origin": {
              "equals": [
                "AWS_CLOUDTRAIL"
              ]
            },
            "actor": {
              "MFA": {
                "equals": false
              },
              "IPMetaCountryCode": {
                "notEquals": [
                  "FR",
                  "DE",
                  "NL"
                ]
              }
            },
            "rawAuditLogRecordPath": {
              "path": "$.responseElements.ConsoleLogin",
              "equals": [
                "Success"
              ]
            }
          }
        },
        "projectId": "8c3b1f9e-2f0a-4c55-9d1e-6b7a4d2e9f10"
      }
    }
  }
}
```

The runtime rule's create ([golden](../fixtures/platforms/wiz/rule-wiz-runtime-1.0.create.api.json)):

```json
{
  "method": "POST",
  "path": "/graphql",
  "body": {
    "operationName": "createCloudEventRule",
    "query": "mutation createCloudEventRule($input: CreateCloudEventRuleInput!) {\n  createCloudEventRule(input: $input) {\n    rule {\n      id\n    }\n  }\n}",
    "variables": {
      "input": {
        "name": "Reverse shell through bash's /dev/tcp on a Linux workload",
        "description": "A process on a Linux workload starts with a command line that opens a TCP\nconnection through bash's /dev/tcp device, the usual one-line reverse shell.\n\nopentide: 00000000-0000-4000-8003-000000000382",
        "severity": "CRITICAL",
        "enabled": true,
        "generateIssues": true,
        "generateFindings": true,
        "cloudProviders": [
          "AWS"
        ],
        "workloadRuntimeRuleParams": {
          "workloadRuntimeRuleEngineParamsInput": {
            "operatingSystem": "LINUX",
            "actorConditions": {
              "conditions": [
                {
                  "kubernetesNamespaces": [
                    {
                      "operator": "STARTS_WITH",
                      "value": "prod-"
                    }
                  ]
                }
              ]
            },
            "eventConditions": {
              "execEventConditions": [
                {
                  "processCommandLines": [
                    {
                      "operator": "CONTAINS",
                      "value": "/dev/tcp/"
                    }
                  ]
                }
              ]
            }
          }
        },
        "projectId": "8c3b1f9e-2f0a-4c55-9d1e-6b7a4d2e9f10"
      }
    }
  }
}
```

The other calls are goldens beside them: [preview create](../fixtures/platforms/wiz/rule-wiz-event-1.0.preview.api.json), [update](../fixtures/platforms/wiz/rule-wiz-event-1.0.update.api.json) (the create's fields but `projectId`, as `{id, patch}`), [disable](../fixtures/platforms/wiz/rule-wiz-event-1.0.disable.api.json), [delete](../fixtures/platforms/wiz/rule-wiz-event-1.0.delete.api.json), [read](../fixtures/platforms/wiz/rule-wiz-event-1.0.read.api.json) (the provider's document), [listing](../fixtures/platforms/wiz/rule-wiz-event-1.0.lookup.api.json) and the [minimal create](../fixtures/platforms/wiz/rule-wiz-minimal-1.0.create.api.json). A test holds every golden to the fields of the provider's builders.

### 7. Tenant setup

The fixture tenant, [tenant.toml](../fixtures/platforms/wiz/tenant.toml):

```toml
[platform]
enabled = true
name = "Wiz Defend"
description = "Wiz Defend threat detection rules."

[[tenants]]
name = "wiz-eu"
description = "Wiz, EU data centre, staging project"
strategies = ["PREVIEW", "RELEASE"]
[tenants.setup]
data_center = "eu1"
client_id = "$WIZ_CLIENT_ID"
client_secret = "$WIZ_CLIENT_SECRET"
project_id = "8c3b1f9e-2f0a-4c55-9d1e-6b7a4d2e9f10"
```

| `tenants.setup` key | Required | Meaning |
|---------------------|----------|---------|
| `data_center` | yes, unless `api_url` | calls go to `https://api.<data_center>.app.wiz.io/graphql` |
| `api_url` | no | an HTTPS GraphQL URL replacing it (Wiz for Government) |
| `auth_url` | no | the token URL, default `https://auth.app.wiz.io/oauth/token` |
| `client_id`, `client_secret` | yes | `$ENV` references of a Wiz service account |
| `project_id` | no | the project new rules are created in |

Sign-in: one client-credentials token per run and tenant, renewed when it expires. `opentide setup --wiz` writes the tenant; `opentide doctor --live` takes a token and lists one page of rules, which checks the credentials and `read:cloud_event_rules`.

### 8. Deploy lifecycle

The block's `status` maps to a strategy through `deployment.toml`.

| Strategy | No binding | Binding |
|----------|------------|---------|
| `INERT` | nothing | nothing |
| `PREVIEW` | listing; create with `generateIssues: false` | read; on drift, update with the preview body |
| `RELEASE`, `UNIVERSAL` | listing; create; the id is recorded | read; on drift, update; else `rule_unchanged` |
| `DISABLEMENT` | listing; none: `external_id_missing` (warning) | read; disable unless already disabled |
| `DELETION` | listing; none: `external_id_missing` (warning) | read; delete; the binding removed |

| Answer | Outcome |
|--------|---------|
| read: `null`, or `deletedAt` set | treated as no binding: listing, then create (`wiz_rule_recreated`); under `DISABLEMENT` and `DELETION` the binding is removed |
| read: `builtin: true` | `wiz_rule_builtin`, nothing written |
| `errors[]` with `UNAUTHENTICATED` or `FORBIDDEN` | `wiz_tenant_unauthorized`, the tenant stops |
| any other `errors[]` | `wiz_request_failed`, with Wiz's message |
| no answer or `5xx` on a create | `wiz_create_unconfirmed`, settled by a new listing, never resent |
| `429`, `502`, `503`, `504` on a read or listing | the shared retry policy |

```mermaid
sequenceDiagram
  participant D as opentide deploy
  participant W as Wiz GraphQL
  alt rules without a binding
    D->>W: cloudEventRules(first: 100, after), every page
    W-->>D: nodes {id, builtin, deletedAt, description}
    Note over D: decide (V2): adopt, create, duplicate or fail
    D->>W: createCloudEventRule(input)
    W-->>D: rule {id}
    Note over D: record id (shard, or inflight id record in a pull request)
  else binding
    D->>W: cloudEventRule(id)
    W-->>D: rule
    alt owned fields differ (V6)
      D->>W: updateCloudEventRule(id, patch)
    else unchanged
      Note over D: rule_unchanged
    end
  end
```

The plan, the dry run and `--json`: `opentide deploy --dry-run` prints the plan per tenant and compiles each rule, sending nothing; with `--json`, `payloads.wiz[].bodies.<tenant>` holds each request as `{method, path, body}`, the shape of the goldens. `--prune` with `--strategy RELEASE` deletes rules deployment state records and no file holds. Deploy verification ([RFC 0034](0034-deploy-verification.md)) reads each written rule back with `cloudEventRule(id)` and compares the owned fields.

### 9. Verification

The platform has no tenant to catch a mistake, so its decisions are proved instead. The rules are the MIR's ([RFC 0045](0045-detection-mir.md#9-formal-verification)): every executable function of the module that decides is checked by Verus with no `assume`, `admit`, `external_body` or `unsafe`, every function ends without a panic, and code whose proof is not done does not merge. The transport (HTTP, the token, JSON) holds no decision and stays outside.

| # | Function | Guarantee | Trial |
|---|----------|-----------|-------|
| V1 | `has_marker` | true exactly when the description's last line that is not blank, trailing white space removed, is the marker | proved |
| V2 | `decide` | fails unless the pages end and no id repeats; else creates on no candidate, adopts the one, reports several. Never adopts a built-in or deleted rule | proved |
| V3 | `exclude` | keeps an event exactly when the rule keeps it and no entry matches it, whatever Wiz answers on an absent address | proved, with a lemma that the unguarded form is wrong |
| V4 | `check_filter` | accepts a filter exactly when it is valid against the catalogue | proved over an arena of nodes and a catalogue of groups, kinds and enums, with every shape the provider's types use |
| V5 | `body` | every request holds only the fields of [Requests](#6-requests-and-derived-fields), each its derived value | to prove in the build |
| V6 | `drift` | reports a field exactly when the value read back differs from the one sent | to prove in the build |

The trial: 36 functions and lemmas verified with Verus 0.2026.11.29, 0 errors. 17 planted mistakes (a built-in rule taken as a candidate, a page check dropped, a repeated id allowed, `found.len() >= 1` for `== 1`, the guard flipped, an empty group or a missing enum check accepted, a string taken for a number or a boolean, a time not required to parse): each made a proof fail. The sources are kept beside the proposal page and move into the crate with the build.

### 10. Pull-request staging

Wiz assigns the id, so the platform **adopts**, as RFC 0041 requires of every such platform, from its first version.

- **The marker** is the description's last line, `opentide: <lower-case metadata.uuid>`, written on every create and update and compared by drift. A user's own description can't end with it, since deploy always writes its own last.
- **The listing** is one full listing per tenant and run, `cloudEventRules(first: 100, after)` with no filter ([golden](../fixtures/platforms/wiz/rule-wiz-event-1.0.lookup.api.json)), serving every rule of the run with no binding. V2 decides: a listing whose pages do not end, or that names an id twice, fails every rule waiting on it (`wiz_rule_lookup_failed`) and none is created; a built-in or deleted rule, or one bound to another uuid, is not a candidate; one candidate is adopted (`wiz_rule_adopted`), several fail (`wiz_rule_duplicated`).
- **The inflight id record**: a pull-request run records the id it created or adopted in `.opentide/inflight/deployment/<uuid>.json` under `platforms.wiz.<tenant>`, and the holding change under `changes.wiz.<tenant>`. The next run of the same pull request binds the rule from it.
- **`opentide deploy retire-staging`**, when the pull request closes unmerged, deletes each binding no open or merged change holds any more with `deleteCloudEventRule(id)`, after the ownership check and a read that finds the marker on the rule, and removes it from the record.

A staging tenant is a Wiz project: `project_id` on a `PREVIEW` tenant puts every pull-request rule in a staging project, and `generateIssues: false` keeps them from raising issues. A listing costs a page per 100 rules, built-in rules included; it runs once per tenant, not once per rule.

### 11. Query validation

| Check | What it does |
|-------|--------------|
| `opentide validate` | the constraints and the typed filter catalogue, offline; this is Wiz's offline engine in the capability matrix |
| `opentide validate query --live` | `supported: false`. Wiz has a rule test (its schema has `CloudEventRuleJSONTest {match}`), but the provider never runs one |
| `opentide query`, `opentide backtest` | not offered. The filter type is the one Wiz's event search takes, so a later spec update can add both once a tenant confirms `cloudEvents(filterBy:)` |

The language server completes and hovers filter keys, operators and enum values from the catalogue, and reports the codes above as you type; its near-miss hints carry Wiz's irregular casing (`mfa` → `MFA`).

### 12. Fit with the opentide roadmap

| Release | What it brings | How Wiz fits |
|---------|----------------|--------------|
| 1.5.0 (shipped 2026-12-24) | fourteen platforms, PR staging on all of them | the block meets RFC 0041 from its first version |
| 1.6.0 | exclusions ([RFC 0025](0025-exclusions-on-every-platform.md)), the MIR ([RFC 0045](0045-detection-mir.md)) | exclusions inline, `cidr` on `actor.IP`, guarded; a filter tree lowers to the MIR as one `filter` over one source: `and`, `or`, and per-operator tests, with a box for `matchesRegex` (no proved regex kernel) and `rawAuditLogRecordPath` |
| 1.7.0 | linting ([RFC 0048](0048-linting.md)), evasion lints ([RFC 0044](0044-evasion-lints.md)), the beta marking shared with Rapid7 | lints run on the MIR, so Wiz gets them without code of its own; **the proposed release**, as a beta |
| 2.0.0 | query contracts and formal verification ([RFC 0040](0040-query-contracts.md)), environments ([RFC 0039](0039-environments-and-reconciled-releases.md)) | a filter tree is a finite conjunction and disjunction of field tests, the easiest kind of query to prove a contract of; the platform's own decisions are proved from 1.7.0 |

**Beta.** The platform is listed as beta by the shared marking (`opentide info`, one note per `validate` and `deploy` run, "(beta)" in the docs and the platform table, a "Maturity" column in the specs index). The beta ends with a spec update once a tenant has answered [the questions below](#unresolved-questions), with no new RFC.

### 13. Fixtures

| Fixture | Proves |
|---------|--------|
| `fixtures/platforms/wiz/rule-wiz-event-1.0.yaml` | the complete event block; equals section 2 |
| `fixtures/platforms/wiz/rule-wiz-minimal-1.0.yaml` | the minimal block; equals section 3 |
| `fixtures/platforms/wiz/rule-wiz-runtime-1.0.yaml` | a runtime block |
| `fixtures/platforms/wiz/*.api.json` | every call of the lifecycle; each equals what `scripts/wiz_platform.py` derives, and holds only the provider's fields |
| `fixtures/platforms/wiz/invalid/*.yaml` | one per constraint; the first line names the code and path |
| `fixtures/platforms/wiz/catalogue.json` | the typed filter catalogue of provider 1.28.19776 |
| `fixtures/platforms/wiz/tenant.toml` | the tenant the goldens are compiled against |

`scripts/test_platform_wiz.py` holds them together, and tests the reference `has_marker`, `decide` and `exclude` on the cases V1 to V3 speak of.

### 14. Upgrade

Additive: nothing to do. A team that already keeps Wiz rules in Terraform moves a rule by copying its `filters` JSON into the block as YAML (and its origins into `filters.origin`), and deletes the Terraform resource after the first deploy (the Terraform rule carries no marker, so opentide creates its own copy; there is no import in 1.0).

### 15. Implementation plan

| Repository | Work |
|------------|------|
| opentidehq/specifications | this RFC and its spec, the index, rules, deployment-state, exclusions, validation and drift rows in the spec update that ships the build |
| opentidehq/opentide | the registry row, beta; the block model; the catalogue generator (`cargo xtask` from a named provider version, with its census) and the catalogue; the proved module (V1 to V6); the connector (token, GraphQL client, the six calls, the listing, adoption); drift and verification; the language server's completion, hover and diagnostics; the MIR lowering of a filter tree; docs, changelog, golden cases |
| opentidehq/skills | a `wiz` platform skill and `coverage.json` |
| opentidehq/vscode-extension, explorer | the new platform in pins and classification |

By comparison, Datadog (a platform with its own query language) is about 39,000 lines of Rust with its tests. Wiz needs no parser, since its rules are a typed tree, so the estimate is 15,000 to 20,000 lines with the proofs, about two to three weeks of the project's agent threads. It depends on the shared beta marking (opentide#5156).

## Drawbacks

- The vendor's API reference is closed. The design rests on what Wiz's provider sends; Wiz could change an input without notice. Mitigation: the catalogue records its provider version, a nightly job regenerates it and fails on a change, and every request is one the provider itself sends.
- A second copy of Wiz's filter catalogue lives in opentide, about 400 keys, which must follow Wiz's releases.
- No tags in 1.0: ATT&CK mapping stays in opentide and does not reach Wiz.
- One full listing per tenant and run reads every rule the account can see, built-in ones included.
- Without Rego, rules that need iteration over a list inside the raw record, or arithmetic, cannot be written in 1.0.
- No live query, backtest or tenant check in 1.0, so a filter is checked only for shape, names and values, never against data.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| Wait for a tenant before building | none is in sight; every open point fails loudly instead, and the beta marking says so |
| Tags as the marker (the first draft) | the provider never sends or filters by tags; a guess about their matching could create duplicates silently |
| A server-side search for the marker | the provider never searches; a search that misses would create a second copy |
| Rego (`opaMatcher`) as the authoring form, or beside the filters | it replaces the filter tree rather than adding to it, so a Rego rule loses the offline filter check and the inline exclusions; its input document and decision rule are unpublished, and a guess would deploy rules that never match |
| A neutral filter syntax compiled to Wiz's tree | a second language to learn and specify, and rules copied from Wiz would not deploy unchanged |
| Wiz ignore rules for exclusions | separate objects that act on issues, not detections; the exclusions spec rules out modes that create vendor objects |
| Correlation and file integrity rules in 1.0 | `kqlSearch`'s dialect is unknown, and each has its own input; they are spec updates later |

### The evidence on Rego

Searched on 2026-12-25, after the acceptance, because a rule can carry Rego instead of filters. Wiz's own sources come first.

- **Either filters or a matcher.** Wiz's provider (`wizsec/wiz`, every version from 1.10 to 1.28.19776) describes `opa_matcher` as "The OPA rego policy the Threat Detection Rule runs ... If set, must set also `params.target_event_names` and `params.cloud_providers`. Cannot be used simultaneously with `filters`", and `filters` as "Cannot be used simultaneously with `opa_matcher`". The two required fields were read from the code that formats the message and from the schema's required-with list. The provider sends the matcher as `cloudEventRuleParams.opaMatcher` on a create and `patch.opaMatcher` on an update; an empty matcher is left out, so, like `filters`, it cannot be cleared by an update, and a deployed rule cannot change form without being replaced.
- **What Wiz's API says.** The GraphQL schema embedded in provider versions 1.4.590 to 1.8.1154 documents `CloudEventRule` as an "Opa based rule that will run on incoming cloud events and will be tagged on if matched", `opaMatcher` as "OPA policy that this rule runs on incoming cloud events", and `filters` as "Run this rule on events matching these filters". The schema itself does not make the two exclusive; the provider does.
- **No contract from Wiz.** No provider version, no docs page embedded in one, and no public Wiz or Gem Security page names the matcher's package, its rule or its `input`. Wiz's published Rego material (the 2022 Rego guide, custom Rego packages) is about cloud configuration rules, whose contract (`package wiz`, `result`) is another. docs.wiz.io is customer-only, and archived copies could not be reached.
- **One third-party example.** The lab files of the book *Automating Security Detection Engineering* (Packt, 2024) set `opa_matcher = "match { input.RawEventName == '...'; input.RawJson.Service.Archived == false }"` on a GuardDuty event ([source](https://github.com/PacktPublishing/Automating-Security-Detection-Engineering/blob/main/chapter-03/lab-3.3/wiz-threat-rule-example.tf)). It suggests a rule named `match`, no package line, and an `input` with `RawEventName` and `RawJson`, the vendor's record (Google SecOps' Wiz parser also maps a `RawJson` field). It uses single-quoted strings, which Rego does not accept, so it was probably never deployed as written. It is a lead for a tenant to check, not a contract.

A later spec update can add the matcher once a tenant confirms its contract. It would be a rule form of its own, since it takes neither the filter check nor inline exclusions.

## Unresolved questions

None blocks the beta: each has a position that fails loudly when it is wrong ([the spec's table](../specs/platforms/wiz-1.0.md#not-verified-on-a-tenant)). A tenant's answers end the beta.

1. Does Wiz take `cloudProviders` at the top level and in `cloudEventRuleParams` together? Meanwhile: both, as the provider sends them.
2. Does the listing return every rule the account can see, and does it accept `deletedAt`? Meanwhile: both assumed; a listing that fails fails the rule, and a rule created twice is caught as a duplicate by the next run.
3. Do filter string operators ignore case, and what does a range test do on an event with no address? Meanwhile: exclusions only `cidr` on `actor.IP`, guarded.
4. Which operation runs `CloudEventRuleJSONTest`? Meanwhile: no tenant check.
5. Must rule names be unique per tenant or project, and how long may they be? Meanwhile: not checked.
6. Do tags round-trip (create, read, list) as the input type says? Meanwhile: no tags.
7. Does `cloudEvents(filterBy: CloudEventFilters)` search retained events with the same tree, and for how long? Meanwhile: no `opentide query` or backtest.
8. The Rego contract of `opaMatcher`: the package, the rule it defines and its `input` ([the evidence](#the-evidence-on-rego)). Meanwhile: `wiz_matcher_unsupported`.
9. Is `releaseStage: EXPERIMENTAL` Wiz's own preview? Meanwhile: not sent; `PREVIEW` turns issues off.

## Test plan

Before a tenant: the proofs (V1 to V6) and the fixture tests in CI; a census of the generated catalogue against the provider's own lists; a nightly job that regenerates the catalogue from the newest provider and fails on a change.

With a tenant (a trial or partner tenant with Defend is enough), in a project made for it, with a service account holding only the permissions of [tenant setup](#7-tenant-setup):

1. Send the three create goldens (replace `projectId`); record the answers (question 1).
2. Send the listing golden through every page; check that it holds the three and whether `deletedAt` is accepted (question 2).
3. Read each rule back; compare every owned field with what was sent, the marker line included.
4. Send the update golden without `cloudEventRuleParams.filters`; read back (confirms the patch keeps an omitted field).
5. Generate one CloudTrail `ConsoleLogin` for a user whose name differs only in case from a filter value, and one event with no source address against a rule with an `isNotInRange` filter; check which rules fire (question 3).
6. Use the console's rule test with the browser's network panel open; record the operation name and its input (question 4).
7. Create two rules with the same name; a 300-character name (question 5).
8. Create a rule with tags; read and list it (question 6).
9. Run an event search in the console with the network panel open (question 7).
10. Export a built-in rule that uses a Rego matcher, if any is visible (question 8).
11. Disable and delete each rule with the goldens; read back and list after the delete.
12. Run `opentide deploy` from a pull request on the staging project, close it unmerged, and run `opentide deploy retire-staging`.

Every answer becomes a fact in the spec.

## References

- Wiz Terraform provider registry: `https://tf.app.wiz.io/v1/providers/wizsec/wiz/versions`
- Wiz Defend launch (Wiz blog, 2024-12-02); Wiz's acquisition of Gem Security (2024-04); Google's acquisition of Wiz (closed 2026-03)
- Cortex XSOAR Wiz Defend integration: `https://github.com/demisto/content/tree/master/Packs/Wiz`
- Verus: `https://github.com/verus-lang/verus`
- [RFC 0041](0041-pull-request-staging.md), [RFC 0022](0022-datadog-cloud-siem-platform.md), [RFC 0025](0025-exclusions-on-every-platform.md), [RFC 0045](0045-detection-mir.md), [RFC 0048](0048-linting.md), [RFC 0040](0040-query-contracts.md), [RFC 0037](0037-rapid7-siem-leql.md)
- Issue: [opentidehq/specifications#396](https://github.com/opentidehq/specifications/issues/396)
