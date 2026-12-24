# RFC 0038: Wiz Defend threat detection rules

- **RFC:** 0038
- **Title:** Wiz Defend threat detection rules: cloud event filters and runtime sensor rules
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-24 (researched 2026-12-19 and 2026-12-20; number reserved 2026-12-19)
- **Extends:** question 1, adds `specs/platforms/wiz-1.0.md`
- **Issue:** [opentidehq/specifications#396](https://github.com/opentidehq/specifications/issues/396)
- **Related:** [RFC 0041](0041-pull-request-staging.md) (pull-request staging, which this platform meets from its first version), [RFC 0022](0022-datadog-cloud-siem-platform.md) (a state-backed platform whose vendor assigns the id), [RFC 0025](0025-exclusions-on-every-platform.md) (exclusions), [RFC 0045](0045-detection-mir.md) (the MIR), [RFC 0048](0048-linting.md) (linting), [RFC 0040](0040-query-contracts.md) (query contracts)
- **Implementation:** none yet. Proposed for opentide 1.7.0, after the MIR (1.6.0), once a Wiz tenant has run the [test plan](#test-plan)

<Callout type="warn">
**Nothing here has touched a Wiz tenant.** Wiz publishes its API reference (docs.wiz.io) only to customers. Every vendor fact below comes from Wiz's public Terraform provider, `wizsec/wiz` 1.28.19776, whose binary embeds the GraphQL operations it sends and the Go types of their inputs. The draft spec marks each such fact **Unverified**. The RFC can be accepted only after a tenant has settled the [unresolved questions](#unresolved-questions).
</Callout>

## Summary

Add the fifteenth detection platform, `wiz` (display name **Wiz Defend**, schema `platform::wiz::1.0`). Wiz Defend is Wiz's cloud detection and response product, built from Gem Security, which Wiz acquired in April 2024. Its custom detections are **threat detection rules**, called *cloud event rules* in Wiz's API, and this block is one of them, of two kinds:

- **`event`**: a rule over Wiz's normalised cloud events from CloudTrail, Azure activity logs, GCP audit logs, Kubernetes audit logs, Okta, GitHub and the 70 other origins Wiz ingests. It names the event names it targets, and a **filter tree** written in Wiz's own filter language, verbatim, checked offline against a catalogue generated from Wiz's provider.
- **`runtime`**: a rule for the Wiz Runtime Sensor on a workload: conditions on the acting process or container, and on the process start, DNS, outbound connection and listening port events.

Deploy writes through Wiz's GraphQL API (`createCloudEventRule`, `updateCloudEventRule`, `deleteCloudEventRule`) and reads back with `cloudEventRule(id)`. Wiz assigns the rule id, which deployment state keeps; the tag `opentide_uuid` is the marker that pull-request staging finds a rule by. Correlation rules, file integrity monitoring, built-in rule tuning and Rego matchers are left out of 1.0. The change is additive: no existing block, file or command changes.

## Motivation

Wiz is the largest cloud security platform, and since March 2026 part of Google, which keeps the brand. Its detections run where its customers' cloud logs already are, so teams that use Wiz Defend write their cloud detections there and not in their SIEM. Today those rules are clicked together in Wiz's console or kept in Terraform, with no review, no tests, no ATT&CK coverage and no staging. opentide covers fourteen SIEM and EDR platforms and none of the cloud detection products.

Three choices shape the block:

| Choice | Decision | Why |
|--------|----------|-----|
| What a rule is written in | Wiz's filter tree, verbatim | It is a closed language: its keys, operators and enum values are a published input type, so opentide can check every rule fully offline. A rule copied from Wiz's console deploys unchanged. |
| Rego (`opaMatcher`) | Refused in 1.0 (`wiz_matcher_unsupported`) | Wiz has not published the input document a matcher reads or the rule it must define, and no public example exists. A spec cannot guess a contract; a later spec update adds it once a tenant shows it. |
| Identity | Wiz's id in deployment state, marker tag `opentide_uuid` | Wiz assigns the id. Tags are part of the create input and of the list filter, so a rule is found by its marker server-side. |

## Research

Sources, all read on 2026-12-24 unless dated otherwise:

- `[provider]` Wiz's Terraform provider `wizsec/wiz`, from Wiz's own registry `tf.app.wiz.io` (136 versions; 1.28.19776 is the newest on 2026-12-19 and still on 2026-12-24). Its binary holds the GraphQL documents it sends, its resource documentation, and its generated input types, read from the Go runtime's type information.
- `[provider docs]` the `wiz_threat_detection_rule` resource (since 1.4.590) and `wiz_threat_detection_rules` data source documentation embedded in the binary.
- `[public]` Wiz's announcements of Wiz Defend (2 December 2024), the Gem acquisition, and Google's acquisition of Wiz (closed March 2026).
- Not reachable: docs.wiz.io (customer login), app.wiz.io (refused from the research sandbox).

### Transport and authentication

| Item | Value | Source |
|------|-------|--------|
| Endpoint | `POST https://api.<data_center>.app.wiz.io/graphql`; Wiz for Government `app.wiz.us` | provider |
| Authentication | OAuth 2.0 client credentials, `POST https://auth.app.wiz.io/oauth/token`, `audience=wiz-api`, bearer token | provider (`WIZ_CLIENT_ID`, `WIZ_CLIENT_SECRET`, `CUSTOM_WIZ_AUTH_URL`) |
| Least privilege | `read:cloud_event_rules`, `create:`, `update:`, `delete:cloud_event_rules` (or `write:`), `read:cloud_events_cloud`, `read:cloud_events_sensor` | provider docs (also lists `read:security_frameworks`, `read:security_scans`, which 1.0 does not need) |
| Error shape | GraphQL `errors[]` with `extensions.code`; HTTP status for transport | GraphQL convention, **Unverified** for Wiz |
| Rate limits | not published | **Unverified** |

### Vendor methods used

| Operation | Kind | Input | Source |
|-----------|------|-------|--------|
| `createCloudEventRule` | mutation | `CreateCloudEventRuleInput`: `name`, `description`, `severity`, `enabled`, `generateIssues`, `generateFindings`, `cloudProviders` (required), `targetEventNames`, `origin`, `filters`, `tags`, `projectId`, `workloadRuntimeRuleParams` | provider |
| `updateCloudEventRule` | mutation | `{id, patch: UpdateCloudEventRulePatch}`; the patch names origins `origins` | provider |
| `deleteCloudEventRule` | mutation | `{id}` | provider |
| `cloudEventRule(id)` | query | reads `builtin`, `deletedAt`, `enabled`, `filters`, `params`, `project` | provider |
| `cloudEventRules(first, after, filterBy, orderBy)` | query | `CloudEventRuleFilters` has `tags: {equals: [{key, value}]}` | provider |

The enums the block maps: `CloudEventRuleSeverity` (`INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `CloudEventOrigin` (79 values), the runtime string operators (`EQUALS`, `NOT_EQUALS`, `CONTAINS`, `STARTS_WITH`, `ENDS_WITH`, `REGEXP`, `NOT_REGEXP`) and integer operators (`EQUALS`, `NOT_EQUALS`, `LESS_THAN`, `LESS_THAN_EQUALS`, `GREATER_THAN`, `GREATER_THAN_EQUALS`). `CloudEventRuleType` also lists `CORRELATION`, three file integrity monitoring types, `PROFILE`, `EXTERNAL_DETECTION`, `INSIGHT_RULE` and `CONTEXT_RULE`, which 1.0 does not offer.

### The five vocabularies a rule meets

| Vocabulary | What it is | In 1.0 |
|------------|------------|--------|
| The normalised cloud event | 68 top-level fields; actor 28, resource 41, network connection 21 | read through the filter keys |
| The filter language (`CloudEventFilters`) | 120 top-level keys, 373 in all, 42 filter kinds | the block's `filters`, checked key by key |
| The Rego input of a matcher | a separate document Wiz has not published | refused |
| The raw provider record (`rawAuditLogRecord`) | each origin's own schema (CloudTrail, Azure, GCP, Kubernetes, Okta, GitHub) | reached through `rawAuditLogRecordPath`; paths are not checked in 1.0 |
| The sensor's runtime events | 11 event types | 4 reachable by a custom rule: exec, DNS, connect, listen |

### What the docs leave open

Each becomes an [unresolved question](#unresolved-questions): whether `tags.equals` matches exactly and `totalCount` is offered; what a patch does with an omitted field and a `null`; the runtime operating-system enum; whether string operators ignore case and what a `not…` operator does with an absent field; the name of Wiz's rule-test operation; rule-name uniqueness and length; whether the read returns `tags`.

## Detailed design

The normative text is [wiz-1.0](../specs/platforms/wiz-1.0.md), a draft. This section restates it with examples and reasons; where they differ, the spec wins.

### 1. Affected specs

| Path | Change |
|------|--------|
| `specs/platforms/wiz-1.0.md` | New, draft 1.0 |
| `specs/platforms/index.md` | On acceptance: the fifteenth platform, its row in the capability matrix |
| `specs/objects/rule-1.0.md`, `rule-1.1.md`, `rule-2.0.md` | On acceptance: `configurations.wiz` and `rule.detection.wiz`. Additive, schema ids unchanged |
| `specs/deployment-state.md`, `schemas/deployment.state.1.0.schema.json` | On acceptance: `platforms.wiz.<tenant>`, a Wiz id (a UUID). Schema id unchanged |
| `specs/exclusions.md` | On acceptance: the `wiz` row of the modes, inline |
| `specs/validation.md` | On acceptance: the codes below |
| Vocabularies | None change |

### 2. Complete block

Every key of an event block, shared keys included. It equals the `configurations` of [rule-wiz-event-1.0.yaml](../fixtures/platforms/wiz/rule-wiz-event-1.0.yaml) (a test). `runtime` belongs to the other kind and is shown in the [runtime block](#runtime-block).

```yaml
configurations:
  wiz:
    schema: platform::wiz::1.0               # the block schema id
    enabled: true                            # shared: the block is active
    name: AWS console sign-in without MFA from an unexpected country # Wiz `name`; default: the rule name
    status: PRODUCTION                       # required; PRODUCTION maps to RELEASE in the bundled deployment.toml
    tenants: [wiz-eu]                        # shared: the tenants this block targets
    flags: []                                # shared: free-form flags
    contributors: [Detection Engineering]    # shared: people credited
    kind: event                              # event (cloud events) or runtime (the Wiz Runtime Sensor)
    severity: HIGH                           # `severity`; default from response.alert_severity
    cloud_providers: [AWS]                   # `cloudProviders`, required by Wiz
    origins: [AWS_CLOUDTRAIL]                # `origin`: CloudEventOrigin values, 79 in the provider
    events: [ConsoleLogin]                   # `targetEventNames`
    filters:                                 # `filters`: Wiz's CloudEventFilters, verbatim
      actor:
        MFA:                                 # Wiz's own casing
          equals: false
        IPMetaCountryCode:
          notEquals: [FR, DE, NL]
      rawAuditLogRecordPath:                 # a JSONPath into the raw CloudTrail record
        path: $.responseElements.ConsoleLogin
        equals: [Success]
    issues: true                             # `generateIssues`; false under PREVIEW
    findings: true                           # `generateFindings`
    tags:                                    # `tags[]`, after the marker and the ATT&CK tags
      team: identity
```

No key is in preview or beta as far as the provider shows; the provider marks none of these input fields deprecated.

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

It sends an event rule on every `StopLogging` call from any AWS origin, with the severity of `response.alert_severity` (`Medium` → `MEDIUM`), issues and findings on, the rule's name and description, and the marker tag.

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
| `name` | string | no | the rule's `name` | **Unverified** length | `name` | |
| `status` | string | yes | | a status of `deployment.toml` | none | Shared |
| `tenants`, `flags`, `contributors` | lists of strings | no | | | none | Shared |
| `kind` | string | no | `event` | `event`, `runtime` | the input group | |
| `severity` | string | no | from `response.alert_severity` | the five | `severity` | |
| `cloud_providers` | list of strings | yes | | `CloudProvider` | `cloudProviders` | Wiz requires it |
| `events` | list of strings | `event`: yes | | event names | `targetEventNames` | |
| `origins` | list of strings | no | every origin | `CloudEventOrigin` (79) | `origin`; `origins` in a patch | |
| `filters` | object | no | none | the filter language | `filters` | Verbatim |
| `runtime` | object | `runtime`: yes | | below | `workloadRuntimeRuleParams` | |
| `issues` | boolean | no | `true` | | `generateIssues` | `false` under `PREVIEW` |
| `findings` | boolean | no | `true` | | `generateFindings` | |
| `tags` | map | no | `{}` | not the three reserved keys | `tags[]` | |

| `runtime` key | Wiz input | Each item |
|---------------|-----------|-----------|
| `os` | `operatingSystem` | `LINUX`, `WINDOWS` (**Unverified**) |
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
| `wiz_cloud_providers` | Wiz (required input) | missing, empty, or outside the catalogue | "Wiz requires a cloud provider" | `cloud_providers: []` | [wiz-cloud-providers.yaml](../fixtures/platforms/wiz/invalid/wiz-cloud-providers.yaml) |
| `wiz_events` | opentide | an event rule with no event name | "an event rule names the events it targets" | `events: []` | [wiz-events.yaml](../fixtures/platforms/wiz/invalid/wiz-events.yaml) |
| `wiz_kind_field` | opentide | a key of the other kind | "events belongs to kind: event" | `events` on a runtime rule | [wiz-kind-field.yaml](../fixtures/platforms/wiz/invalid/wiz-kind-field.yaml) |
| `wiz_runtime_event` | opentide | a runtime rule with no event condition | "a runtime rule needs exec, dns, connect or listen" | only `actor` | [wiz-runtime-event.yaml](../fixtures/platforms/wiz/invalid/wiz-runtime-event.yaml) |
| `wiz_origin` | Wiz enum | an origin outside the 79 | "not a Wiz origin; did you mean AWS_CLOUDTRAIL" | `AWS_CLOUD_TRAIL` | [wiz-origin.yaml](../fixtures/platforms/wiz/invalid/wiz-origin.yaml) |
| `wiz_filter` | Wiz input type | an empty group, leaf, `and` or `or` | "an empty filter matches everything" | `or: []` | [wiz-filter.yaml](../fixtures/platforms/wiz/invalid/wiz-filter.yaml) |
| `wiz_filter_key` | catalogue | a key Wiz does not have at that place | "not a filter key of actor" | `actor.ip-address` | [wiz-filter-key.yaml](../fixtures/platforms/wiz/invalid/wiz-filter-key.yaml) |
| `wiz_filter_operator` | catalogue | an operator the kind does not take | "MFA is a boolean filter: equals, notEquals, isSet" | `MFA: {is: false}` | [wiz-filter-operator.yaml](../fixtures/platforms/wiz/invalid/wiz-filter-operator.yaml) |
| `wiz_filter_value` | catalogue | a value of the wrong shape or outside an enum | "notEquals takes a list" | `notEquals: FR` | [wiz-filter-value.yaml](../fixtures/platforms/wiz/invalid/wiz-filter-value.yaml) |
| `wiz_tag_reserved` | opentide | a reserved tag key | "opentide_uuid is the marker deploy writes" | `tags: {opentide_uuid: …}` | [wiz-tag-reserved.yaml](../fixtures/platforms/wiz/invalid/wiz-tag-reserved.yaml) |
| `wiz_tag` | Wiz (`value` is a string) | a list or map as a tag value | "a tag value is one string" | `owners: [identity, soc]` | [wiz-tag.yaml](../fixtures/platforms/wiz/invalid/wiz-tag.yaml) |
| `wiz_matcher_unsupported` | opentide | a `matcher` (Rego) | "Rego matchers wait for Wiz's contract (RFC 0038)" | `matcher: package wiz …` | [wiz-matcher.yaml](../fixtures/platforms/wiz/invalid/wiz-matcher.yaml) |
| `wiz_rule_adopted` (deploy, log) | opentide | the lookup found one rule | "adopted" | | |
| `wiz_rule_duplicated`, `wiz_rule_lookup_failed` (deploy) | opentide | the lookup found several, or failed | | | |
| `wiz_rule_recreated`, `wiz_create_unconfirmed`, `wiz_request_failed`, `wiz_tenant_unauthorized`, `wiz_rule_builtin` (deploy) | opentide | the [lifecycle](#9-deploy-lifecycle) answers | | | |
| `unknown_field`, `missing_field`, `external_id_in_rule` | generic | an unknown root key, a missing `status`, a legacy id | | `rule_id: …` | |

### 6. Derived fields

| Field | Derived from |
|-------|--------------|
| `name` | the block's `name`, else the rule's |
| `description` | the rule's `description`, trimmed |
| `severity` | the block's `severity`, else `response.alert_severity` upper-cased |
| `enabled` | `true`, except a disable |
| `generateIssues` | `issues`, `false` under `PREVIEW` |
| `tags` | `opentide_uuid` (the marker), one `mitre_attack` per technique, `opentide_strategy: preview` under `PREVIEW`, the tenant's tags, the block's tags |
| `projectId` | the tenant's `project_id`, on create only |

ATT&CK goes into tags in 1.0. Wiz's own mapping, `securitySubCategories`, takes ids of Wiz's security framework that are listed per tenant; mapping techniques to them is left to a spec update once a tenant shows the ids.

### 7. Request

| YAML | Wiz input |
|------|-----------|
| `name`, `description`, `severity` | `name`, `description`, `severity` |
| `cloud_providers` | `cloudProviders` |
| `events` | `targetEventNames` |
| `origins` | `origin` (create), `origins` (update) |
| `filters` | `filters`, unchanged |
| `runtime` | `workloadRuntimeRuleParams.workloadRuntimeRuleEngineParamsInput` |
| `issues`, `findings` | `generateIssues`, `generateFindings` |
| `tags` | `tags[]` as `{key, value}` |

The create the complete block sends ([golden](../fixtures/platforms/wiz/rule-wiz-event-1.0.create.api.json)), as `opentide deploy --dry-run --json` would print it:

```json
{
  "method": "POST",
  "path": "/graphql",
  "body": {
    "operationName": "CreateCloudEventRule",
    "query": "mutation CreateCloudEventRule($input: CreateCloudEventRuleInput!) {\n  createCloudEventRule(input: $input) {\n    rule {\n      id\n    }\n  }\n}",
    "variables": {
      "input": {
        "name": "AWS console sign-in without MFA from an unexpected country",
        "description": "A successful AWS console sign-in without multi-factor authentication, from\nan address outside the countries the organisation works from.",
        "severity": "HIGH",
        "enabled": true,
        "generateIssues": true,
        "generateFindings": true,
        "cloudProviders": [
          "AWS"
        ],
        "tags": [
          {
            "key": "opentide_uuid",
            "value": "00000000-0000-4000-8003-000000000380"
          },
          {
            "key": "mitre_attack",
            "value": "T1078.004"
          },
          {
            "key": "managed_by",
            "value": "opentide"
          },
          {
            "key": "team",
            "value": "identity"
          }
        ],
        "targetEventNames": [
          "ConsoleLogin"
        ],
        "origin": [
          "AWS_CLOUDTRAIL"
        ],
        "filters": {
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
    "operationName": "CreateCloudEventRule",
    "query": "mutation CreateCloudEventRule($input: CreateCloudEventRuleInput!) {\n  createCloudEventRule(input: $input) {\n    rule {\n      id\n    }\n  }\n}",
    "variables": {
      "input": {
        "name": "Reverse shell through bash's /dev/tcp on a Linux workload",
        "description": "A process on a Linux workload starts with a command line that opens a TCP\nconnection through bash's /dev/tcp device, the usual one-line reverse shell.",
        "severity": "CRITICAL",
        "enabled": true,
        "generateIssues": true,
        "generateFindings": true,
        "cloudProviders": [
          "AWS"
        ],
        "tags": [
          {
            "key": "opentide_uuid",
            "value": "00000000-0000-4000-8003-000000000382"
          },
          {
            "key": "mitre_attack",
            "value": "T1059.004"
          },
          {
            "key": "managed_by",
            "value": "opentide"
          }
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

The other calls of the lifecycle are goldens beside them: [preview create](../fixtures/platforms/wiz/rule-wiz-event-1.0.preview.api.json), [update](../fixtures/platforms/wiz/rule-wiz-event-1.0.update.api.json), [disable](../fixtures/platforms/wiz/rule-wiz-event-1.0.disable.api.json), [delete](../fixtures/platforms/wiz/rule-wiz-event-1.0.delete.api.json), [read](../fixtures/platforms/wiz/rule-wiz-event-1.0.read.api.json), [lookup](../fixtures/platforms/wiz/rule-wiz-event-1.0.lookup.api.json) and the [minimal create](../fixtures/platforms/wiz/rule-wiz-minimal-1.0.create.api.json). The disable is `{"id": "…", "patch": {"enabled": false}}`; the delete is `{"id": "…"}`.

### 8. Tenant setup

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
tags = { managed_by = "opentide" }
```

| `tenants.setup` key | Required | Meaning |
|---------------------|----------|---------|
| `data_center` | yes, unless `api_url` | calls go to `https://api.<data_center>.app.wiz.io/graphql` |
| `api_url` | no | an HTTPS GraphQL URL replacing it (Wiz for Government) |
| `auth_url` | no | the token URL, default `https://auth.app.wiz.io/oauth/token` |
| `client_id`, `client_secret` | yes | `$ENV` references of a Wiz service account |
| `project_id` | no | the project new rules are created in |
| `tags` | no | added to every rule |

Sign-in: one client-credentials token per run and tenant, renewed when it expires. `opentide setup --wiz` writes the tenant; `opentide doctor --live` takes a token and lists one page of rules, which checks the credentials and `read:cloud_event_rules`.

### 9. Deploy lifecycle

The block's `status` maps to a strategy through `deployment.toml`.

| Strategy | No binding | Binding |
|----------|------------|---------|
| `INERT` | nothing | nothing |
| `PREVIEW` | lookup by marker; create with `generateIssues: false` and `opentide_strategy: preview` | read; on drift, update with the preview body |
| `RELEASE`, `UNIVERSAL` | lookup; create; the id is recorded | read; on drift, update; else `rule_unchanged` |
| `DISABLEMENT` | lookup; none: `external_id_missing` (warning) | read; disable unless already disabled |
| `DELETION` | lookup; none: `external_id_missing` (warning) | read; delete; the binding removed |

| Answer | Outcome |
|--------|---------|
| read: `null`, or `deletedAt` set | treated as no binding: lookup, then create (`wiz_rule_recreated`); under `DISABLEMENT` and `DELETION` the binding is removed |
| read: `builtin: true` | `wiz_rule_builtin`, nothing written |
| `errors[]` with `UNAUTHENTICATED` or `FORBIDDEN` | `wiz_tenant_unauthorized`, the tenant stops |
| any other `errors[]` | `wiz_request_failed`, with Wiz's message |
| no answer or `5xx` on a create | `wiz_create_unconfirmed`, settled by a new lookup, never resent |
| `429`, `502`, `503`, `504` on a read or lookup | the shared retry policy |

```mermaid
sequenceDiagram
  participant D as opentide deploy
  participant W as Wiz GraphQL
  alt no binding
    D->>W: cloudEventRules(filterBy: tags = opentide_uuid)
    W-->>D: nodes []
    D->>W: createCloudEventRule(input)
    W-->>D: rule {id}
    Note over D: record id (shard, or inflight id record in a pull request)
  else binding
    D->>W: cloudEventRule(id)
    W-->>D: rule
    alt owned fields differ
      D->>W: updateCloudEventRule(id, patch)
    else unchanged
      Note over D: rule_unchanged
    end
  end
```

The plan, the dry run and `--json`: `opentide deploy --dry-run` prints the plan per tenant and compiles each rule, sending nothing; with `--json`, `payloads.wiz[].bodies.<tenant>` holds each request as `{method, path, body}`, the shape of the goldens. A dry run does not read the tenant, so a stored rule shows as an update. `--prune` with `--strategy RELEASE` deletes rules deployment state records and no file holds, as on every state-backed platform. Deploy verification ([RFC 0034](0034-deploy-verification.md)) reads each written rule back with `cloudEventRule(id)` and compares the owned fields.

### 10. Pull-request staging

Wiz assigns the id, so the platform **adopts**, as RFC 0041 requires of every such platform, from its first version.

- **The marker** is the tag `{key: "opentide_uuid", value: "<lower-case metadata.uuid>"}`, sent on every create and update (in every golden above).
- **The listing** is `cloudEventRules(first: 100, after, filterBy: {tags: {equals: [marker]}})` ([golden](../fixtures/platforms/wiz/rule-wiz-event-1.0.lookup.api.json)): one server-side query per rule with no binding, paged by `pageInfo.endCursor`, its count held to `totalCount` (the shared paging count: fewer distinct rules than the largest total fails the lookup). Each node's tags are matched again client-side, exactly. A built-in rule, or one bound to another uuid, is not a candidate. One match is adopted (`wiz_rule_adopted`), several fail (`wiz_rule_duplicated`), a failed listing fails the rule and it is never created (`wiz_rule_lookup_failed`).
- **The inflight id record**: a pull-request run records the id it created or adopted in `.opentide/inflight/deployment/<uuid>.json` under `platforms.wiz.<tenant>`, and the holding change under `changes.wiz.<tenant>`. The next run of the same pull request binds the rule from it.
- **`opentide deploy retire-staging`**, when the pull request closes unmerged, deletes each binding no open or merged change holds any more with `deleteCloudEventRule(id)`, after the ownership check and a read that finds the marker on the rule, and removes it from the record.

A staging tenant is a Wiz project: `project_id` on a `PREVIEW` tenant puts every pull-request rule in a staging project, and `generateIssues: false` keeps them from raising issues.

### 11. Query validation

| Check | What it does |
|-------|--------------|
| `opentide validate` | the constraints and the filter catalogue, offline; this is Wiz's offline engine in the capability matrix |
| `opentide validate query --live` | `supported: false`. Wiz has a rule test (its schema has `CloudEventRuleJSONTest {match}`), but the operation that runs it is not in the provider |
| `opentide query`, `opentide backtest` | not offered. The filter type is the one Wiz's event search takes (it has event-only keys such as `matchedRules`), so a later spec update can add both once a tenant confirms `cloudEvents(filterBy:)` |

The language server completes and hovers filter keys, operators and enum values from the catalogue, and reports the codes above as you type; its near-miss hints carry Wiz's irregular casing (`mfa` → `MFA`).

### 12. Fit with the opentide roadmap

| Release | What it brings | How Wiz fits |
|---------|----------------|--------------|
| 1.5.0 (shipped 2026-12-24) | fourteen platforms, PR staging on all of them | the block meets RFC 0041 from its first version |
| 1.6.0 | exclusions ([RFC 0025](0025-exclusions-on-every-platform.md)), the MIR ([RFC 0045](0045-detection-mir.md)) | exclusions inline (below); a filter tree lowers to the MIR as one `filter` over one source: `and`, `or`, and per-operator tests, with no boxes except a regex the MIR has no proved kernel for and `rawAuditLogRecordPath` |
| 1.7.0 | linting ([RFC 0048](0048-linting.md)), evasion lints ([RFC 0044](0044-evasion-lints.md)) | lints run on the MIR, so Wiz gets them without code of its own; the proposed target release |
| 2.0.0 | query contracts and formal verification ([RFC 0040](0040-query-contracts.md)), environments ([RFC 0039](0039-environments-and-reconciled-releases.md)) | a filter tree is a finite conjunction and disjunction of field tests, the easiest kind of query to prove a contract of |

**Exclusions.** Mode inline: an entry becomes part of the rule's own filter tree, `{"and": [<filters>, <not E1>, …]}`, each entry negated by De Morgan (a conjunction becomes an `or` of negated conditions; `is` → `notEquals`, `contains` → `doesNotContain`, `starts_with` → `doesNotStartWith`, `ends_with` → `doesNotEndWith`, `cidr` → `isNotInRange`). Wiz's ignore rules are not used: they are separate objects that act on issues, and the exclusions spec rules out a mode that creates a vendor object. Until a tenant shows case folding and absent-field behaviour, only `cidr` is supported and the rest are `exclusion_operator_unsupported`. Runtime rules: `exclusion_unsupported`.

### 13. Fixtures

| Fixture | Proves |
|---------|--------|
| `fixtures/platforms/wiz/rule-wiz-event-1.0.yaml` | the complete event block; equals section 2 |
| `fixtures/platforms/wiz/rule-wiz-minimal-1.0.yaml` | the minimal block; equals section 3 |
| `fixtures/platforms/wiz/rule-wiz-runtime-1.0.yaml` | a runtime block |
| `fixtures/platforms/wiz/*.api.json` | every call of the lifecycle; each equals what `scripts/wiz_platform.py` derives from its fixture and the tenant |
| `fixtures/platforms/wiz/invalid/*.yaml` | one per constraint; the first line names the code and path |
| `fixtures/platforms/wiz/tenant.toml` | the tenant the goldens are compiled against |

`scripts/test_platform_wiz.py` holds them together: the blocks in this RFC equal the fixtures, the goldens equal the compiler's output and the JSON shown here, every constraint of the spec has an invalid fixture, and every fixture's code is reported at its path.

### 14. Upgrade

Additive: nothing to do. A team that already keeps Wiz rules in Terraform moves a rule by copying its `filters` JSON into the block as YAML, and deletes the Terraform resource after the first deploy has adopted nothing (the Terraform rule carries no marker, so opentide creates its own copy; there is no import tooling in 1.0).

### 15. Implementation plan

| Repository | Work |
|------------|------|
| opentidehq/specifications | this RFC and its spec; on acceptance the index, rule, deployment-state, exclusions and validation rows |
| opentidehq/opentide | the registry row; the block model; the catalogue generator (`cargo xtask` from a named provider version) and the catalogue; the connector (token, GraphQL client, the six calls, paging census, adoption); drift and verification; the language server's completion, hover and diagnostics; the MIR lowering of a filter tree; docs, changelog, golden cases |
| opentidehq/skills | a `wiz` platform skill and `coverage.json` |
| opentidehq/vscode-extension, explorer | the new platform in pins and classification |

By comparison, Datadog (a platform with its own query language) is about 39,000 lines of Rust with its tests. Wiz needs no parser, since its rules are a typed tree, so the estimate is 15,000 to 20,000 lines, about two to three weeks of the project's agent threads, plus the time a tenant takes.

## Drawbacks

- The vendor's API reference is closed. The design rests on what Wiz's provider sends; Wiz could change an input the provider does not use without notice. Mitigation: the catalogue records its provider version, a nightly job regenerates it and fails on a change, and the [test plan](#test-plan) runs against a tenant before acceptance.
- A second copy of Wiz's filter catalogue lives in opentide, about 400 keys, which must follow Wiz's releases.
- Without Rego, rules that need iteration over a list inside the raw record, or arithmetic, cannot be written in 1.0.
- No live query, backtest or tenant check in 1.0, so a filter is checked only for shape and names, never against data.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| Rego (`opaMatcher`) as the authoring form | the input document and decision rule are unpublished; a guess would deploy rules that never match |
| A neutral filter syntax compiled to Wiz's tree | a second language to learn and specify, and rules copied from Wiz would not deploy unchanged |
| snake_case filter keys | Wiz's casing is irregular, so the mapping is a table of 373 entries to keep, for no gain |
| Wiz ignore rules for exclusions | separate objects that act on issues, not detections; the exclusions spec rules out modes that create vendor objects |
| Wait for Google to fold Wiz Defend into Google SecOps | Defend detections already reach SecOps as UDM events, which `google_secops` covers, but the rules that make them live in Wiz and stay there |
| Correlation and file integrity rules in 1.0 | `kqlSearch`'s dialect is unknown, and each has its own input; they are spec updates later |

## Unresolved questions

Each with the position the draft spec takes meanwhile.

1. Does `cloudEventRules(filterBy: {tags: {equals: […]}})` match a tag exactly, and does the connection offer `totalCount`? Meanwhile: both assumed, and every node's tags are matched again client-side.
2. What does an update patch do with an omitted field, and with `null`? Meanwhile: every owned field is always sent; removing `filters` from a block is refused by deploy (`wiz_request_failed`) until this is known.
3. The `operatingSystem` enum of runtime rules. Meanwhile: `LINUX` and `WINDOWS`.
4. Do filter string operators ignore case, and what does `notEquals` do when the field is absent? Meanwhile: exclusions support only `cidr`.
5. Which operation runs `CloudEventRuleJSONTest`? Meanwhile: no tenant check (`supported: false`).
6. Must rule names be unique per tenant or project, and how long may they be? Meanwhile: not checked.
7. Does `cloudEventRule(id)` return `tags`? Meanwhile: the read golden asks for them; drift compares tags only when present.
8. Does `cloudEvents(filterBy: CloudEventFilters)` search retained events with the same tree, and for how long are events kept? Meanwhile: no `opentide query` or backtest.
9. The Rego contract of `opaMatcher`: package, decision rule, Rego v0 or v1, the input document. Meanwhile: `wiz_matcher_unsupported`.

## Test plan

What a person with a Wiz tenant that has Defend (a trial or a partner tenant is enough) runs, in a project made for it, with a service account holding only the permissions of [tenant setup](#8-tenant-setup):

1. Create the complete, minimal and runtime rules by sending each create golden with the token from `auth.app.wiz.io` (`curl` and `jq`; replace `projectId`). Record the answers.
2. Send the lookup golden; check that it returns exactly the one rule, that a second rule with the tag `opentide_uuid` = the uuid plus one character does not match (question 1), and whether `totalCount` answers.
3. Read each rule back (read golden). Record whether `tags` come back and in which shape (question 7); compare every owned field with what was sent.
4. Send the update golden with `filters` omitted and then with `filters: null`; read back after each (question 2).
5. In the console, open the runtime rule's OS selector and record its values (question 3). Create a second rule with each value through the API.
6. Generate one CloudTrail `ConsoleLogin` for a user whose name differs only in case from a filter value; check which rule fires (question 4).
7. Use the console's rule test with the browser's network panel open; record the operation name and its input (question 5).
8. Create two rules with the same name (question 6); a 300-character name.
9. Run an event search in the console with the network panel open (question 8).
10. Export a built-in rule that uses a Rego matcher, if any is visible, and record its `opaMatcher` text (question 9).
11. Disable and delete each rule with the goldens; read back after the delete (`null` or `deletedAt`).
12. With the answers, run `opentide deploy` from a pull request on the staging project, close the pull request unmerged, and run `opentide deploy retire-staging`.

Every answer becomes a fact in the spec, and an **Unverified** mark is removed only by one.

## References

- Wiz Terraform provider registry: `https://tf.app.wiz.io/v1/providers/wizsec/wiz/versions`
- Wiz Defend launch (Wiz blog, 2024-12-02); Wiz's acquisition of Gem Security (2024-04); Google's acquisition of Wiz (closed 2026-03)
- [RFC 0041](0041-pull-request-staging.md), [RFC 0022](0022-datadog-cloud-siem-platform.md), [RFC 0025](0025-exclusions-on-every-platform.md), [RFC 0045](0045-detection-mir.md), [RFC 0048](0048-linting.md), [RFC 0040](0040-query-contracts.md)
- Issue: [opentidehq/specifications#396](https://github.com/opentidehq/specifications/issues/396)
