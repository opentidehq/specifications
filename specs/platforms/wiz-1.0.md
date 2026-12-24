---
spec: platform-wiz
version: "1.0"
schema_id: platform::wiz::1.0
status: draft
supersedes: null
---

# Wiz Defend (`platform::wiz::1.0`)

<Callout type="warn">
**Draft, from [RFC 0038](../../rfcs/0038-wiz-defend-platform.md).** Nothing in this spec has been sent to a Wiz tenant. Wiz publishes its API reference only to customers, so every vendor fact here comes from Wiz's public Terraform provider (`wizsec/wiz` 1.28.19776, the newest on 2026-12-24) and is **Unverified** until the RFC's test plan has run on a tenant.
</Callout>

## Summary

`configurations.wiz` is one **threat detection rule** of Wiz Defend, the cloud detection and response product that Wiz built from its acquisition of Gem Security. Wiz's API calls the object a *cloud event rule*. Deploy creates, updates, disables and deletes it through Wiz's GraphQL API (`createCloudEventRule`, `updateCloudEventRule`, `deleteCloudEventRule`) and reads it back with `cloudEventRule(id)`.

A block is one of two **kinds**:

- `event`: a rule over Wiz's normalised **cloud events** (CloudTrail, Azure activity logs, GCP audit logs, Kubernetes audit logs, Okta, GitHub and the other origins Wiz ingests). It names the event names it targets and, optionally, a **filter tree** in Wiz's own filter language: the keys and operators of Wiz's `CloudEventFilters`, written verbatim.
- `runtime`: a rule for the **Wiz Runtime Sensor** on a workload: conditions on the acting process or container, and on the process start, DNS, outbound connection and listening port events Wiz lets a custom rule match.

Wiz assigns every rule an id at create time. That id is kept in [deployment state](../deployment-state.md), and the tag `opentide_uuid` is the rule's marker for [pull-request staging](#pull-request-staging).

Out of 1.0, each a later spec update: correlation rules (`correlationRuleParams`, whose `kqlSearch` dialect is unknown), file integrity monitoring rules, the severity of Wiz's built-in rules, Wiz security sub-categories, and an `opaMatcher` written in Rego, whose input document and decision rule Wiz has not published (see [RFC 0038](../../rfcs/0038-wiz-defend-platform.md#unresolved-questions)).

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

Static validation (`opentide validate`) and registry load:

- `status`, `cloud_providers` and, for `kind: event`, `events` MUST be present. Each list MUST hold at least one item.
- A block MUST satisfy every [constraint](#constraints). Each violation MUST be reported with its code, at its own field path, as its own finding.
- Unknown keys at the block root and in `runtime` MUST fail as unknown keys. Inside `filters`, an unknown key fails with `wiz_filter_key`, never as a generic unknown key, because the filter language is Wiz's and its catalogue is generated.
- Legacy external-id keys (`rule_id`, `rule_id_bundle`, `rule_id::<tenant>`) MUST fail with `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).
- Every filter key MUST be checked against the **filter catalogue**, generated from a named version of Wiz's Terraform provider and never vendored by hand ([filters](#filters)). The catalogue records the provider version it came from.

Deploy:

- Wiz is state-backed. Deploy MUST follow the [deploy decisions](../deployment-state.md#deploy-decisions) of deployment state, storing the rule id under `platforms.wiz.<tenant>`. A rule with no binding is looked up by its marker tag before a create ([pull-request staging](#pull-request-staging)); deploy MUST NOT bind a rule by name or by any other property.
- Deploy MUST send every field it owns on every create and update, so that no result depends on what Wiz does with an omitted field.
- Deploy MUST NOT update or delete a rule Wiz reports as `builtin: true`, and MUST NOT adopt one.
- The project of a rule is set at create (`projectId`). Wiz cannot move a rule to another project; a tenant whose `project_id` changes MUST be treated as a new tenant (its rules are created anew and the old bindings retired), never as an update.

## Definition

### Block fields (WizRule)

| Key | Type | Required | Default | Allowed values | Wiz property | Notes |
|-----|------|----------|---------|----------------|--------------|-------|
| `schema` | string | no | `platform::wiz::1.0` | `platform::wiz::1.0` | none | Shared |
| `enabled` | boolean | no | `true` | | none | Shared: the block is active. Not Wiz's `enabled` |
| `name` | string | no | the rule's `name` | 1 to 256 characters (**Unverified**) | `name` | |
| `status` | string | yes | | a status of `deployment.toml` | none | Shared |
| `tenants` | list of strings | no | every tenant | tenant names | none | Shared |
| `flags` | list of strings | no | `[]` | | none | Shared |
| `contributors` | list of strings | no | `[]` | | none | Shared |
| `kind` | string | no | `event` | `event`, `runtime` | the input group used | |
| `severity` | string | no | from `response.alert_severity` | `INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | `severity` | |
| `cloud_providers` | list of strings | yes | | Wiz `CloudProvider` values | `cloudProviders` | Wiz requires it on create |
| `events` | list of strings | `event`: yes | | event names of the origins | `targetEventNames` | `event` only |
| `origins` | list of strings | no | every origin | Wiz `CloudEventOrigin` values (79 in the provider) | `origin` on create, `origins` on update | `event` only |
| `filters` | object | no | no filter | the [filter language](#filters) | `filters` | `event` only. Verbatim |
| `runtime` | object | `runtime`: yes | | [runtime conditions](#runtime-conditions) | `workloadRuntimeRuleParams` | `runtime` only |
| `issues` | boolean | no | `true` | | `generateIssues` | `false` under `PREVIEW` |
| `findings` | boolean | no | `true` | | `generateFindings` | |
| `tags` | map of string to scalar | no | `{}` | keys other than the reserved three | `tags[]` | Values sent as strings |

### Filters

`filters` is Wiz's `CloudEventFilters` input, written in YAML with Wiz's own key names, exactly as Wiz's console and its Terraform provider write them. opentide does not rename them, because the names are irregular (`actor.MFA`, `actor.IPMetaCountryCode`, `actor.IPCIDR`, `rawAuditLogRecordPath`) and a rule copied from Wiz must deploy unchanged.

- A **group** is an object of filter keys. Its keys hold together (and). `and` and `or` take a non-empty list of groups.
- A **leaf** is an object of operators. Its operators hold together. There is no `not`: each operator has its negation (`equals`/`notEquals`, `contains`/`doesNotContain`, `startsWith`/`doesNotStartWith`, `endsWith`/`doesNotEndWith`, `isInRange`/`isNotInRange`).
- The operators a leaf takes depend on its filter kind. The provider defines 42 kinds; the common ones:

| Kind | Operators |
|------|-----------|
| string | `equals`, `notEquals`, `startsWith`, `doesNotStartWith`, `endsWith`, `doesNotEndWith`, `contains`, `doesNotContain`, `containsAll`, `matchesRegex` (lists of strings), `isSet` (boolean) |
| boolean | `equals`, `notEquals`, `isSet` (booleans) |
| enum | `equals`, `notEquals` (lists of the enum's values) |
| IP range | `isInRange`, `isNotInRange` (lists of CIDR) |
| date | `before`, `after`, `inLast`, `beforeLast` |
| JSON path (`rawAuditLogRecordPath`) | `path` (a JSONPath into the provider's raw record), then `equals`, `notEquals`, `startsWith`, `doesNotStartWith`, `endsWith`, `doesNotEndWith`, `contains`, `doesNotContain`, `before`, `after`, `greaterThan`, `lessThan`, `isSet` |

The catalogue is the provider's `CloudEventFilters` type: 120 top-level keys and 373 keys in all (`actor` 52, `resource` 47). It is generated from a named provider version, records it, and is read by validation and the language server. Whether a string operator ignores case, and what a `not…` operator does when the field is absent, are **Unverified**.

### Runtime conditions

| Key | Type | Required | Wiz property | Notes |
|-----|------|----------|--------------|-------|
| `runtime.os` | string | yes | `operatingSystem` | `LINUX` and `WINDOWS` (**Unverified**: the provider does not ship the enum) |
| `runtime.actor` | list of conditions | no | `actorConditions.conditions` | Each: `type`, `process_command_lines`, `process_image_names`, `process_image_paths`, `container_names`, `kubernetes_namespaces`, `kubernetes_pod_names` |
| `runtime.exec` | list | one of the four | `eventConditions.execEventConditions` | Each: `process_command_lines`, `process_image_names`, `process_image_paths` |
| `runtime.dns` | list | one of the four | `eventConditions.dnsConditions` | Each: `dns` |
| `runtime.connect` | list | one of the four | `eventConditions.ipConnectConditions` | Each: `outbound_ip` (`operator`, `ip`, `cidr_mask`), `outbound_port` |
| `runtime.listen` | list | one of the four | `eventConditions.listenEventConditions` | Each: `listening_port` |

A string condition is `{operator, value}` with `EQUALS`, `NOT_EQUALS`, `CONTAINS`, `STARTS_WITH`, `ENDS_WITH`, `REGEXP` or `NOT_REGEXP`; a port is `{operator, value}` with `EQUALS`, `NOT_EQUALS`, `LESS_THAN`, `LESS_THAN_EQUALS`, `GREATER_THAN` or `GREATER_THAN_EQUALS`. These keys are snake_case because the block owns this small structure, unlike `filters`.

### Constraints

| Code | Trigger |
|------|---------|
| `wiz_kind` | `kind` outside `event`, `runtime` |
| `wiz_severity` | `severity` outside the five |
| `wiz_cloud_providers` | `cloud_providers` missing or empty; a value outside the catalogue |
| `wiz_events` | `kind: event` without an event name |
| `wiz_kind_field` | a key of the other kind (`runtime` on an event rule; `events`, `origins` or `filters` on a runtime rule) |
| `wiz_runtime_event` | a runtime rule with none of `exec`, `dns`, `connect`, `listen` |
| `wiz_filter` | an empty group, leaf, `and` or `or`; a group where a leaf belongs or the reverse |
| `wiz_filter_key` | a filter key the catalogue does not have at that place; the finding names the nearest key (`mfa` for `MFA`) |
| `wiz_filter_operator` | an operator the key's filter kind does not take |
| `wiz_filter_value` | a value of the wrong shape, an enum value outside the enum, a CIDR or JSONPath that does not parse |
| `wiz_origin` | an origin outside the catalogue |
| `wiz_tag_reserved` | a tag key `opentide_uuid`, `mitre_attack` or `opentide_strategy` (any case) |
| `wiz_tag` | a tag value that is not a string, number or boolean |
| `wiz_matcher_unsupported` | a `matcher` key (Wiz's `opaMatcher`, Rego). It is refused by its own code rather than as an unknown key, so that the name cannot be given another meaning before Wiz's Rego contract is known |

## Relationships

### Deploy

| Call | GraphQL | Input |
|------|---------|-------|
| create | `createCloudEventRule` | every owned field ([golden](../../fixtures/platforms/wiz/rule-wiz-event-1.0.create.api.json)); `projectId` from the tenant |
| read | `cloudEventRule(id)` | ([golden](../../fixtures/platforms/wiz/rule-wiz-event-1.0.read.api.json)) |
| update | `updateCloudEventRule` | `{id, patch}`, every owned field; `origin` is named `origins` in a patch |
| disable | `updateCloudEventRule` | `{id, patch: {enabled: false}}` |
| delete | `deleteCloudEventRule` | `{id}` |
| lookup | `cloudEventRules` | `filterBy.tags.equals` the marker, 100 a page |

Every call is `POST https://api.<data_center>.app.wiz.io/graphql` with a bearer token from Wiz's OAuth client-credentials flow (audience `wiz-api`). Derived fields: `name` from the block, else the rule; `description` from the rule's `description`; `severity` from the block, else `response.alert_severity` in upper case; `tags` are the marker, one `mitre_attack` tag per ATT&CK technique, `opentide_strategy: preview` under `PREVIEW`, then the tenant's tags and the block's (a block tag replaces a tenant tag of the same key).

| Strategy | No binding | Binding |
|----------|------------|---------|
| `INERT` | nothing | nothing |
| `PREVIEW` | lookup; create with `generateIssues: false` and `opentide_strategy: preview` | read; on drift, update with the preview body |
| `RELEASE`, `UNIVERSAL` | lookup; create; the id is recorded | read; on drift, update; else `rule_unchanged` |
| `DISABLEMENT` | lookup; none found: `external_id_missing` (warning) | read; disable unless `enabled: false` |
| `DELETION` | lookup; none found: `external_id_missing` (warning) | read; delete; the binding removed |

A read answering no rule, or a rule with `deletedAt` set, is treated as no binding and goes through the lookup before a create (`wiz_rule_recreated`). A GraphQL `errors` member on any answer fails the rule with `wiz_request_failed` and Wiz's message; an `UNAUTHENTICATED` or `FORBIDDEN` error code stops the tenant (`wiz_tenant_unauthorized`). A create with no answer is `wiz_create_unconfirmed` and is settled by a new lookup, never resent. Rate limits (`429`) are waited out under the shared retry policy (**Unverified**: Wiz's limits are not public).

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run, and a rule it created is never created a second time ([deployment state](../deployment-state.md#pull-request-staging)).

**The marker.** The tag `{key: "opentide_uuid", value: "<uuid>"}`, the rule's lower-case `metadata.uuid`, sent on every create and update.

**The listing.** `cloudEventRules(first: 100, after, filterBy: {tags: {equals: [marker]}})` ([golden](../../fixtures/platforms/wiz/rule-wiz-event-1.0.lookup.api.json)), paged by `pageInfo.endCursor` until `hasNextPage` is false, counted against `totalCount` as the shared paging count requires: fewer distinct rules than the largest `totalCount` fails the lookup (`wiz_rule_lookup_failed`). Each candidate's tags are matched client-side too: one whole tag equals the marker, with no case folding. A built-in rule, or a rule bound to another uuid in a shard or an inflight record, is not a candidate. One request per rule that has no binding (the filter is server-side), **Unverified** until a tenant shows that `tags.equals` matches exactly and that `totalCount` is offered.

| Lookup | Result | Code |
|--------|--------|------|
| None | the create proceeds | none |
| One | adopted: the id is recorded as a create's would be | `wiz_rule_adopted` (log record at WARNING) |
| More than one | the rule fails, naming every id | `wiz_rule_duplicated` |
| Fails | the rule fails and is never created | `wiz_rule_lookup_failed` |

**The inflight id record.** A pull-request run records the id of a rule it created or adopted in `.opentide/inflight/deployment/<uuid>.json` under `platforms.wiz.<tenant>`, with the change that holds it under `changes.wiz.<tenant>`.

**Retiring a closed pull request.** `opentide deploy retire-staging` deletes, with `deleteCloudEventRule`, a binding no open or merged change holds any more, after the ownership check (no shard and no other record binds the id) and a read that finds the marker on the rule.

### Exclusions

Mode **inline** ([exclusions](../exclusions.md#modes-per-platform)): an entry is compiled into the rule's own filter tree, never into a Wiz ignore rule (which is a separate object, acts on issues and not on detections, and would have to be owned and retired). The negated filter is `{"and": [<filters>, <not E1>, <not E2>]}`, each entry negated by De Morgan: a conjunction becomes an `or` of negated conditions, and each condition takes its operator's negation (`is` → `notEquals`, `contains` → `doesNotContain`, `starts_with` → `doesNotStartWith`, `ends_with` → `doesNotEndWith`, `cidr` → `isNotInRange`). A runtime rule's exclusions are `exclusion_unsupported`. Case folding and absent fields are **Unverified**, so every operator but `cidr` is `exclusion_operator_unsupported` until the tenant probe passes.

### Query validation

| Check | What it does |
|-------|--------------|
| `opentide validate` | the constraints and the filter catalogue, offline |
| `opentide validate query --live` | `supported: false`: Wiz has a rule test (`CloudEventRuleJSONTest`) whose operation is unknown |
| `opentide query`, `opentide backtest` | not offered in 1.0 |

### Tenant setup

| `tenants.setup` key | Required | Meaning |
|---------------------|----------|---------|
| `data_center` | yes, unless `api_url` | Wiz's data centre (`us17`, `eu1`, …); calls go to `https://api.<data_center>.app.wiz.io/graphql` |
| `api_url` | no | An HTTPS GraphQL URL replacing it (Wiz for Government: `app.wiz.us`) |
| `auth_url` | no | The token URL; default `https://auth.app.wiz.io/oauth/token` |
| `client_id`, `client_secret` | yes | `$ENV` references of a Wiz service account |
| `project_id` | no | The project new rules are created in |
| `tags` | no | Added to every rule on the tenant |

The service account needs `read:cloud_event_rules` and `write:cloud_event_rules` (or `create:`, `update:` and `delete:`), and `read:cloud_events_cloud` and `read:cloud_events_sensor` for the event catalogues.

## Defaults & overrides

`kind` is `event`, `issues` and `findings` are `true`, `severity` comes from the rule. The tenant's `project_id` and `tags` apply to every rule; a block tag replaces a tenant tag of the same key.

## Examples

The complete event block is [rule-wiz-event-1.0.yaml](../../fixtures/platforms/wiz/rule-wiz-event-1.0.yaml), the smallest is [rule-wiz-minimal-1.0.yaml](../../fixtures/platforms/wiz/rule-wiz-minimal-1.0.yaml), a runtime rule is [rule-wiz-runtime-1.0.yaml](../../fixtures/platforms/wiz/rule-wiz-runtime-1.0.yaml), and each constraint has a failing fixture in [fixtures/platforms/wiz/invalid/](../../fixtures/platforms/wiz/invalid/). The requests are the `*.api.json` goldens beside them; `scripts/wiz_platform.py` derives each from its fixture and [the tenant](../../fixtures/platforms/wiz/tenant.toml).

## History

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-24 | Draft, from [RFC 0038](../../rfcs/0038-wiz-defend-platform.md) |
