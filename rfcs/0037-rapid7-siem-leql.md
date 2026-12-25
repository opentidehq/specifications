# RFC 0037: Rapid7 SIEM and the LEQL language

- **RFC:** 0037
- **Title:** Rapid7 SIEM and the LEQL language
- **Type:** platform
- **Extends:** question 1, adds `specs/platforms/rapid7-1.0.md` (the platform `rapid7`) and `specs/languages/leql-1.0.md` (the language `leql`)
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-24 (number reserved 2026-12-19)
- **Accepted:** 2026-12-25, with the normative text in [specs/platforms/rapid7-1.0.md](../specs/platforms/rapid7-1.0.md) 1.0 and [specs/languages/leql-1.0.md](../specs/languages/leql-1.0.md) 1.0, both at maturity **beta**, after the draft was read again against every source ([revisions](#revisions-before-acceptance)). Where this RFC and a spec differ, the spec wins.
- **Maturity:** beta. No Rapid7 organisation is available: the maintainer chose to build from the published documentation for opentide 1.7.0 and to mark the platform beta. What that leaves open is each spec's list *Not verified on a tenant*.
- **Issue:** [opentidehq/specifications#395](https://github.com/opentidehq/specifications/issues/395), milestone opentide 1.7.0
- **Related:** [RFC 0022](0022-datadog-cloud-siem-platform.md) and [RFC 0018](0018-exabeam-platform.md) (state-backed SIEMs with their own language, whose shape this follows), [RFC 0041](0041-pull-request-staging.md) (pull-request staging), [RFC 0025](0025-exclusions-on-every-platform.md) (exclusions), [RFC 0045](0045-detection-mir.md) (the MIR), [RFC 0048](0048-linting.md) (linting, draft), [RFC 0040](0040-query-contracts.md) (query contracts), [RFC 0046](0046-rule-unit-tests.md) (rule unit tests, draft)
- **Implementation:** opentide 1.7.0, epic [opentidehq/opentide#5155](https://github.com/opentidehq/opentide/issues/5155), as a beta platform ([opentidehq/opentide#5156](https://github.com/opentidehq/opentide/issues/5156)). It does not wait for a tenant.

## Summary

Add the platform `rapid7` (display name **Rapid7 SIEM**, schema `platform::rapid7::1.0`) for the custom detection rules of Rapid7 SIEM (InsightIDR), which Rapid7's Incident Command also packages, and the language **LEQL** (id `leql`, `.leql` files), the Log Entry Query Language of its Log Search and its rules.

A `configurations.rapid7` block is one custom detection rule: one LEQL query (`from(event_type = …)` and one `where(…)`), an action, a priority, a recommendation, and an optional threshold. Deploy goes through the Detection Rules API v1 (`/idr/v1/rules`), converges a bound rule field by field, keeps the rule's RRN in deployment state, adopts by a marker line in the description during pull-request staging, and obsoletes the rule on `DELETION` and on `retire-staging`. Exclusions are inline in the `where` clause. LEQL keys and values are checked against Rapid7's own published JSON Schemas, one per event type.

## Motivation

Rapid7 SIEM is a cloud SIEM with its own query language and no way to manage detection content as code other than its own Terraform provider. Its users write custom rules in the console, one at a time. opentide's value there is the same as on the fourteen platforms it has: one rule file, checked offline, deployed per tenant, staged from a pull request, and tested.

Three things make Rapid7 a good next platform rather than a hard one:

- Rapid7 publishes the full OpenAPI of its Detection Rules API, the Log Search API, and a Terraform provider that drives the same API, so the requests can be written down before a tenant is reached.
- LEQL is small and documented in full: one `where` clause and a few aggregation clauses.
- Rapid7 normalises every source into a fixed list of event types and publishes a JSON Schema for each, so a query's keys and values can be checked exactly, more strictly than ASIM or CIM allow on Sentinel or Splunk.

## Research

Read on 2026-12-19, 2026-12-20 and again on 2026-12-24: on the 24th the two OpenAPI files, all 31 event-type schemas and the Terraform provider were byte-identical to the 19th and 20th.

### Products

| Product | What it holds | In this RFC |
|---------|---------------|-------------|
| SIEM (InsightIDR), custom detection rules | LEQL rules with an action, a priority, a threshold, ATT&CK techniques | yes: the platform |
| SIEM Log Search | LEQL searches over log sets | yes: the tenant check, `opentide query`, backtest, hunts |
| Rule exceptions | key-value or LEQL exceptions, one RRN each | no: exclusions are inline ([Exclusions](#exclusions)) |
| LEQL variables | `${name}` value lists shared by rules | later, as Splunk macros were ([RFC 0033](0033-splunk-search-macros.md)) |
| InsightConnect workflows | automation attached to a rule | later, through tenant modifiers |
| Hosted Velociraptor | VQL artifacts and hunts | no: its own platform and language, also self-hosted |
| Detection Library (attacker and user behaviour rules) | Rapid7's own rules | no: not authored content |
| Basic detection rules (Log Search tags) | the older alerting | no: no event type, no investigation, no ATT&CK |

### Transport and authentication

`https://{region}.api.insight.rapid7.com/idr/v1/` with the header `X-Api-Key`. Regions `us`, `us2`, `us3`, `eu`, `ca`, `au`, `ap` in the OpenAPI, and `aps2` and `me1` in the Terraform provider. The OpenAPI marks the API as a preview and defines the header `Accept-version: strong-force-preview` to acknowledge it. 100 requests a minute. Log Search is at `https://{region}.rest.logs.insight.rapid7.com`.

### Vendor methods used

| Call | Use |
|------|-----|
| `POST /rules/create` | create; answers the rule resource with its `rrn` |
| `GET /rules/{rrn}` | the read before an update, the read-back of deploy verification, the ownership check |
| `POST /rules/update` | `[{rrn, events}]`: `SET`, `ADD`, `REMOVE` on `name`, `description`, `recommendation`, `match_value`, `threshold`, `rule_action`, `priority_level`, `technique` |
| `DELETE /rules/{rrn}`, `POST /rules/{rrn}/restore` | obsolete, and restore a bound rule that comes back |
| `GET /rules?size=100&position=…` | the staging lookup by marker |
| `POST /rules/counts` | not used: it answers counts by rule set and action, not the quota, which is in every listing's `metadata.cdr` ([revisions](#revisions-before-acceptance)) |
| `POST /query/logs`, `GET /query/{id}` (Log Search) | `validate query --live`, `opentide query`, backtest |

### Limits

Thresholds up to 24 hours and 5,000 events, at most 3 `group_by` keys, 1 distinct-count key. Rapid7 throttles a rule past 10 detections a minute and suspends a rule with a `state` reason (`EXCESSIVE_MATCHES`, `UNBOUNDED_THRESHOLD`, `INVALID_VARIABLE_SUBSTITUTION`). Assessed rules are switched off after 7 days.

### The event-type schemas

31 JSON Schemas (draft 2020-12), linked from Rapid7's "Keys to use in your queries": 1,007 keys with a type, a format and a description, 47 keys with a closed list of values, 144 aliases, 78 keys Rapid7 fills in by user attribution. `source_json` and `custom_data` are open. They carry no licence.

### What the Terraform provider adds

Version 1.1.0 (2026-09-16, the latest on 2026-12-24) sends a threshold in an update as a JSON object (its update event's `new_value` is any JSON value), and evaluates rule test cases, payloads of `{context, data}` that must or must not match, through an API client whose endpoint path is not in its documentation. Its `TF_PROVIDER_RAPID7_HAR_DIR` setting records every call it makes, which is how a tenant's recordings can settle [Unresolved questions](#unresolved-questions).

## Detailed design

### 1. Affected specs

- New, draft: [specs/platforms/rapid7-1.0.md](../specs/platforms/rapid7-1.0.md), [specs/languages/leql-1.0.md](../specs/languages/leql-1.0.md).
- On acceptance: [platforms](../specs/platforms/index.md) (the matrix row), [exclusions](../specs/exclusions.md) (the mode row and the compiled filter), [validation](../specs/validation.md) (the codes), [deployment state](../specs/deployment-state.md) (the binding shape), SPECS.md, and goldens under `fixtures/exclusions/compiled/`.

### 2. Complete block

Every key, [fixtures/platforms/rapid7/rule-rapid7-complete-1.0.yaml](../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.yaml):

```yaml
configurations:
  rapid7:
    enabled: true
    schema: platform::rapid7::1.0
    status: PRODUCTION
    name: VPN password spray from one address
    action: investigation
    priority: critical
    recommendation: Block the source address at the VPN gateway and reset the accounts it reached.
    query: |
      from(event_type = ingress_auth)
      where(result ISTARTS-WITH "FAILED" AND service = "VPN")
    threshold:
      min: 20
      max: 100
      within: 10m
      group_by: [source_ip]
      count_by: [account]
```

`name` replaces the rule's name (`name`). `action` is `rule_action`. `priority` is `priority_level`. `query` is `match_value`. `threshold.min` and `max` are `threshold.condition`, `within` is `threshold.timespan`.

### 3. Minimal block

[fixtures/platforms/rapid7/rule-rapid7-minimal-1.0.yaml](../fixtures/platforms/rapid7/rule-rapid7-minimal-1.0.yaml): an alert on every match, its priority from the rule's severity.

```yaml
configurations:
  rapid7:
    schema: platform::rapid7::1.0
    status: PRODUCTION
    query: |
      from(event_type = process_start_event)
      where(process.exe_path ICONTAINS "rundll32.exe" AND process.cmd_line ICONTAINS-ALL ["comsvcs", "minidump"])
```

### 4. Block fields

| Field | Type | Required | Default | Vendor property |
|-------|------|----------|---------|-----------------|
| `query` | string | yes | — | `match_value` |
| `action` | `alert`, `investigation`, `notable`, `assess` | no | `alert` | `rule_action` |
| `priority` | `info`, `low`, `medium`, `high`, `critical` | no | from `response.alert_severity`, else `info` | `priority_level` |
| `recommendation` | string | no | — | `recommendation` |
| `threshold.min`, `threshold.max` | integer, 1 to 5,000 | one of them | — | `threshold.condition` |
| `threshold.within` | `<n>m` or `<n>h`, at most 24 hours | with a threshold | — | `threshold.timespan` |
| `threshold.group_by` | list, up to 3 keys | no | `[]` | `threshold.group_by` |
| `threshold.count_by` | list, 1 key | no | `[]` | `threshold.count_by` |

The shared keys are those of every block. There is no key for the techniques: they come from the rule.

### 5. Validation

| Code | Source | Trigger | Failing example | Invalid fixture |
|------|--------|---------|-----------------|-----------------|
| `rapid7_action` | Rapid7's `RuleAction` | an action outside the four | `action: page` | [rapid7_action.yaml](../fixtures/platforms/rapid7/invalid/rapid7_action.yaml) |
| `rapid7_priority` | the Terraform provider's action rules | a priority with `notable` or `assess`; `info` with `investigation` | `action: notable`, `priority: high` | [rapid7_priority.yaml](../fixtures/platforms/rapid7/invalid/rapid7_priority.yaml), [rapid7_priority_investigation.yaml](../fixtures/platforms/rapid7/invalid/rapid7_priority_investigation.yaml) |
| `rapid7_threshold` | Rapid7's threshold limits | neither `min` nor `max`; outside 1 to 5,000; `min` above `max` | `min: 50`, `max: 10` | [rapid7_threshold.yaml](../fixtures/platforms/rapid7/invalid/rapid7_threshold.yaml), [rapid7_threshold_range.yaml](../fixtures/platforms/rapid7/invalid/rapid7_threshold_range.yaml) |
| `rapid7_window` | Rapid7's threshold limits | not whole minutes or hours, or over 24 hours | `within: 2d` | [rapid7_window.yaml](../fixtures/platforms/rapid7/invalid/rapid7_window.yaml) |
| `rapid7_group_by` | the console | more than 3 keys | four keys | [rapid7_group_by.yaml](../fixtures/platforms/rapid7/invalid/rapid7_group_by.yaml) |
| `rapid7_count_by` | the console | more than 1 key | two keys | [rapid7_count_by.yaml](../fixtures/platforms/rapid7/invalid/rapid7_count_by.yaml) |
| `leql_rule_needs_from` | the provider: a rule has a `from` with an `event_type` | no `from(event_type = …)` | `where(…)` alone | [leql_rule_needs_from.yaml](../fixtures/platforms/rapid7/invalid/leql_rule_needs_from.yaml) |
| `leql_unknown_key` | the event type's schema | a key, in the query or in `group_by` and `count_by`, the event type lacks | `group_by: [src_ip]` on `ingress_auth` | the LEQL corpus |
| `rapid7_assess_expires` | Rapid7's assessment | `action: assess` (warning) | — | — |
| `rapid7_rule_quota` | the listing's `metadata.cdr` | no custom rules left; nothing is sent (deploy) | — | — |
| `rapid7_rule_stopped` | the rule's `state` | Rapid7 suspended the rule (deploy warning) | — | — |
| `rapid7_rule_adopted`, `rapid7_rule_duplicated`, `rapid7_rule_lookup_failed` | [RFC 0041](0041-pull-request-staging.md) | the staging lookup | — | — |

Every code of the language is in [the LEQL spec](../specs/languages/leql-1.0.md#diagnostics).

### 6. Derived fields

- `name`: the block's `name`, else the rule's.
- `description`: the rule's description, white space collapsed, a blank line, then `opentide: <uuid>`. The last line is the staging marker.
- `techniques`: the rule's `techniques`, duplicates removed.
- `priority_level`: `Informational` `INFO`, `Low` `LOW`, `Medium` `MEDIUM`, `High` `HIGH`, `Critical` `CRITICAL`, no severity `INFO`; a derived `INFO` on an investigation is `rapid7_priority`; none with `notable` or `assess`.

### 7. Request

The create for the complete block, `POST https://eu.api.insight.rapid7.com/idr/v1/rules/create` with `X-Api-Key`, `Content-Type: application/json` and `Accept-version: strong-force-preview` ([golden](../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.create.api.json)):

```json
{
  "name": "VPN password spray from one address",
  "description": "One source address fails to log in to the VPN as twenty or more different accounts within ten minutes.\n\nopentide: 00000000-0000-4000-8003-000000000137",
  "rule_action": "CREATES_INVESTIGATIONS",
  "priority_level": "CRITICAL",
  "recommendation": "Block the source address at the VPN gateway and reset the accounts it reached.",
  "techniques": [
    "T1110.003"
  ],
  "match_value": "from(event_type = ingress_auth)\nwhere(result ISTARTS-WITH \"FAILED\" AND service = \"VPN\")",
  "threshold": {
    "condition": "20..100",
    "timespan": "10m",
    "group_by": [
      "source_ip"
    ],
    "count_by": [
      "account"
    ]
  }
}
```

The other calls of the lifecycle, each a golden that `scripts/rapid7_reference.py` derives:

| Call | Golden |
|------|--------|
| update, after a read that differs in name, action, threshold and techniques: one `POST /rules/update` with `SET` events carrying `old_value`, then `REMOVE` and `ADD` per technique | [update](../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.update.api.json), from [the read](../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.remote.json) |
| disable: `SET rule_action OFF` | [disable](../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.disable.api.json) |
| delete: `DELETE /rules/{rrn}` | [delete](../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.delete.api.json) |
| a `PREVIEW` create: `TRACKS_NOTABLE_EVENTS`, no priority | [preview](../fixtures/platforms/rapid7/rule-rapid7-minimal-1.0.preview.api.json) |
| the staging lookup: the listing and the marker it matches | [lookup](../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.lookup.api.json) |

### 8. Tenant setup

```toml
[platform]
enabled = true
name = "Rapid7 SIEM"
description = "Custom detection rules of Rapid7 SIEM (InsightIDR), Europe."

[[tenants]]
name = "rapid7-eu"
description = "Rapid7 SIEM, eu region"
strategies = ["RELEASE"]
[tenants.setup]
region = "eu"
api_key = "$RAPID7_API_KEY"
```

`region` picks the host; `api_key` is an organisation or user key with rule write rights ([fixture](../fixtures/platforms/rapid7/tenant.toml)).

### 9. Deploy lifecycle

| Strategy | No binding | Binding |
|----------|------------|---------|
| `INERT` | nothing | nothing |
| `PREVIEW` | the lookup by marker, then a create with `notable` in place of `alert` or `investigation`, so a staging rule raises nothing | `GET`, then the update |
| `RELEASE`, `UNIVERSAL` | the lookup by marker, the quota, the create; the RRN recorded | `GET`, `restore` when obsolete, then the update, or `rule_unchanged` |
| `DISABLEMENT` | `external_id_missing` (warning) | `GET`, then `SET rule_action OFF` unless already off |
| `DELETION` | `external_id_missing` (warning) | `DELETE /rules/{rrn}`, then the binding removed |

| Answer | Outcome |
|--------|---------|
| `GET` `404` | recreated after a lookup by marker, or under `DISABLEMENT` and `DELETION` the binding removed |
| `400` on a write | `rapid7_rule_invalid` with Rapid7's message |
| `401`, `403` | `rapid7_tenant_unauthorized`: the tenant stops |
| `429` | waited out, at most three times |
| no answer or `5xx` on a create | `rapid7_create_unconfirmed`, never resent; the next run's lookup by marker finds it |

The plan, the dry run, and `--json`: `opentide deploy --dry-run` prints the plan per tenant (`create`, `update`, `disable`, `delete`) and compiles each rule, sending nothing; with `--json`, each request is `{method, path, body}`, the shape of the goldens. A dry run cannot know whether a bound rule drifted, so it shows the update as planned. After each write, deploy verification reads the rule back ([RFC 0034](0034-deploy-verification.md)).

### 10. Pull-request staging

Rapid7 assigns the RRN, so the platform adopts by marker, as [RFC 0041](0041-pull-request-staging.md) requires of every such platform.

- **Marker:** the last description line, `opentide: <uuid>`, already in every create and update.
- **Listing:** `GET /idr/v1/rules?size=100`, following `position` until an answer has none, matched client-side; `ceil(n / 100)` requests per tenant and run, cached. The server-side filter of `POST /rules/_search` on `description` and `rule_set` is used only once a recording shows it finds the same rules.
- **Outcomes:** none, the create; one, adopted (`rapid7_rule_adopted`); several, `rapid7_rule_duplicated`; a failed listing, `rapid7_rule_lookup_failed`, and nothing is created.
- **The inflight id record:** the RRN under `platforms.rapid7.<tenant>` of `.opentide/inflight/deployment/<uuid>.json`, and the change under `changes.rapid7.<tenant>`.
- **retire-staging:** `DELETE /idr/v1/rules/{rrn}` after the ownership check (the read holds the marker) and the release guard. Rapid7 obsoletes the rule; it stays restorable.

### 11. Exclusions

Inline, in the `where` clause: `where(<W>)` becomes `where((<W>) AND NOT ((E1) OR (E2)))`, so the filter lands before a threshold counts events, as on Exabeam and Datadog. `is` compiles to `F IIN ["v"]`, a list to `F IIN [...]`, `contains` and `starts_with` to `ICONTAINS` and `ISTARTS-WITH`, `ends_with` to a case-insensitive RE2 expression, `cidr` to `IP()`. Each condition is guarded with the presence test `F/` until a recording shows how `NOT` treats a missing key. Rapid7's own rule exceptions are not used: they are separate objects with their own RRN, and [exclusions](../specs/exclusions.md#modes-per-platform) keeps everything in the rule's body.

### 12. Query validation

A new engine crate, `opentide-leql`, on `opentide-parse`: a logos lexer, a hand-written grammar into a lossless rowan tree, an `.ungram`, a `KEYWORDS` table, three profiles (`rule`, `search`, `exception`), the codes of [the LEQL spec](../specs/languages/leql-1.0.md#diagnostics), and the catalogue generated from the 31 schemas. It is wired everywhere a language is: the registry, validate, the language server (diagnostics, highlighting, completion of event types, keys and closed values, hover with Rapid7's descriptions, quick fixes for a missing `AND`), YAML injection at `configurations.rapid7.query`, hunts with `system: rapid7`, `.leql` files.

`validate query --live` runs the `where` clause through Log Search over one minute of the event type's log sets. `opentide query` runs a `.leql` search. Backtest replays the threshold, grouping and distinct count on the events Log Search returns, so its result is `replayed`.

How it fits what opentide builds next:

- **The MIR (1.6.0).** A `rule` query lowers to a scan of its event type, a filter, and for a threshold a windowed aggregate with its group and distinct keys. A `search` query lowers its `groupby`, `calculate` and `having` to aggregates. LEQL joins "other languages" of the MIR backlog (opentidehq/opentide#4522) and is written against the MIR from the start, so it never needs a second pass.
- **Linting (1.7.0).** The lints of [RFC 0048](0048-linting.md) and [RFC 0044](0044-evasion-lints.md) run on the MIR, so LEQL gets them through its lowering. Its own lints (a key every event carries tested for presence, an alias where the key exists) are entries of the lint catalogue, not validation codes.
- **Query contracts (2.0.0).** A contract needs LEQL's semantics stated exactly: case, missing keys, regular expressions. Those are what the [Unresolved questions](#unresolved-questions) leave open, and the proof's differential tests need Log Search to compare with.
- **Rule unit tests ([RFC 0046](0046-rule-unit-tests.md), draft).** Rapid7's own rule test cases (`{context, data}` that must or must not match) are the live oracle for a LEQL rule's tests, once their endpoint is known.

### 13. Fixtures

| Fixture | What it proves |
|---------|----------------|
| `fixtures/platforms/rapid7/rule-rapid7-complete-1.0.yaml` | every key; equals the complete block above |
| `fixtures/platforms/rapid7/rule-rapid7-minimal-1.0.yaml` | the smallest block; priority from the severity |
| `fixtures/platforms/rapid7/tenant.toml` | the tenant the goldens deploy to |
| `fixtures/platforms/rapid7/*.api.json` | create, preview create, update, disable, delete, staging lookup |
| `fixtures/platforms/rapid7/rule-rapid7-complete-1.0.remote.json` | the read the update golden is derived from |
| `fixtures/platforms/rapid7/invalid/*.yaml` | one constraint each; the first line names its code |

`scripts/test_platform_rapid7.py` derives every golden with `scripts/rapid7_reference.py`, checks each invalid fixture fails with its code, that the spec's field table names every key, and that this RFC's blocks and create body are the fixtures.

### 14. Upgrade

None: a new platform and a new language. A workspace without a `rapid7` block is unchanged.

## Test plan

1. The specifications' tests above, on every pull request.
2. In opentide: the LEQL corpus gate (every example of Rapid7's LEQL reference, and the queries of SigmaHQ's InsightIDR backend), a fuzz target, throughput budgets, snapshots of every code.
3. Connector tests against cassettes recorded on a Rapid7 organisation: create, read, update, disable, obsolete, restore, counts, the listing, Log Search.
4. On that organisation, once: a pull-request run creates, a rerun adopts, closing the pull request retires; a `PREVIEW` rule raises no alert.
5. A differential test: the same queries through `opentide-leql` and through Log Search, which must agree on what parses.

## Drawbacks

- The Detection Rules API is marked as a preview, and Rapid7 says its behaviour may change. A change would be caught by deploy verification and the nightly cassettes, not prevented.
- No goldens are recorded yet. They are derived from the OpenAPI and the Terraform provider; the update encoding and the staging filter can still differ on a real organisation.
- The event-type schemas have no licence. Until Rapid7 grants one, opentide fetches them on the user's machine (`opentide catalogs sync rapid7`) instead of bundling them, and the offline key check needs that sync once.
- The quota of 200 custom rules caps a large catalogue; deploy refuses a create past it rather than failing half-way.

## Alternatives

- **Drive Rapid7's Terraform provider.** It handles rules, exceptions, overrides and variables, but it would make opentide depend on Terraform and its state for one platform, and it cannot be staged from a pull request by marker.
- **Rule exceptions for exclusions.** Native, but separate objects with their own lifecycle, against [exclusions](../specs/exclusions.md)' one-body rule.
- **Write only the `where` clause and add `from` at deploy.** Shorter, but opentide never rewrites a query on deploy, and the author would lose the event type the key check reads.
- **Velociraptor first.** Its VQL artifacts are endpoint hunts, not SIEM rules, and it is also self-hosted: a platform of its own, later.

## Unresolved questions

The list is kept in the specs, where it is normative: [rapid7-1.0, Not verified on a tenant](../specs/platforms/rapid7-1.0.md#not-verified-on-a-tenant), and the **(unverified)** readings of [leql-1.0](../specs/languages/leql-1.0.md). Each is settled by a Rapid7 organisation (a trial or a partner one) and one recorded run, for instance with the provider's `TF_PROVIDER_RAPID7_HAR_DIR`. Two more need Rapid7 itself:

1. The endpoint of the rule test cases the Terraform provider evaluates.
2. The licence of the event-type schemas.

## Revisions before acceptance

On 2026-12-25 the maintainer asked for a strict review of everything this RFC asserts, since nothing can be tried on a tenant, and left the decision to accept it with that review. Every claim was read again against the Detection Rules OpenAPI, the Log Search OpenAPI, the pages *Custom Detection Rules*, *Custom Detection Rules FAQ*, *Manage detections as code*, *Components for Building a Query*, the 31 schemas and the provider's documentation. The specs were corrected; what changed:

- **A read is not the create body.** `GET /rules/{rrn}` answers a `RuleResource`: the query is `rule.condition.value` (typed `LEQL`, or `COMPOSITE`, `IDS`, `UNAVAILABLE`), the techniques are objects with a `code` and `sub_techniques`. The draft's read fixture had the create's shape, so its update golden compared fields that are never read.
- **The stored query may be rewritten.** Rapid7's own example answers the event type quoted and the white space gone. Deploy compares queries by their LEQL tokens, or every deploy would re-send the query.
- **The quota is in the listing.** `POST /rules/counts` has no `cdr` member; every listing's required `metadata.cdr` has it. Rules that are off do not count, so a restore and a switch from `OFF` consume it too.
- **States.** `STOPPED`, `DEPRECATED` and `OBSOLETE` (also `obsolete: true`) are told apart, and a rule read back `invalid: true` fails its deploy.
- **Priority.** A derived `INFO` on an investigation is refused rather than raised to `LOW` in silence, and a rule with no severity derives `INFO`, the rule's own default (`Informational`), not `MEDIUM`.
- **The staging listing** reads `CDR` rules only, reads a rule listed without its description (the listing's example leaves it out), and is counted against a reported total.
- **Authentication.** The rules OpenAPI declares no security scheme; `X-Api-Key` rests on the Log Search OpenAPI and the provider. A user key across organisations is not supported.
- **Regions.** `aps2` and `me1` come from the provider only and have no documented Log Search host: their Log Search checks are `supported: false`.
- **The tenant check** scopes Log Search by its documented `event_type` filter after listing the logs, so "no logs of that type" is never read as a pass or a refusal.
- **Exclusions.** LEQL has no escapes inside quotes, so a value takes the quote style it does not contain, or is unsupported; `is` uses the documented `IIN` rather than `NOCASE` on a quoted value; IPv4 only.
- **LEQL.** Added `!==` and the `!>` family, quoted keys, binary `NOT`, `AND` before `OR`, `loose`, `limit` with several counts, `pctl` and `standarddeviation`, the `select` and `having` rules, and `leql_keyword_in_rule` (the FAQ refuses keyword search in rules). A value in a closed list only in another letter case is `leql_value_case` (warning), and a missing catalogue `leql_catalogue_not_synced` (info). `timeslice` is 1 to 200, not 1,000. Only `select` first is a documented order. The catalogue is synced, not bundled, and an unknown event type or key is a warning: the schemas leave their properties open and do not cover every event type.
- **Verification.** Both specs gain a Verification section: the decisions that can be proved for every input (the marker, the threshold condition, priority, the update events, the listing, the quota, quoting, addresses, lexing) are, through the shared kernels where they exist.

## References

- Rapid7, SIEM (InsightIDR) Detection Rules API v1, OpenAPI 3.0.1 (`docs.rapid7.com/_api/bifrost-api-v1.yaml`), last updated 2025-08-30.
- Rapid7, Log Search API (`docs.rapid7.com/_api/insightidr-log-search.yaml`).
- Rapid7, "Keys to use in your queries", and the 31 event-type JSON Schemas at `log-entry-schema.idr.insight.rapid7.com`.
- Rapid7, LEQL documentation: components for building a query.
- rapid7/terraform-provider-rapid7 1.1.0, resource `rapid7_siem_detection_rule`.
- SigmaHQ, pySigma InsightIDR backend.
