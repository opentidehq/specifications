---
spec: platform-rapid7
version: "0.1"
schema_id: platform::rapid7::1.0
status: draft
supersedes: null
---

# Rapid7 SIEM (`platform::rapid7::1.0`)

<Callout type="warn">
Draft, proposed by [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md). Nothing here is normative until the RFC is accepted. The requests are derived from Rapid7's published OpenAPI and its Terraform provider, not from a recorded organisation; what that leaves open is marked **(unverified)**.
</Callout>

## Summary

`configurations.rapid7` is one **custom detection rule** of Rapid7 SIEM (InsightIDR; Incident Command packages the same SIEM). Deploy creates, updates, switches off, and obsoletes it through the Detection Rules API v1 (`https://{region}.api.insight.rapid7.com/idr/v1/rules`), as every opentide platform deploys through its vendor's API.

A rule is one query in [LEQL](../languages/leql-1.0.md) (profile `rule`): `from(event_type = …)` and one `where(…)`. It has an action (what a match does), a priority, a recommendation, and an optional threshold over a window. The author writes the query and the response settings. Deploy derives the name, the description, the ATT&CK techniques and the default priority from the opentide rule, so those are not retyped.

Rapid7 assigns every rule an RRN at create time. That id is kept in [deployment state](../deployment-state.md).

Shared fields are defined in [platforms](index.md#shared-platform-block). Research, sources, and alternatives are in [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md).

## Requirements

- `query` MUST be present and MUST pass the LEQL check with profile `rule`: one `from(event_type = …)`, then one `where(…)` with a condition on at least one key.
- `action` MUST be one of `alert`, `investigation`, `notable`, `assess` (`rapid7_action`).
- `priority` MUST NOT be set with `notable` or `assess`, and MUST NOT be `info` with `investigation` (`rapid7_priority`).
- A `threshold` MUST have `min`, `max`, or both, each an integer from 1 to 5,000, with `min` not above `max` (`rapid7_threshold`); `within` MUST be a duration of whole minutes or hours, at most 24 hours (`rapid7_window`); `group_by` MUST have at most 3 keys (`rapid7_group_by`) and `count_by` at most 1 (`rapid7_count_by`).
- Every key in `group_by` and `count_by` MUST be a key of the query's event type (`leql_unknown_key`), as the query's own keys are.
- Deploy MUST send the query as written, trimmed. It MUST NOT rewrite it, except to add the filter of applicable [exclusions](#exclusions).
- The description MUST end with the marker line `opentide: <uuid>`, which pull-request staging finds the rule by.
- Deploy MUST keep the RRN in deployment state and MUST NOT bind a rule it finds by name.
- An update MUST read the rule first and send only the fields that differ, each with the value it read as `old_value`.

## Definition

### Block (Rapid7Config)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | The whole LEQL rule: `from(event_type = …)` then one `where(…)`. Sent as `match_value`. |
| `action` | string | optional | `alert` | What a match does: `alert` (`CREATES_ALERTS`), `investigation` (`CREATES_INVESTIGATIONS`), `notable` (`TRACKS_NOTABLE_EVENTS`), `assess` (`ASSESS_ACTIVITY`). `OFF` comes only from a `DISABLEMENT` status. |
| `priority` | string | optional | [derived](#priority) | `info`, `low`, `medium`, `high` or `critical`, sent as `priority_level`. Not used with `notable` or `assess`. |
| `recommendation` | string | optional | — | Advice shown on each detection. White space is collapsed. |
| `threshold` | [Rapid7Threshold](#threshold-rapid7threshold) | optional | — | Detect on the N-th match within a window, instead of on every match. |

The shared keys (`enabled`, `name`, `schema`, `status`, `tenants`, `flags`, `contributors`) are those of [every block](index.md#shared-platform-block). `name` replaces the rule's name on Rapid7.

### `threshold` (Rapid7Threshold)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `min` | integer | one of `min`, `max` | — | The first detection comes on the N-th matching event, 1 to 5,000. |
| `max` | integer | one of `min`, `max` | — | The last detection comes on the N-th matching event, 1 to 5,000. |
| `within` | string | yes | — | The window, `<n>m` or `<n>h`, at most `24h`. Sent as `timespan`. |
| `group_by` | list[string] | optional | `[]` | Up to 3 keys: a separate window for each distinct set of values. |
| `count_by` | list[string] | optional | `[]` | One key: count distinct values instead of events. |

`min` and `max` are sent as one `condition`, `"<min>..<max>"`, either side empty when absent (`"20.."`, `"..5"`).

### Priority

When `priority` is absent it comes from the rule's `response.alert_severity`: `Informational` is `INFO`, `Low` `LOW`, `Medium` `MEDIUM`, `High` `HIGH`, `Critical` `CRITICAL`; no severity is `MEDIUM`. With `investigation`, a derived `INFO` is sent as `LOW`, because Rapid7 opens no investigation at `INFO`. With `notable` and `assess` no priority is sent: Rapid7 does not apply one.

### Constraints

| Code | Trigger |
|------|---------|
| `rapid7_action` | `action` is not one of the four values |
| `rapid7_priority` | an unknown priority; any priority with `notable` or `assess`; `info` with `investigation` |
| `rapid7_threshold` | neither `min` nor `max`; a count outside 1 to 5,000; `min` above `max` |
| `rapid7_window` | `within` is not whole minutes or hours, or is over 24 hours |
| `rapid7_group_by` | more than 3 keys |
| `rapid7_count_by` | more than 1 key |

### Advisories

| Code | Level | Trigger |
|------|-------|---------|
| `rapid7_assess_expires` | warning | `action: assess`. Rapid7 switches an assessed rule off after 7 days and files an assessment report, so the next deploy finds it `OFF` and sets it back. |

### Compiled body

`POST /idr/v1/rules/create`, with the headers `X-Api-Key: <api_key>`, `Content-Type: application/json` and `Accept-version: strong-force-preview` (Rapid7 marks the API as a preview and asks callers to acknowledge it with this header). Keys in this order, absent ones left out:

| Key | Value |
|-----|-------|
| `name` | the block's `name`, else the rule's `name` |
| `description` | the rule's `description` with white space collapsed, a blank line, then `opentide: <uuid>` (the rule's `metadata.uuid`, lower case) |
| `rule_action` | from `action`; `OFF` under `DISABLEMENT`; `TRACKS_NOTABLE_EVENTS` under `PREVIEW` for `alert` and `investigation` |
| `priority_level` | [priority](#priority); left out where no priority applies |
| `recommendation` | the block's `recommendation`, white space collapsed |
| `techniques` | the rule's `techniques`, duplicates removed, in order |
| `match_value` | `query`, trimmed, with the [exclusions](#exclusions) filter when one applies |
| `threshold` | `{condition, timespan, group_by, count_by}` |

The answer is the rule resource; its `rrn` is recorded. Golden: [rule-rapid7-complete-1.0.create.api.json](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.create.api.json).

### Update

There is no call that replaces a rule. Deploy reads the rule (`GET /idr/v1/rules/{rrn}`), compares the owned fields (`name`, `description`, `recommendation`, `rule_action`, `priority_level`, `match_value`, `threshold`) and the techniques with the compiled body, and sends one `POST /idr/v1/rules/update` with `[{rrn, events}]`: a `SET` per owned field that differs, with `old_value` the value it read and `new_value` the compiled one, then a `REMOVE` per technique the rule has and the body does not, then an `ADD` per technique the body has and the rule does not. Nothing differs: no call, `rule_unchanged`. `threshold` is sent as a JSON object, as the Terraform provider sends it (**(unverified)**: the OpenAPI types `new_value` as a string). Whether Rapid7 rejects an update whose `old_value` no longer matches is **(unverified)**; deploy sends it so that it can. Golden: [rule-rapid7-complete-1.0.update.api.json](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.update.api.json), from the read [rule-rapid7-complete-1.0.remote.json](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.remote.json).

### Tenant setup

| Key | Type | Required | Default | Description |
|-----|------|----------|---------|-------------|
| `region` | string | yes | — | `us`, `us2`, `us3`, `eu`, `ca`, `au`, `ap`, `aps2` or `me1`: the host `{region}.api.insight.rapid7.com`. |
| `api_key` | string | yes | — | An organisation or user API key with rule write rights, usually `$RAPID7_API_KEY`. |

### Deploy

| Strategy | No binding | Binding |
|----------|------------|---------|
| `INERT` | nothing | nothing |
| `PREVIEW` | lookup by marker, then create with `notable` in place of `alert` or `investigation` | `GET`, then the update |
| `RELEASE`, `UNIVERSAL` | lookup by marker, then `POST /rules/counts` and the create; the RRN is recorded | `GET`, then the update; `POST /rules/{rrn}/restore` first when the rule is obsolete |
| `DISABLEMENT` | `external_id_missing` (warning) | `GET`, then `SET rule_action OFF` unless already off |
| `DELETION` | `external_id_missing` (warning) | `DELETE /rules/{rrn}` (Rapid7 obsoletes the rule), then the binding is removed |

Before a create, `POST /rules/counts` reads the organisation's custom-rule quota (`cdr.remaining`); none left is `rapid7_rule_quota` and nothing is sent. A rule Rapid7 has suspended (`state` other than `ACTIVE`, with a reason such as `EXCESSIVE_MATCHES` or `UNBOUNDED_THRESHOLD`) is `rapid7_rule_stopped` (warning, naming the reason). The client keeps to 100 requests a minute and waits out a `429`. After each write, deploy verification reads the rule back ([RFC 0034](../../rfcs/0034-deploy-verification.md)).

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run, and a rule it created is never created a second time. Rapid7 assigns the rule id, so the platform **adopts by marker**.

**The marker.** The last line of the rule's description, `opentide: <uuid>`, which every create and update already sends. A match is that whole line, exact, lower case.

**The listing.** `GET /idr/v1/rules?size=100`, then `&position=<position>` from each answer, until an answer has no `position`. The marker is matched client-side. Rapid7's search (`POST /rules/_search`) can filter on `description` (`LIKE`, `FULL_TEXT`) and on `rule_set` (`CDR`, the custom rules), and it is used only once a recording shows that it finds every rule the listing finds **(unverified)**. Requests per tenant: one listing per run, `ceil(n / 100)` requests for `n` rules (the Detection Library's rules included, until the filter is verified), made when the first rule without a binding needs it and cached for the run. More than 100,000 rules, or an answer that is not a list of rules, is `rapid7_rule_lookup_failed`. Golden: [rule-rapid7-complete-1.0.lookup.api.json](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.lookup.api.json).

| Lookup | Result | Code |
|--------|--------|------|
| None | the create, and its RRN recorded | none |
| One | adopted: bound to that RRN, then treated as a rule with a binding | `rapid7_rule_adopted` (log record at WARNING) |
| More than one | the rule fails, naming every RRN | `rapid7_rule_duplicated` |
| The listing fails | the rule fails and is never created | `rapid7_rule_lookup_failed` |

**The inflight id record.** A pull or merge request run records the RRN of a rule it created or adopted in `.opentide/inflight/deployment/<uuid>.json`, under `platforms.rapid7.<tenant>`, and under `changes.rapid7.<tenant>` the change that holds it, as [deployment state](../deployment-state.md#pull-request-staging) says.

**Retiring a closed pull request.** `opentide deploy retire-staging` deletes a binding no open or merged change holds, after the ownership check (no shard and no other record binds the RRN, and the rule read holds this rule's marker) and the release guard of [deployment state](../deployment-state.md#the-release-tenant-guard). The delete is `DELETE /idr/v1/rules/{rrn}`. Rapid7 obsoletes rather than erases a rule, so a retired rule stays restorable in the console and does not count against the quota **(unverified)**.

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline.
- **Target:** the `where(…)` clause: `where(<W>)` becomes `where((<W>) AND NOT ((E1) OR (E2)))`. The filter lands before the threshold groups or counts events.
- **Operators:** `is` is `F = NOCASE("v")`; a list `F IIN ["v", …]`; `contains`, `starts_with` `F ICONTAINS "v"`, `F ISTARTS-WITH "v"`; `ends_with` `F = /.*v$/i` with `v` escaped for RE2; `cidr` `F = IP(v)`. Numbers and booleans compare with `=`.
- **Missing fields:** whether `NOT (F ICONTAINS "v")` keeps an event without `F` is **(unverified)**; until a recording settles it, each condition is written `(F/ AND …)`, so an event without the key is not excluded.
- **Not used:** Rapid7's rule exceptions, a separate object with its own RRN: [exclusions](../exclusions.md#modes-per-platform) keeps everything an exclusion adds in the rule's own body.

### Query validation

`opentide validate` checks `query` with the [LEQL](../languages/leql-1.0.md) engine, profile `rule`, and its keys and values against the event type's catalogue. `validate query --live` runs the `where(…)` clause through Log Search over the last minute of the event type's log sets: a parse error or an unknown `${variable}` comes back as a refusal; nothing is claimed about the threshold.

## Relationships

- [platforms](index.md): the shared block and the capability matrix.
- [LEQL](../languages/leql-1.0.md): the language of `query`.
- [deployment state](../deployment-state.md): the RRN, the inflight id record, `retire-staging`.
- [exclusions](../exclusions.md): the inline filter.
- [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md): research and decisions.

## Defaults & overrides

| Key | Default | Override |
|-----|---------|----------|
| `action` | `alert` | the block |
| `priority` | from `response.alert_severity`, else `medium` | the block |
| `name` | the rule's `name` | the block |
| `threshold` | none: every match detects | the block |

## Examples

The complete block, [fixtures/platforms/rapid7/rule-rapid7-complete-1.0.yaml](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.yaml):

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

## History

| Version | Date | Change |
|---------|------|--------|
| 0.1 | 2026-12-24 | Draft with [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md). |
