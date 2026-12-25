---
spec: platform-rapid7
version: "1.0"
schema_id: platform::rapid7::1.0
status: normative
supersedes: null
---

# Rapid7 SIEM (`platform::rapid7::1.0`)

<Callout type="warn">
**Maturity: beta.** Accepted with [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md) and written from Rapid7's published sources alone: the Detection Rules API v1 OpenAPI (last updated 2025-08-30), the Log Search OpenAPI, the SIEM documentation and the Terraform provider `rapid7/rapid7` 1.1.0. No request has been sent to a Rapid7 organisation. Every statement that rests on an inference rather than on one of those sources is marked **(unverified)** and listed under [Not verified on a tenant](#not-verified-on-a-tenant). The platform leaves beta by a spec update once a recording settles that list.
</Callout>

## Summary

`configurations.rapid7` is one **custom detection rule** of Rapid7 SIEM (InsightIDR; Incident Command packages the same SIEM). Deploy creates, updates, switches off, and obsoletes it through the Detection Rules API v1 (`https://{region}.api.insight.rapid7.com/idr/v1/rules`).

A rule is one query in [LEQL](../languages/leql-1.0.md) (profile `rule`): `from(event_type = …)` and one `where(…)`. It has an action (what a match does), a priority, a recommendation, and an optional threshold over a window. The author writes the query and the response settings. Deploy derives the name, the description, the ATT&CK techniques and the default priority from the opentide rule.

Rapid7 assigns every rule an RRN at create time. That id is kept in [deployment state](../deployment-state.md).

Shared fields are defined in [platforms](index.md#shared-platform-block). Research and alternatives are in [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md).

## Requirements

- `query` MUST pass the LEQL check with profile `rule`. Rapid7 requires a `from` clause with an event type and a `where` clause with a condition on at least one key (Terraform provider, `logic.leql`), and refuses keyword search and implicit `AND` in rule logic (Custom Detection Rules FAQ).
- `action` MUST be one of `alert`, `investigation`, `notable`, `assess` (`rapid7_action`).
- A priority MUST NOT be set with `notable` or `assess`, and the priority sent with `investigation` MUST NOT be `INFO`, whether written or derived (`rapid7_priority`). The provider documents priority as not applicable to the first two and `LOW` to `CRITICAL` for investigations.
- A `threshold` MUST have `min`, `max`, or both, each an integer from 1 to 5,000, with `min` not above `max` (`rapid7_threshold`); `within` MUST be whole minutes or hours, at most 24 hours (`rapid7_window`); `group_by` MUST have at most 3 keys (`rapid7_group_by`) and `count_by` at most 1 (`rapid7_count_by`). The limits are those of the Custom Detection Rules page.
- Deploy MUST send the query as written, trimmed. It MUST NOT rewrite it, except to add the filter of applicable [exclusions](#exclusions).
- The description MUST end with the marker line `opentide: <uuid>`, which pull-request staging finds the rule by.
- Deploy MUST keep the RRN in deployment state and MUST NOT bind a rule it finds by name.
- An update MUST read the rule first and send only the fields that differ, each with the value it read as `old_value`.
- Deploy MUST NOT create, restore, or switch on a rule when the organisation's custom-rule quota has none left (`rapid7_rule_quota`).
- Maturity: **beta**. `opentide info` MUST list the platform as beta, and every `validate` and `deploy` run that touches a Rapid7 block MUST say so once (`platform_beta`), as for every beta platform.
- Every decision this spec calls proved MUST be proved as [Verification](#verification) says, and the rest held by the fixtures.

## Definition

### Block (Rapid7Config)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | The whole LEQL rule: `from(event_type = …)` then one `where(…)`. Sent as `match_value`. |
| `action` | string | optional | `alert` | What a match does: `alert` (`CREATES_ALERTS`), `investigation` (`CREATES_INVESTIGATIONS`), `notable` (`TRACKS_NOTABLE_EVENTS`), `assess` (`ASSESS_ACTIVITY`). `OFF` comes only from a `DISABLEMENT` status. Rapid7's own default when the field is left out is `CREATES_INVESTIGATIONS` (OpenAPI `RuleAction`); deploy always sends it. |
| `priority` | string | optional | [derived](#priority) | `info`, `low`, `medium`, `high` or `critical`, sent as `priority_level`. Not used with `notable` or `assess`. Rapid7's `INHERITED` is never sent. |
| `recommendation` | string | optional | — | Advice shown on each detection. White space is collapsed. |
| `threshold` | [Rapid7Threshold](#threshold-rapid7threshold) | optional | — | Detect on the N-th match within a window, instead of on every match. |

The shared keys (`enabled`, `name`, `schema`, `status`, `tenants`, `flags`, `contributors`) are those of [every block](index.md#shared-platform-block). `name` replaces the rule's name on Rapid7.

### `threshold` (Rapid7Threshold)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `min` | integer | one of `min`, `max` | — | The first detection comes on the N-th matching event, 1 to 5,000. |
| `max` | integer | one of `min`, `max` | — | The last detection comes on the N-th matching event, 1 to 5,000. |
| `within` | string | yes | — | The window, `<n>m` or `<n>h`, at most `24h`. Sent as `timespan`, in the form of Rapid7's examples (`24h`, `5m`). |
| `group_by` | list[string] | optional | `[]` | Up to 3 keys: a separate window for each distinct set of values. |
| `count_by` | list[string] | optional | `[]` | One key: count distinct values instead of events. |

`min` and `max` are sent as one `condition`, `"<min>..<max>"`, either side empty when absent (`"20.."`, `"..5"`), as the OpenAPI's example `"..5"` writes it. Rapid7 throttles every custom rule to 10 detections a minute, whatever the threshold.

### Priority

When `priority` is absent it comes from the rule's `response.alert_severity`: `Informational` is `INFO`, `Low` `LOW`, `Medium` `MEDIUM`, `High` `HIGH`, `Critical` `CRITICAL`; no severity is `INFO`, since `Informational` is the rule's default ([rule-1.0](../objects/rule-1.0.md)), as Datadog and Elastic read it. With `notable` and `assess` no priority is sent. With `investigation`, a derived `INFO` is `rapid7_priority`: the author sets `priority` rather than deploy raising it on its own.

### Constraints

| Code | Trigger |
|------|---------|
| `rapid7_action` | `action` is not one of the four values |
| `rapid7_priority` | an unknown priority; any priority with `notable` or `assess`; `info` with `investigation`, written or derived |
| `rapid7_threshold` | neither `min` nor `max`; a count outside 1 to 5,000; `min` above `max` |
| `rapid7_window` | `within` is absent, not whole minutes or hours, or over 24 hours |
| `rapid7_group_by` | more than 3 keys |
| `rapid7_count_by` | more than 1 key |

Keys in `group_by` and `count_by` are checked against the event type's catalogue like the query's own keys ([LEQL](../languages/leql-1.0.md#catalogues)).

### Advisories

| Code | Level | Trigger |
|------|-------|---------|
| `rapid7_assess_expires` | warning | `action: assess`. Rapid7 switches an assessed rule off after 7 days and files an assessment report, so the next deploy finds it `OFF` and sets it back. |

### Compiled body

`POST /idr/v1/rules/create`, with the headers `X-Api-Key: <api_key>`, `Content-Type: application/json` and `Accept-version: strong-force-preview`. The OpenAPI declares no security scheme; `X-Api-Key` is the header of Rapid7's platform keys, as the Log Search OpenAPI (`x-api-key`) and the Terraform provider send it. `Accept-version` acknowledges that Rapid7 marks the API as a preview whose behaviour "might change at any time". Keys in this order, absent ones left out:

| Key | Value |
|-----|-------|
| `name` | the block's `name`, else the rule's `name` |
| `description` | the rule's `description` with white space collapsed, a blank line, then `opentide: <uuid>` (the rule's `metadata.uuid`, lower case) |
| `rule_action` | from `action`; `OFF` under `DISABLEMENT`; `TRACKS_NOTABLE_EVENTS` under `PREVIEW` for `alert` and `investigation` |
| `priority_level` | [priority](#priority); left out where no priority applies |
| `recommendation` | the block's `recommendation`, white space collapsed |
| `techniques` | the rule's `techniques`, then those inherited through `detection_model`, as [datadog-1.0](datadog-1.0.md) reads them; duplicates removed, in order, as T-codes (`T1110`, `T1110.003`) |
| `match_value` | `query`, trimmed, with the [exclusions](#exclusions) filter when one applies |
| `threshold` | `{condition, timespan, group_by, count_by}` |

The answer is the rule resource (`RuleResource`); its `rrn` is recorded. A rule created through the API names no log or log set: the console's choice of logs within an event type has no field in `CreateCustomRule`, so the rule reads every log of its event type **(unverified)**. Golden: [rule-rapid7-complete-1.0.create.api.json](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.create.api.json).

### Reading a rule

`GET /idr/v1/rules/{rrn}` answers a `RuleResource`, not the create body. Deploy reads it as follows, and reads no other key:

| Compared as | Read from |
|-------------|-----------|
| `name`, `description`, `recommendation`, `rule_action`, `priority_level` | `rule.<key>`; an absent `description` or `recommendation` is empty |
| `match_value` | `rule.condition.value`, only when `rule.condition.type` is `LEQL` |
| `threshold` | `rule.threshold`: only `condition`, `timespan`, `group_by` and `count_by`, an absent list read as `[]`; `dynamic_priority_levels` and any other key are not opentide's |
| techniques | the `code` of each `rule.techniques[]` and of each of its `sub_techniques[]`. A parent whose sub-technique the compiled body holds counts as held: Rapid7 may answer `T1110.003` nested under `T1110` **(unverified)**, and deploy never removes the parent of a technique it sends |
| state | `obsolete`, `invalid`, `state.value` and `state.reason` |

A rule whose `condition.type` is not `LEQL` (`COMPOSITE`, `IDS`, `UNAVAILABLE`), or whose answer lacks `rrn` or `rule`, is `rapid7_rule_unreadable`: the rule fails and nothing is written to it.

**The query as read.** Rapid7's own example answers `from(event_type = "process_start_event")where(osType = "example")`: the event type quoted and the white space gone, so Rapid7 may store the query in another form than it was sent **(unverified)**. Deploy therefore compares the read and the compiled query by their LEQL tokens: white space between tokens does not count, nor do quotes around the event type of the `from` clause. Two queries with the same tokens are equal, and no `SET match_value` is sent. A query that does not parse is compared as text.

### Update

There is no call that replaces a rule. Deploy reads the rule, compares the owned fields and the techniques with the compiled body, and sends one `POST /idr/v1/rules/update` with `[{rrn, events}]`: a `SET` per owned field that differs, in the order of the compiled body, with `old_value` the value it read and `new_value` the compiled one, then a `REMOVE` per technique the rule has and the body does not, then an `ADD` per technique the body has and the rule does not. Nothing differs: no call, `rule_unchanged`. A field the block no longer sets is compared too: a removed `recommendation` is `SET` to `""`, and a removed `threshold` is `SET` with `new_value` `null` **(unverified)**; a priority that no longer applies (`notable`, `assess`) is left as read, since Rapid7 does not apply it. Golden: [rule-rapid7-complete-1.0.update.api.json](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.update.api.json), from the read [rule-rapid7-complete-1.0.remote.json](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.remote.json), whose query differs from the compiled one only in form and so is not sent.

- `threshold` is sent as a JSON object, as the Terraform provider sends it; the OpenAPI types `new_value` and `old_value` as strings **(unverified)**.
- Whether Rapid7 rejects an update whose `old_value` no longer matches is **(unverified)**; deploy sends it so that it can.
- The answer is the list of updated `RuleResource`s; deploy verification reads the rule again rather than trusting it.

### Tenant setup

| Key | Type | Required | Default | Description |
|-----|------|----------|---------|-------------|
| `region` | string | yes | — | `us`, `us2`, `us3`, `eu`, `ca`, `au` or `ap` (the OpenAPI), or `aps2` or `me1` (the Terraform provider): the host `{region}.api.insight.rapid7.com`. |
| `api_key` | string | yes | — | An organisation API key with rule write rights, usually `$RAPID7_API_KEY`. |

The Log Search OpenAPI names hosts for the first seven regions only. On `aps2` and `me1` the tenant check, `opentide query` and backtests are `supported: false` with the reason, never guessed at a host. A user key that reaches several organisations is not supported: which organisation such a key writes to is not documented.

### Deploy

| Strategy | No binding | Binding |
|----------|------------|---------|
| `INERT` | nothing | nothing |
| `PREVIEW` | lookup by marker, then the quota, then create with `notable` in place of `alert` or `investigation` | read, then the update |
| `RELEASE`, `UNIVERSAL` | lookup by marker, then the quota, then the create; the RRN is recorded | read; restore first when the rule is obsolete; then the update |
| `DISABLEMENT` | `external_id_missing` (warning) | read, then `SET rule_action OFF` unless already off |
| `DELETION` | `external_id_missing` (warning) | `DELETE /rules/{rrn}` (Rapid7 obsoletes the rule), then the binding is removed |

**Obsolete rules.** A read with `obsolete: true` or `state.value` `OBSOLETE` is restored with `POST /rules/{rrn}/restore` before the update, then read again: the restore answers no body.

**The quota.** Rapid7 allows 200 custom rules an organisation by default, and rules that are off do not count (Custom Detection Rules FAQ). The quota is in every rule listing's `metadata.cdr` (`limit`, `used`, `remaining`), which `RuleMetadata` requires; `POST /rules/counts` does not carry it. Deploy reads it from the run's first listing, and counts down each create, restore and update from `OFF` to another action that the run makes. Such a write when nothing remains is `rapid7_rule_quota`, and nothing is sent. Whether an obsoleted rule still counts is **(unverified)**; the listing's `remaining` decides.

**Suspended and invalid rules.** A rule whose `state.value` is `STOPPED` or `DEPRECATED` is `rapid7_rule_stopped` (warning, naming the value and its `reason`, such as `EXCESSIVE_MATCHES`). Rapid7 suspends a rule that harms its detection system; deploy updates its fields but does not try to start it. A rule read back with `invalid: true` after a write is `rapid7_rule_invalid`: the rule's deploy fails. What makes Rapid7 mark a rule invalid is not documented.

The client keeps to 100 requests a minute (the OpenAPI's rate limit) and waits out a `429`. After each write, deploy verification reads the rule back ([RFC 0034](../../rfcs/0034-deploy-verification.md)) and compares it as [Reading a rule](#reading-a-rule) says.

| Code | Level | When |
|------|-------|------|
| `rapid7_rule_quota` | error | a create, restore or switch-on with no custom rule left |
| `rapid7_rule_stopped` | warning | the rule is `STOPPED` or `DEPRECATED` |
| `rapid7_rule_invalid` | error | the rule reads back `invalid: true` |
| `rapid7_rule_unreadable` | error | the rule's condition is not LEQL, or the answer lacks `rrn` or `rule` |

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run, and a rule it created is never created a second time. Rapid7 assigns the rule id, so the platform **adopts by marker**.

**The marker.** The last line of the rule's description, `opentide: <uuid>`, which every create and update sends. A match is the last line that is not blank, with white space trimmed, exact and lower case, as opentide's shared marker reader reads every platform's description marker.

**The listing.** `GET /idr/v1/rules?size=100`, then `&position=<position>` from each answer, until an answer's `position` is null or absent (OpenAPI). Only rules with `rule_set` `CDR` are read: a library rule (`DR`) is never opentide's. The listing's own example leaves `rule.description` out, so a `CDR` rule listed without a description is read with `GET /rules/{rrn}` before its marker is matched. When an answer carries `metadata.rule_counts.total`, the listing is counted as [deployment state](../deployment-state.md#adoption) counts a listing that reports a total: every RRN once, against the largest total seen. Requests per tenant: `ceil(n / 100)` for `n` rules, plus one per `CDR` rule listed without a description, made when the first rule without a binding needs it and cached for the run. Rapid7's search (`POST /rules/_search`, filter `rule_set IN [CDR]`) is used only once a recording shows that it finds every rule the listing finds **(unverified)**. Golden: [rule-rapid7-complete-1.0.lookup.api.json](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.lookup.api.json).

| Lookup | Result | Code |
|--------|--------|------|
| None | the quota, the create, and its RRN recorded | none |
| One | adopted: bound to that RRN, then treated as a rule with a binding | `rapid7_rule_adopted` (log record at WARNING) |
| More than one | the rule fails, naming every RRN | `rapid7_rule_duplicated` |
| The listing fails, is not a list of rules, passes 100,000 rules, or its count disagrees with its total | the rule fails and is never created | `rapid7_rule_lookup_failed` |

Whether an obsoleted rule appears in the listing is **(unverified)**. If it does, a rerun adopts and restores it; if not, a rerun after a delete creates a new rule, and the old one stays obsolete.

**The inflight id record.** A pull or merge request run records the RRN of a rule it created or adopted in `.opentide/inflight/deployment/<uuid>.json`, under `platforms.rapid7.<tenant>`, and under `changes.rapid7.<tenant>` the change that holds it, as [deployment state](../deployment-state.md#pull-request-staging) says.

**Retiring a closed pull request.** `opentide deploy retire-staging` deletes a binding no open or merged change holds, after the ownership check (no shard and no other record binds the RRN, and the rule read holds this rule's marker) and the release guard of [deployment state](../deployment-state.md#the-release-tenant-guard). The delete is `DELETE /idr/v1/rules/{rrn}`. Rapid7 obsoletes rather than erases the rule: the documentation keeps deleted custom rules restorable in the console.

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline.
- **Target:** the `where(…)` clause: `where(<W>)` becomes `where((<W>) AND NOT ((E1) OR (E2)))`. The filter lands before the threshold groups or counts events.
- **Missing fields:** what `NOT` does with an event that lacks the key is not documented **(unverified)**, so every condition is written `(F/ AND …)`: `F/` is LEQL's documented test that a key is present, and an event without the key is never excluded.
- **Operators:** `is` is `F IIN ["v"]`; a list `F IIN ["v", …]`; `contains` `F ICONTAINS "v"`; `starts_with` `F ISTARTS-WITH "v"`; `ends_with` `F = /.*v$/i`, `v` escaped for RE2 and `/` written `\/`, so it holds whether Rapid7 anchors a key's regular expression or not; `cidr` `F = IP(a.b.c.d/n)` for IPv4 only. Numbers compare with `=`. `IIN` and the `I` operators are documented as case-insensitive, as an exclusion's `is` is.
- **Quoting.** A LEQL string has no escape for its own quote: a backslash inside quotes is literal (`where(path="C:\Windows")`). A value is written in double quotes when it holds no `"`, else in single quotes when it holds no `'`, else in triple quotes when it holds no `'''` and does not end with `'`; any other value is `exclusion_unsupported`, as is an IPv6 `cidr`.
- **Not used:** Rapid7's rule exceptions, a separate object with its own RRN: [exclusions](../exclusions.md#modes-per-platform) keeps everything an exclusion adds in the rule's own body.

### Query validation

`opentide validate` checks `query` with the [LEQL](../languages/leql-1.0.md) engine, profile `rule`, and its keys and values against the event type's catalogue.

`validate query --live` asks Log Search, never the rules API:

1. `GET /management/logs` lists the organisation's logs. No log whose `event_type` equals the rule's event type, case-insensitively, is `rapid7_live_no_logs` (warning): the check did not run. Log Search documents a log's `event_type` as free text (its examples are `FIREWALL`, `TRAFFIC`), so whether it uses the rule's event-type names is **(unverified)**.
2. `POST /query/logs` with `event_type: [<type>]`, `leql.statement` the rule's `where(…)` clause, and `leql.during.time_range` `last 1 min`, then the documented polling of `/query/{id}`. An answer with results, even none, passes. A `400` is a refusal with Rapid7's message; the OpenAPI does not say that a statement it cannot parse is a `400` rather than another answer **(unverified)**. Nothing is claimed about the threshold.

Golden: [rule-rapid7-complete-1.0.live.api.json](../../fixtures/platforms/rapid7/rule-rapid7-complete-1.0.live.api.json).

### Verification

The platform is beta, so what can be proved is proved: a proof holds for every input whether or not a tenant was ever reached. Each item names its kernel where one exists ([verus](https://github.com/opentidehq/opentide/blob/development/.agents/skills/verus/SKILL.md)); a new kernel is added to that table.

| # | Decision | What is proved |
|---|----------|----------------|
| R1 | The marker reader | it returns the uuid exactly when the description's last line is `opentide: <uuid>` in lower case, and the writer's output always reads back to its uuid |
| R2 | The threshold `condition` | `"<min>..<max>"` reads back to the same `min` and `max`, each side empty exactly when absent; the 1 to 5,000 and `min ≤ max` checks equal the constraint table |
| R3 | The window | `within` is read by the durations kernel; `rapid7_window` exactly when the minutes are not whole or exceed 1,440 |
| R4 | Priority | a total function of action, `priority` and severity; never a priority with `notable` or `assess`, never `INFO` sent with `investigation` |
| R5 | The update events | a `SET` exactly for each owned field that differs, `old_value` the value read; `REMOVE` and `ADD` exactly the two differences of the technique sets, each once; applying the events to the read gives the compiled body; no events exactly when the two are equal |
| R6 | The listing | through `paging::Census`: no RRN counted twice, and a lookup that adopts or creates only after a listing read whole |
| R7 | The quota | a create, restore or switch-on is sent only while the count read, less the run's own writes, is above zero; the count never underflows |
| R8 | Exclusion quoting | through the escape kernel: the chosen quotes read back to the value, and `exclusion_unsupported` exactly when no quote style fits |
| R9 | Exclusion CIDR | an IPv4 address of four octets 0 to 255 and a prefix 1 to 32, else `exclusion_unsupported` |

Held by fixtures and tests, not proved, because they mirror the vendor (rule 5): the field table, the request shapes, the reading of a `RuleResource`, the order of the deploy calls.

### Not verified on a tenant

The statements this spec marks **(unverified)**, in one place, each settled by one recorded call:

1. Whether Rapid7 stores and answers the query in another form than it was sent.
2. Whether `POST /rules/update` takes `threshold` as an object, and clears it with `null`.
3. Whether a sub-technique reads back nested under its parent.
4. Whether an update with a stale `old_value` is refused.
5. Whether a rule created through the API reads every log of its event type.
6. Whether obsoleted rules are listed, and whether they count against the quota.
7. Whether `POST /rules/_search` with `rule_set IN [CDR]` finds every custom rule.
8. Whether a log's `event_type` in Log Search uses the rule's event-type names.
9. Whether Log Search answers a statement it cannot parse with `400`.
10. What `NOT` does with an event that lacks the key.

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
| `priority` | from `response.alert_severity`, else `info` | the block |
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
| 1.0 | 2026-12-25 | Normative, maturity beta, with [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md) accepted. Corrected against the sources at acceptance: a read is a `RuleResource` (`rule.condition.value`, technique objects), compared by LEQL tokens; the quota is in the listing's `metadata.cdr`, not `/rules/counts`, and is checked before restores and switch-ons too; `STOPPED`, `DEPRECATED`, `OBSOLETE` and `invalid` are told apart; a derived `INFO` on an investigation is refused rather than raised, and no severity derives `INFO` (the rule's default) rather than `MEDIUM`; the staging listing reads `CDR` rules only, fetches a missing description, and counts against a reported total; exclusions use `IIN` and a quote style that needs no escape; the tenant check scopes Log Search by event type; aps2 and me1 have no Log Search host; a threshold is compared by its four keys, a removed `threshold` or `recommendation` is cleared, the parent of a sent sub-technique is never removed, and techniques include the detection model's; Verification and Not verified on a tenant. |
| 0.1 | 2026-12-24 | Draft with [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md). |
