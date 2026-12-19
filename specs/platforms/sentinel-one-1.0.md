---
spec: platform-sentinel-one
version: "1.5"
schema_id: platform::sentinel_one::1.0
status: normative
supersedes: null
---

# SentinelOne (`platform::sentinel_one::1.0`)

## Summary

`configurations.sentinel_one` is a SentinelOne STAR rule. The detection text is [S1QL 2.0](../languages/s1ql-1.0.md), either one query (`Single Event`) or an ordered set of queries (`Correlation`). Query validation is supported, offline by the S1QL engine and live through SentinelOne's PowerQuery endpoint ([Query validation](#query-validation)). SentinelOne assigns the remote rule id; opentide stores it per tenant in [deployment state](../deployment-state.md).

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

- Every rule query (`condition.single_event.query` and each `condition.correlation.sub_queries[].query`) MUST be S1QL 2.0 ([s1ql-1.0](../languages/s1ql-1.0.md), profile `rule`): one filter expression with no pipes. Deploy always sends `queryLang: "2.0"`, and there is no `query_lang` field. A query with an S1QL 1.0 (Deep Visibility) operator fails static validation (`s1ql_legacy_operator`); a 2.0 body that holds one is accepted by the console and matches nothing ([RFC 0035](../../rfcs/0035-sentinelone-s1ql-language.md)).
- STAR rule creation (`POST /web/api/v2.1/cloud-detection/rules`) is the authority on whether a query is valid. The offline engine and the `--live` PowerQuery run are checks that approximate it ([Query validation](#query-validation)).
- Static validation MUST require `condition`, and `condition.type` MUST be `Single Event` or `Correlation`.
- `condition.single_event` and `condition.correlation` MAY both be omitted and still validate. Deploy MUST fail unless the object that matches `type` is present.
- A correlation block MUST include `entity`, `match_in_order`, `time_window`, and at least the `sub_queries` list. Each sub-query MUST include `query` and `matches_required`.
- `response` and `details` MAY be omitted.
- `time_window`, when set, SHOULD use an `Nm` or `Nh` duration (`5m`, `1h`). Deploy converts those suffixes to minutes.
- `cool_off`, when set, SHOULD use the same `Nm` or `Nh` duration. The current deployer tests the value with `is str`, which is never true for a string instance, so a duration string is passed through unconverted. Aligning that comparison is an implementation fix; it does not change this field.
- The block MUST NOT contain `rule_id_bundle`, `rule_id`, or `rule_id::<tenant>`. Each fails `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `condition` | [SentinelOneCondition](#condition-sentinelonecondition) | yes | — | Single-event or correlation query. |
| `response` | [SentinelOneResponse](#response-sentineloneresponse) | optional | null | Threat verdict and network quarantine. Omitted means neither action is sent. |
| `details` | [SentinelOneDetails](#details-sentinelonedetails) | optional | null | Overrides for name, description, severity, and expiration. |

The rule is scoped to the tenant's `site_id` when that is set, otherwise to `account_id`.

### `condition` (SentinelOneCondition)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | yes | `Single Event` or `Correlation`. |
| `single_event` | object | optional | Required at deploy when `type` is `Single Event`. |
| `correlation` | object | optional | Required at deploy when `type` is `Correlation`. |
| `cool_off` | string | optional | Renotify window (`30m`, `1h`). Intended to become `renotifyMinutes`, sent as `data.coolOffSettings.renotifyMinutes` (the plural member; see [Deploy](#deploy)). The current deployer does not convert it; see Requirements. |

`single_event`:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `query` | string | yes | S1QL 2.0 ([s1ql-1.0](../languages/s1ql-1.0.md)). Multiline. Sent as `queryType: events`, `queryLang: "2.0"`. |

`correlation`:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `entity` | string | yes | Entity the sub-queries correlate on (`host`, `user`, …). |
| `match_in_order` | boolean | yes | Whether sub-queries must match in list order. |
| `time_window` | string | yes | Correlation window (`1h`, `30m`). |
| `sub_queries` | list[object] | yes | Each item has `query` (S1QL 2.0, profile `rule`) and `matches_required` (int). |

A correlation rule is sent as `queryType: correlation`, `queryLang: "2.0"`. A sub-query is at most 8,192 characters, and one that opens with `!` is accepted and misbehaves (`s1ql_subquery_too_long`, `s1ql_subquery_leading_not`).

### `response` (SentinelOneResponse)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `treat_as_threat` | false \| `Malicious` \| `Suspicious` | yes | `false` is sent as `UNDEFINED`. |
| `network_quarantine` | boolean | yes | Quarantine the endpoint from the network. |

Both fields are required when `response` is present. Omitting `response` omits both actions.

### `details` (SentinelOneDetails)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | optional | STAR rule name. Deploy uses the Tide rule `name` when omitted. |
| `description` | string | optional | STAR description. Deploy uses the Tide rule `description` when omitted. |
| `severity` | string | optional | Sent as the STAR severity string. When omitted, deploy maps `response.alert_severity`: `Informational` and `Low` become `Low`; `Medium`, `High`, and `Critical` keep those names. |
| `expiration` | string | optional | When set, the rule is `Temporary` and this value is the expiration. When omitted, the rule is `Permanent`. |

A `details.severity` value is sent as written. It does not pass through the `response.alert_severity` map.

### Query validation

Three checks look at a rule query. They do not agree, and only the first is the authority.

| Check | What it is | What it misses |
|-------|-----------|----------------|
| STAR rule creation | `POST /web/api/v2.1/cloud-detection/rules` with `queryLang: "2.0"`, which deploy runs. It accepts or refuses the rule, and the rule type's own limits apply | Nothing the console enforces. It cannot be run without writing a rule, so opentide has no dry run of it |
| Offline, `opentide validate` and `opentide validate query` | The [S1QL 2.0 engine](../languages/s1ql-1.0.md) under the `rule` profile, with no tenant, credentials, or network. It checks the `.s1ql` query file too | Whether the rule matches, and whether the console accepts it. It reports the forms SentinelOne's measurements show are refused or never match, and never an unknown field |
| `--live`, `opentide validate query --platform sentinel_one --live` | A PowerQuery run, `POST /web/api/v2.1/dv/events/pq`, over the rule's query as an initial filter. An S1QL 2.0 body is exactly a PowerQuery initial filter, so it checks the same expression | What STAR refuses and PowerQuery takes: shortcut fields (`#hash`, `#cmdline`) and pipes, which the offline engine reports; the correlation limits (a sub-query's length, the number of sub-queries, `matchesRequired`) and each rule type's own limits. Rows returned, or none, say nothing about a rule's firing. It is not STAR rule creation, and a pass of it is not one |

An offline check MUST NOT be reported as a tenant check, and a `--live` pass MUST NOT be reported as STAR rule creation accepting the rule.

A `response.procedure.searches[]` entry with `system: sentinel_one` is PowerQuery (an S1QL 2.0 initial filter and `| command` stages), the language of `opentide query --platform sentinel_one` ([rule-1.1](../objects/rule-1.1.md)). opentide has no offline PowerQuery engine in 1.5.0: such a hunt is not checked offline, and MUST NOT be reported as checked.

### Deploy

| Block status strategy | SentinelOne result |
|-----------------------|--------------------|
| `DISABLEMENT` | Update the bound remote rule with STAR status `Disabled`; without a binding, report `external_id_missing` and make no HTTP call. |
| `DELETION` | `DELETE /web/api/v2.1/cloud-detection/rules` with `{"filter": {"ids": [<id>]}}`, then the read the [drift read-back](#drift-read-back) makes, after every `DELETE`. The console answers a filter naming an id it does not hold with `400` `Could not find rule with id: <id>`, and its `200` counts in `data.affected` a rule it only disabled (one still activating, or an `Active` one); the notes say to list the ids again and delete those still listed ([SentinelOne's notes on its API](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/skills/mgmt-console-api/references/detection-rules.md), 2026-12-17). A read is clean when it is a `2xx` whose `data` holds no item for the id (no `errors`, no next page). After a `200` whose `affected` is not `0` (or that does not say): a clean read removes the binding (the rule was deleted); a read that still holds the rule sends the `DELETE` again and reads again, three passes at most; still held after the third, the rule fails (`the console still lists the rule (<status>) after 3 deletes`) and keeps the binding. After a `400`, a `404`, or a `200` with `affected` `0`: a clean read makes the rule `skipped`, already gone ([deployment](../deployment.md)), unless an earlier pass's `200` matched it (then it was deleted), and removes the binding. A read answered otherwise (a `404` included), or a rule still held after a `DELETE` that did not match it, fails the rule with the `DELETE`'s answer and what the read showed, and keeps the binding; so does a `DELETE` answered any other status, with no read. Without a binding, report `external_id_missing`. |
| any other | STAR status `Active`. Update when a binding exists; otherwise create and durably record the returned id. |

The cool-off is the member `coolOffSettings` (plural) of `data`, `{"renotifyMinutes": <n>}`, on both the create `POST` and the update `PUT`; the singular `coolOffSetting` is no member and a console may drop it, leaving the rule alerting with no cool-off ([opentide#3599](https://github.com/opentidehq/opentide/issues/3599)). Sources, SentinelOne's own (the console's `/api-doc/` is behind a sign-in; 2026-12-17): [Management Console API reference, Custom Detection Rule](https://github.com/Sentinel-One/ai-siem/blob/bdb9d16b982b37bb42059439c462a08cd92233fa/plugins/s1-secops-skills/skills/mgmt-console-api/references/tags/Custom_Detection_Rule.md) (`PostRuleSchema`), which takes `coolOffSettings` in `data`; [detection rules notes](https://github.com/Sentinel-One/ai-siem/blob/bdb9d16b982b37bb42059439c462a08cd92233fa/plugins/s1-secops-skills/skills/powerquery/references/detection-rules.md) (`data.coolOffSettings.renotifyMinutes`, create and read-back verified by SentinelOne); [detection-as-code example](https://github.com/Sentinel-One/detection-as-code/blob/f5b1adeae44be4a78df58b80a00641ca8b963ed1/detections/events/full-example-events-rule.yaml.example) (`coolOffSettings: {renotifyMinutes: 60}`).

The binding is the tenant's entry under `sentinel_one` in `.opentide/states/deployment/<uuid>.json`, a canonical decimal string. A create is refused when the shard directory is gitignored or the run cannot persist state. The decision order and codes are in [deployment-state.md](../deployment-state.md#deploy-decisions).

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET /web/api/v2.1/cloud-detection/rules?ids=<id>`, one id, the STAR rule id from deployment state; the collection and the `ids` filter deploy and `opentide doctor --live` already use. An id that does not parse as a 64-bit integer is refused before any request (`unreadable`).
- **Answer.** `{data: [...], errors, pagination: {nextCursor}}`. The rule is the one item of `data` whose `id` is the bound id, compared as text (`id` may be a string or a whole number; never as a float, since ids are near 1.9e18). The item holds the members deploy writes (`name`, `description`, `severity`, `status`, `queryType`, `queryLang`, `s1ql`, `expirationMode`, `expiration`, `networkQuarantine`, `treatAsThreat`, `coolOffSettings`, `correlationParams`) the scope id it sits in (`accountId`, `siteId` or `groupId`) and its parents' ids (a site rule carries its account), beside members SentinelOne writes (`id`, `createdAt`, `updatedAt`, `creator`, `creatorId`, `lastAlertTime`, `generatedAlerts`, `scope`, `accountName`, `siteName`, `groupName`), which are not compared.
- **Verdict.** The update `PUT` replaces `data` whole, so each written member is compared both ways, a `null` being a member left out, and any other member the read holds with a value is `drifted` (`coolOffSetting`, the singular, which is no member of the rule, opentide#3599). The scope id must be the one the deploy's `filter` names, and a parent's id is not compared; a rule moved to another scope, a narrower one included (into a site or group under the written account), is `drifted`. A compiled body whose `filter` does not name exactly one id in exactly one of `accountIds`, `siteIds` and `groupIds`, or a disable whose `data.status` is not `Disabled`, is never in sync: `drifted`, noted `no_field_identified`.
- **Not found.** A `2xx` whose `data` holds no item with the id, with no `errors` and no next page, is `missing`: the filtered list answered. A `404` whose `errors[].detail` or `errors[].title` names the id (a whole-number match) is `missing`. Any other `404` is `not_reached`. A body that is not that envelope, an item without a readable id, two items for the id, the id beside a non-empty `errors`, or an absent id beside an error or a next page, is `unreadable`, never `in_sync`.
- **Disablement.** A rule expected disabled is in sync when held with `status: Disabled` and otherwise unchanged. This spec does not say what a disable does to a rule that is gone, so an absent rule is `missing` under `DISABLEMENT` too ([drift](../drift.md#the-expectation)). Under `DELETION` a rule is in sync only when absent, and `lingering` while held.
- **Unverified.** The API reference is behind a sign-in and no recording holds a read: that `ids=` filters to the one id and answers the envelope above; that an unknown id answers `200` with an empty `data` rather than a `404`; the `404` body; whether a list without a scope filter answers rules of every scope the token reaches (a rule it omits reads `missing`, never `in_sync`); members the read holds beyond those deploy writes.

The fixtures of this read-back are synthetic. It is implemented in opentide#3629 but not qualified, and the platform's `drift` capability stays `no`.

## Relationships

- [platforms](index.md) — shared fields and external ids
- [deployment-state.md](../deployment-state.md) — where the STAR rule id is stored
- [rule-1.0.md](../objects/rule-1.0.md) — parent object
- [s1ql-1.0.md](../languages/s1ql-1.0.md) — the language of the rule queries
- [validation.md](../validation.md) — offline and live query validation

## Defaults & overrides

| Field | Default |
|-------|---------|
| Rule name and description | Tide rule `name` and `description` |
| Severity | mapped from `response.alert_severity` |
| Expiration | `Permanent` |
| `treat_as_threat: false` | sent as `UNDEFINED` |
| Scope | tenant `site_id`, else `account_id` |

## Examples

Single event:

```yaml
configurations:
  sentinel_one:
    enabled: true
    schema: platform::sentinel_one::1.0
    status: STAGING
    condition:
      type: Single Event
      single_event:
        query: |
          event.type = 'Process Creation' AND tgt.process.name contains 'cmd.exe'
      cool_off: 30m
    response:
      treat_as_threat: Suspicious
      network_quarantine: false
    details:
      severity: High
```

Correlation:

```yaml
condition:
  type: Correlation
  correlation:
    entity: host
    match_in_order: true
    time_window: 1h
    sub_queries:
      - query: event.type = 'Process Creation'
        matches_required: 1
      - query: event.type = 'File Modification'
        matches_required: 1
```

Fixture: [fixtures/platforms/sentinel-one.yaml](../../fixtures/platforms/sentinel-one.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-09-30 | Initial field contract from the SentinelOne configuration model and deployer. |
| 1.1 | 2026-10-16 | `rule_id_bundle` and the `rule_id::<tenant>` alias are removed and fail `external_id_in_rule`. Deploy reads and writes the STAR rule id in [deployment state](../deployment-state.md); `DISABLEMENT` and `DELETION` without a binding report `external_id_missing` ([RFC 0010](../../rfcs/0010-deployment-external-ids.md)). Schema id unchanged. |
| 1.2 | 2026-12-13 | [Drift read-back](#drift-read-back): the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified, for [drift](../drift.md) 1.4 (opentide#3629, not qualified; fixtures synthetic). |
| 1.3 | 2026-12-17 | `DELETION`: a `DELETE` answered `400` (the console's `Could not find rule with id`), `404`, or `200` with `affected` `0` is read back (`GET ?ids=`); only a `2xx` that does not hold the rule is `skipped`, already gone, and removes the binding; any other read fails the rule and keeps it ([opentide#3849](https://github.com/opentidehq/opentide/issues/3849)). A `200` `DELETE` is read back too, since the console may count in `affected` a rule it only disabled: a rule still held is deleted again, three passes at most, then fails and keeps the binding. Unverified: the `400`'s words and the disable-only delete, from SentinelOne's notes and not a recording; how many passes a live console needs. Schema id unchanged. |
| 1.4 | 2026-12-17 | The cool-off member is `coolOffSettings` (plural), not `coolOffSetting`, in the deploy body and the drift read-back, with SentinelOne's citations ([opentide#3599](https://github.com/opentidehq/opentide/issues/3599), [opentide#3979](https://github.com/opentidehq/opentide/pull/3979)). A tenant holding the singular is `drifted`. The drift fixtures follow (`cool_off_as_plural_name` became `cool_off_as_singular_name`). Schema id unchanged. |
| 1.5 | 2026-12-19 | The rule queries are [S1QL 2.0](../languages/s1ql-1.0.md), the language of a STAR rule body deployed with `queryLang: "2.0"`; S1QL 1.0 is not allowed and the block has no `query_lang` field. [Query validation](#query-validation): STAR rule creation is the authority; the offline S1QL engine and the `--live` PowerQuery run approximate it, and the run misses what STAR refuses and PowerQuery takes. A `system: sentinel_one` hunt is PowerQuery. The two examples and the fixture are in 2.0 syntax ([RFC 0035](../../rfcs/0035-sentinelone-s1ql-language.md), [specifications#67](https://github.com/opentidehq/specifications/issues/67)). Schema id unchanged. |
