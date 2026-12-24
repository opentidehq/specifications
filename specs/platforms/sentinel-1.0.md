---
spec: platform-sentinel
version: "1.9"
schema_id: platform::sentinel::1.0
status: normative
supersedes: null
---

# Microsoft Sentinel (`platform::sentinel::1.0`)

## Summary

`configurations.sentinel` is a Microsoft Sentinel scheduled analytics rule, or a near-real-time (NRT) rule when `scheduling.nrt` is true. The detection text is KQL. Query validation is supported. The analytics rule id sent to Sentinel is the rule's `metadata.uuid`.

Shared fields (`enabled`, `name`, `schema`, `status`, `flags`, `tenants`, `contributors`) are defined in [platforms](index.md#shared-platform-block).

## Requirements

- Static validation MUST require `query`, `scheduling`, and `alert`.
- `query` MUST be non-blank KQL.
- `scheduling` MAY omit `frequency`, `lookback`, and `nrt` and still validate.
- `alert` MAY be an empty object and still validate. `suppression` defaults to `false`. `create_incident` defaults to `true`.
- The Sentinel loader treats a missing `scheduling` or `alert` as an empty object, and it drops keys it does not map. Static validation still requires both objects and rejects unknown keys.
- `grouping`, `entities`, `exclusions`, `template`, and `trigger` MAY be omitted and still validate.
- Deploy of a non-NRT rule MUST fail when `scheduling.frequency` or `scheduling.lookback` is missing.
- Deploy MUST fail when `grouping` is missing, and MUST fail when `grouping.alert` is missing.
- Deploy MUST fail when `alert.suppression` is boolean `true`. The value MUST be `false` or a duration string.
- Every duration (`scheduling.frequency`, `scheduling.lookback`, `alert.suppression`, `grouping.alert.grouping_lookback`) MUST be ISO 8601 or shorthand ([Durations](#durations)). Deploy MUST fail on a duration in neither form. Static validation accepts any string.
- When `grouping.alert.enabled` is true, deploy MUST fail when `grouping.alert.grouping_lookback` is missing.
- `scheduling.nrt: true` MUST deploy an NRT rule and MUST NOT require `frequency`, `lookback`, or `trigger`.
- Each `alert.techniques` entry MUST be an [ATT&CK v18](#attck-techniques) technique or sub-technique id. Static validation MUST reject any other value, including an id that a later ATT&CK release added. The `att&ck` vocabulary does not constrain this field.
- Deploy MUST send parent technique ids in the Sentinel `techniques` property and sub-technique ids in `subTechniques`. It MUST NOT send a sub-technique id in `techniques`.
- The ids deploy sends MUST be `alert.techniques` when the block sets it (an empty list counts as unset), and the rule's resolved techniques (its objective's, from the `att&ck` vocabulary) otherwise. The two MUST NOT be merged. `alert.tactics`, when set, MUST be sent; otherwise the tactics MUST be those of the techniques sent.
- Deploy MUST NOT send an id outside [ATT&CK v18](#attck-techniques). A resolved id that a later ATT&CK release added MUST be sent as the v18 id it replaced; a sub-technique with none as its v18 parent, or as its newer parent's v18 replacement. An id with no v18 equivalent, a retired id with no successor, and an id Sentinel does not know MUST be left out. An implementation SHOULD warn once per rule for each id it maps or leaves out, naming what is sent instead.
- A block MUST have at most 10 `entities`, each with at most three `mappings`, and at most 20 keys in `alert.custom_details` ([Limits](#limits)). Static validation MUST reject a block past a limit.

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | KQL. Multiline. Compiled with the applicable [exclusions](#exclusions) before deploy. |
| `scheduling` | [SentinelScheduling](#scheduling-sentinelscheduling) | yes | — | Run cadence, or NRT. |
| `alert` | [SentinelAlert](#alert-sentinelalert) | yes | — | Alert and incident presentation. |
| `grouping` | [SentinelGrouping](#grouping-sentinelgrouping) | optional | null | Event grouping and incident grouping. Required at deploy. |
| `entities` | list[[SentinelEntityMapping](#entities-sentinelentitymapping)] | optional | null | Entity mappings from result columns. |
| `exclusions` | list[[entry](../exclusions.md#the-entry)] | optional | null | What is expected and not alerted on ([Exclusions](#exclusions)). |
| `template` | [SentinelTemplate](#template-sentineltemplate) | optional | null | Analytics-rule template this rule was built from. |
| `trigger` | [SentinelTrigger](#trigger-sentineltrigger) | optional | null | Result threshold. Ignored when `scheduling.nrt` is true. |

### `scheduling` (SentinelScheduling)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `nrt` | boolean | optional | null | `true` deploys `kind: NRT` and skips frequency, lookback, and trigger. |
| `frequency` | string | optional | null | [Duration](#durations): ISO 8601, or shorthand converted to ISO 8601. How often a scheduled rule runs (`PT1H`). Required at deploy unless `nrt` is true. |
| `lookback` | string | optional | null | [Duration](#durations): ISO 8601, or shorthand converted to ISO 8601. Query window (`PT2H`). Required at deploy unless `nrt` is true. |

Deploy sends `frequency` as Sentinel `queryFrequency` and `lookback` as `queryPeriod`.

### `alert` (SentinelAlert)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `title` | string | optional | null | Alert display-name format. Empty leaves the Sentinel default. The rule `name` is still the analytics-rule display name. |
| `description` | string | optional | null | Alert description format. |
| `severity` | string | optional | null | Sentinel severity. When omitted, deploy uses `response.alert_severity`. `Critical` is sent as `High`. |
| `suppression` | string \| boolean | optional | `false` | `false` disables suppression and sends a one-hour duration. A [duration](#durations), ISO 8601 or shorthand, enables suppression for that long. Boolean `true` fails deploy. |
| `create_incident` | boolean | optional | `true` | Whether a firing alert opens an incident. |
| `tactics` | list[string] | optional | null | Sentinel tactic names (the ARM `AttackTactic` enum), sent when set; an empty list counts as unset. Left out, the tactics are those of the techniques that are sent: each `att&ck` stage maps to the tactic of the same name. Stealth, Defense Impairment, and the ICS Evasion tactic map to `DefenseEvasion`. A stage with no Sentinel tactic is dropped. |
| `techniques` | list[string] | optional | null | [ATT&CK v18](#attck-techniques) technique and sub-technique ids, the ATT&CK version Sentinel is aligned to. A sub-technique is sent in `subTechniques` and its parent in `techniques`. Sent when set; an empty list counts as unset. Left out, the techniques of the rule's objective are sent. |
| `custom_details` | list[CustomDetail] | optional | null | Extra alert properties. |
| `dynamic_properties` | list[DynamicProperty] | optional | null | Column-driven alert properties. |

`custom_details[]`:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `key` | string | yes | Alert property name. |
| `column` | string | yes | Result column. |

`dynamic_properties[]`:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `property` | string | yes | Sentinel alert property. `Tactics` and `Severity` are sent as the tactics and severity column overrides. Any other value is an alert dynamic property. |
| `column` | string | yes | Result column. |

### `grouping` (SentinelGrouping)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `event` | string | yes | — | Sentinel `aggregationKind`. `SingleAlert` groups events into one alert. `AlertPerResult` emits one alert per row. |
| `alert` | [SentinelAlertGrouping](#groupingalert-sentinelalertgrouping) | optional | null | Incident grouping. Required at deploy. |

### `grouping.alert` (SentinelAlertGrouping)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enabled` | boolean | yes | — | Group alerts into one incident. |
| `reopen_closed_incidents` | boolean | optional | null | Reopen a matching closed incident. Deploy sends `false` when omitted. |
| `grouping_lookback` | string | optional | null | [Duration](#durations): ISO 8601, or shorthand converted to ISO 8601. Required at deploy when `enabled` is true. When `enabled` is false and this is omitted, deploy sends `PT1H`. |
| `matching` | string | optional | null | Sentinel matching method. Deploy sends `AllEntities` when omitted. |
| `group_by_entities` | list[string] | optional | null | Entity types used when matching is selective. |
| `group_by_alert_details` | list[string] | optional | null | Alert-detail fields used when matching is selective. |
| `group_by_custom_details` | list[string] | optional | null | Custom-detail keys used when matching is selective. |

### `entities[]` (SentinelEntityMapping)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `entity` | string | yes | Sentinel entity type (`Account`, `Host`, `IP`, `URL`, …). |
| `mappings` | list[Mapping] | yes | Column bindings for that entity. |

`mappings[]`:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `identifier` | string | yes | Entity identifier (`Name`, `Address`, …). |
| `column` | string | yes | Result column. |

### Limits

Static validation applies the limits Microsoft documents for an analytics rule. Each is an error.

| Code | Rule | Path |
|------|------|------|
| `sentinel_entity_mapping_limit` | `entities` has at most 10 mappings. | `entities` |
| `sentinel_entity_mapping_limit` | Each entity mapping has at most three identifiers in `mappings`. | `entities.<N>.mappings` |
| `sentinel_custom_details_limit` | `alert.custom_details` has at most 20 keys. A repeated key counts once, as ARM's `customDetails` is a map. | `alert.custom_details` |

Sources, read 2026-12-24: Microsoft Learn, [entity mapping](https://learn.microsoft.com/en-us/azure/sentinel/map-data-fields-to-entities) ("up to 10 entity mappings in a single analytics rule", "up to three identifiers for a given entity mapping"), [custom details](https://learn.microsoft.com/en-us/azure/sentinel/surface-custom-details-in-alerts) ("up to 20 custom details in a single analytics rule"), and [service limits](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-service-limits). Unverified: the answer ARM gives a rule past a limit. The 2 KB limit on the custom details of one alert depends on the values a run returns, so static validation does not check it.

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline.
- **Target:** KQL, after `query`: one `| where not((E1) or (E2))`.
- **Operators:** all five. `=~`, `in~`, `contains`, `startswith` and `endswith` ignore case in KQL.
- **`raw`:** stages that keep rows (`| where …`), with `let`. The form before this version (`query`, `tenant`) is `exclusion_invalid`: see [Upgrade](../exclusions.md#upgrade).
- **Missing fields:** a missing string is empty and matches no condition. A number or an address can be null, and `not(null)` is null, which `where` drops: the comparison is in `coalesce(…, false)`, so the row stays. `ipv4_is_in_any_range` returns null for text that is not an IPv4 address. Sources: Microsoft Learn, [null values](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values) and [ipv4_is_in_any_range()](https://learn.microsoft.com/en-us/kusto/query/ipv4-is-in-any-range-function).
- **Fields:** a column of the query's result. `a.b` reads a property of a dynamic column, compared as text through `tostring()`.
- **Goldens:** [sentinel.yaml](../../fixtures/exclusions/compiled/sentinel.yaml).

### `template` (SentinelTemplate)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `uuid` | string | yes | Sentinel alert-rule template name. |
| `version` | string | yes | Version of the alert-rule template the rule follows. |

### `trigger` (SentinelTrigger)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `operator` | string | yes | Sentinel trigger operator. |
| `threshold` | int | yes | Sentinel trigger threshold. |

Sent only for scheduled rules. Omitted on NRT rules.

### ATT&CK techniques

Microsoft Sentinel is aligned to the MITRE ATT&CK framework, version 18 (Microsoft, "Understand security coverage by the MITRE ATT&CK framework"). The ids `alert.techniques` accepts are therefore Sentinel's own, not the `att&ck` vocabulary's, which follows the current ATT&CK release: every technique and sub-technique of the ATT&CK 18.1 Enterprise, Mobile, and ICS matrices that is neither revoked nor deprecated, as MITRE publishes them in its STIX data ([mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data), `{enterprise,mobile,ics}-attack-18.1.json`). ATT&CK 18.0 has the same ids. An implementation MAY bundle the list; it MUST NOT read it from the `att&ck` vocabulary.

An id that a later ATT&CK release added is not accepted, even when it replaced a v18 id: `T1685` (ATT&CK v19) replaced `T1562`, `T1562.001`, and `T1562.006`, which are the ids to write here. An implementation SHOULD name the replaced v18 ids when it rejects such an id, following revocations through every hop. An id ATT&CK retired before v18 (`T1086`, PowerShell) is not accepted either; an implementation SHOULD name the v18 id that replaced it (`T1059.001`), when there is one.

Deploy splits the ids it sends. The Sentinel `techniques` property takes `T####` ids only, so a sub-technique is sent in `subTechniques` and its parent in `techniques`:

| Ids | `techniques` | `subTechniques` |
|-----|--------------|-----------------|
| `T1556.009` | `T1556` | `T1556.009` |
| `T1556`, `T1556.009`, `T1078.004` | `T1556`, `T1078` | `T1556.009`, `T1078.004` |
| `T1059` | `T1059` | omitted |

The ids deploy sends are `alert.techniques` when the block sets it, and the rule's resolved techniques (its objective's, from the `att&ck` vocabulary) otherwise; the two are never merged. `alert.tactics`, when set, is sent; otherwise the tactics are those of the ids sent.

A resolved id newer than v18 is sent as the v18 id it replaced (`T1685.002` sends `T1562.008`). A sub-technique with no replacement is sent as its v18 parent (`T1027.018` sends `T1027`), or as its newer parent's v18 replacement (`T1685.007` sends `T1562`). An id with no v18 equivalent, a retired id with no successor, and an id Sentinel does not know are left out. The parents in `techniques` and the derived tactics are taken from what is sent. For a newer parent (`T1685`), the warning SHOULD list where its sub-techniques map in v18.

### Durations

ISO 8601 is the documented form of every Sentinel duration (`PT1H`, `PT30M`, `P1D`, `P1DT2H`), and the form templates and examples use. Sentinel durations are whole weeks, days, hours, minutes, and seconds; years, months, and fractions are not supported.

Shorthand is also accepted: single-unit (`30m`, `1h`, `1d`) or compound (`1h10m`, `1d2h`, `2m30s`). It is the shorthand grammar of [Elastic Security](elastic-1.0.md#durations): whole numbers with the lower-case units `d`, `h`, `m`, and `s`, in that order, each at most once. A shorthand value is the same duration as its ISO 8601 form (`1h10m` is `PT1H10M`). Deploy converts every duration to ISO 8601 before it reaches Sentinel, so the API never receives shorthand.

| Written | Sent |
|---------|------|
| `PT1H` | `PT1H` |
| `1h` | `PT1H` |
| `1h10m` | `PT1H10M` |
| `1d2h` | `P1DT2H` |
| `2m30s` | `PT2M30S` |

The Sent column is the duration. An implementation MAY zero-pad the time fields (`PT01H00M00S`); Sentinel reads both spellings as the same duration.

### Deploy

| Block status strategy | Sentinel result |
|-----------------------|-----------------|
| `DISABLEMENT` | Rule updated with `enabled: false` |
| `DELETION` | Read first: the `GET` of the rule by `metadata.uuid` a write makes, as ARM answers the `DELETE` of a rule the workspace does not hold with `204`. Held: the analytics rule is deleted by `metadata.uuid`. ARM's not-found for the rule ([below](#not-found)): no `DELETE`, and the rule is `skipped`, already gone ([deployment](../deployment.md)). Any other failed read fails the rule and sends no `DELETE` |
| any other | Rule created or updated with `enabled: true` |

#### Not found

ARM's answer for a rule the workspace does not hold is a `404` whose `error.code` is `ResourceNotFound` or `NotFound` and whose `error.message` contains `not found` and the rule id as a token of its own, `'<id>'` or `/<id>'` (ARM's `The Resource '…/alertRules/<id>' under resource group '<group>' was not found.`, Sentinel's `Alert rule with id '<id>' was not found.`), each compared without regard to case. Any other `404` is the route's: a parent's code (`ResourceGroupNotFound`, `SubscriptionNotFound`, `ParentResourceNotFound`, `WorkspaceNotFound`), a body that is not an ARM error, a message that names another resource or none, or one that only quotes the request's path. Those words under another status are not a missing rule either. A `DELETION` and the [drift read-back](#drift-read-back) read the same signal.

The rule display name is the Tide rule `name`. The description is the Tide rule `description`. Severity prefers `alert.severity`, then `response.alert_severity`.

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run. Sentinel needs no lookup and no adoption: the address of the rule is derived from the rule, the analytics rule id, `metadata.uuid` in lower case, which deploy already sends in the `PUT` path and the `GET` before it ([Deploy](#deploy)). A rerun, or a second open change that deploys the same rule to the tenant, therefore addresses the same remote rule and never creates a second one. Deploy MUST NOT list the tenant's rules to find a rule it created earlier. The [deploy decisions](../deployment-state.md#deploy-decisions) that need a marker lookup (adoption, row 3b) do not apply: there is no binding that can go stale.

**The inflight id record.** A pull or merge request run that created or updated the rule on a tenant records the derived address, the analytics rule id (the lower-case `metadata.uuid`), in `.opentide/inflight/deployment/<uuid>.json` under `platforms.sentinel.<tenant>`, and under `changes.sentinel.<tenant>` the change that holds it ([inflight id record](../deployment-state.md#inflight-id-record)). It does so, so that `opentide deploy retire-staging` can remove the staging copy of a change that closed, under this rule: on a tenant that only a `PREVIEW` run reaches, the address is always recorded, because the record is that tenant's state; on a tenant that accepts `RELEASE`, it is recorded only when production does not deploy that address there (a new rule, or a renamed address until the change merges). A run with no change metadata, and a dry run, write no record. The platform keeps no shard binding, so the record is never read to find the rule: it is read only by retire.

**Retiring a closed pull request.** `retire-staging` removes the closed (unmerged) change from every list that names it. When no open change and no merged change holds the binding, the rule is deleted on the tenant, whether or not the default branch holds it, after the ownership check below, and never when a shard, or another record's binding or `displaced` or `duplicates` entry, binds the address; the binding is then removed. On a tenant that accepts `RELEASE`, retire also never deletes an address the fetched default-branch tip would deploy there (a rule on the tip that targets this platform and tenant with the same address). A failed ownership check leaves, it never fails: when a shard or another record binds the address, when the platform's own check below fails, or when the tip would deploy the address, retire leaves the rule, removes this record's binding, and logs `staging_retired` as left. `staging_retire_failed` is only for a delete the vendor refused or an answer retire cannot read. Limitation: unmerged content left on a tenant that deploys by both strategies is overwritten at that rule's next production deploy, as on any both-strategies tenant today. A binding that still lists a merged change is kept ([deployment state](../deployment-state.md#closed-without-merging)); on a tenant that accepts `RELEASE` the production fold removes it, because production deploys that address. A binding still held by another open or merged change deletes nothing. Retire never writes a shard. The scheduled run is a sweep over every record: it also retires a `PREVIEW`-only tenant's binding whose rule the default branch tip no longer holds, or no longer targets at that platform or tenant, and that no open change lists. For a binding that qualifies, per tenant:

1. `GET https://management.azure.com/subscriptions/<subscription>/resourceGroups/<group>/providers/Microsoft.OperationalInsights/workspaces/<workspace>/providers/Microsoft.SecurityInsights/alertRules/<id>?api-version=2025-10-01-preview`, the read a `DELETION` makes first, because ARM answers the `DELETE` of a rule the workspace does not hold with `204`.
2. ARM's [not-found](#not-found) for the rule: nothing is sent and the rule counts as deleted. A `2xx` read must be that rule: a JSON object with a string `kind`, whose `name` (the ARM resource name, which is the rule id), when it is answered, equals the recorded id exactly. Any other `2xx`, or one that does not read, is `staging_retire_failed` (error, exit 1): nothing is deleted and the binding is kept. A `2xx` that is that rule goes to the ownership check. Any other read failure (including any other `404`) is `staging_retire_failed` (error, exit 1) and keeps the binding, with the closed change in its list, so the next run retries ([deployment state](../deployment-state.md#closed-without-merging)).
3. When the check passes, `DELETE` on the same URL. A `200` or `204` is deleted; an ARM not-found answer to the `DELETE` counts as deleted too. Any other answer is `staging_retire_failed` (error, exit 1) and keeps the binding, with the closed change in its list, so the next run retries ([deployment state](../deployment-state.md#closed-without-merging)).

**Ownership before delete.** Retire MUST NOT delete a rule it cannot prove opentide wrote. The Sentinel rule carries no opentide marker: deploy writes the rule `name` as the display name and the rule `description` as the description, and nothing else that names opentide, so no field can be matched as a marker. The id is not namespaced either: it is the bare uuid. The strongest check this spec supports is: the id comes from a record binding that only an opentide run wrote, the id equals the record's `object_uuid`, and the read in step 1 answers a rule of `kind` `Scheduled` or `NRT`, the only kinds deploy writes. A rule that answers another `kind`, or an id that differs from the record's `object_uuid`, is never deleted: retire leaves the rule, removes this record's binding, and logs `staging_retired` as left, with a message that the object was not proven opentide's. This is weaker than a marker and it is stated as such. One hole remains: a rule left orphaned on the tenant by a `--no-prune` pipeline and re-added by a pull request that then closes unmerged could be deleted, because Sentinel carries no marker beyond the id; a fixed last line of the description, as Splunk has, is the way to a real marker and is open.

**Not verified.** Against ARM's reference and not a recording: the `kind` values `Scheduled` and `NRT` as the read answers them, that the `DELETE` path is the `GET` path (as the `PUT` is), the `200` or `204` the `DELETE` answers, and what a workspace that is missing or not onboarded answers (the open point of [Not found](#not-found)). No live workspace has been run through a retire.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET https://management.azure.com/subscriptions/<subscription>/resourceGroups/<group>/providers/Microsoft.OperationalInsights/workspaces/<workspace>/providers/Microsoft.SecurityInsights/alertRules/<uuid>?api-version=2025-10-01-preview`, the read a deploy makes before its `PUT`, by the rule id deployment state records (`metadata.uuid`).
- **Not found.** A `404` is `missing` only when it is ARM's [not-found](#not-found) for the rule. Any other `404` (a workspace or resource group that does not exist, a route) is `not_reached` ([opentide#3630](https://github.com/opentidehq/opentide/pull/3630)). A `401` or `403` is `not_reached` for the rest of the tenant; a `5xx` is `unavailable`; any other status is `refused`; a `2xx` that is not JSON is `unreadable`. Never `in_sync`.
- **Answer.** The ARM resource, `kind` and `properties`. The verdict is the deploy's own check, `holds`: a `PUT` replaces the whole rule, so every member the body sends has the same value on the tenant, and every other member held is one ARM writes itself (`etag`, `id`, `name`, `type`, `systemData`, `properties.lastModifiedUtc`), is empty (`null`, `false`, `""`, `[]`, `{}`), or is ARM's default trigger (`triggerOperator` `GreaterThan`, `triggerThreshold` `0`). A member the block once set and no longer sets, still held with a value, is a difference. `queryFrequency`, `queryPeriod`, `suppressionDuration`, and `groupingConfiguration.lookbackDuration` are compared by their seconds (`PT1H` equals `PT01H00M00S`). `enabled` must be answered. A placeholder in the compiled body stands for the value the tenant holds at that path.
- **Disablement.** The expectation is `enabled: false` in the body the deploy sends, compared like any other member. An absent rule is `missing`, even when expected disabled: a Sentinel disable is a create-or-replace `PUT`, which creates the rule.
- **Deletion.** As in [drift](../drift.md#the-expectation): a rule absent is in sync, a rule held is `lingering`.
- **Unverified.** That a missing workspace never answers `ResourceNotFound` naming the rule id; ARM's exact error code; the answer's shape against a recorded tenant answer; that no member besides those listed is written by ARM; the default trigger on rule kinds other than Scheduled.

The fixtures of this read-back are synthetic: no recorded Sentinel answer exists (the held bodies carry placeholder subscription ids and `example.com` addresses), and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields, capability row, external ids
- [rule-1.0.md](../objects/rule-1.0.md) — parent object
- [deployment.md](../deployment.md) — `status`
- [validation.md](../validation.md) — KQL query validation
- [elastic-1.0.md](elastic-1.0.md#durations) — the shared shorthand duration grammar
- [vocabularies/catalog.md](../vocabularies/catalog.md) — the `att&ck` vocabulary, which `alert.techniques` does not use

## Defaults & overrides

| Field | Default |
|-------|---------|
| `alert.suppression` | `false` |
| `alert.create_incident` | `true` |
| `grouping.alert.reopen_closed_incidents` | `false` at deploy when omitted |
| `grouping.alert.matching` | `AllEntities` at deploy when omitted |
| `grouping.alert.grouping_lookback` | `PT1H` at deploy when grouping is disabled and the field is omitted |
| Alert severity | `response.alert_severity`, then the block value if set |
| `Critical` severity | sent as `High` |

## Examples

```yaml
configurations:
  sentinel:
    enabled: true
    schema: platform::sentinel::1.0
    status: STAGING
    query: |
      SecurityEvent
      | where EventID == 4688
      | take 1
    scheduling:
      frequency: PT1H
      lookback: PT2H
    alert:
      title: Suspicious process creation
      severity: High
      suppression: false
      create_incident: true
      techniques: [T1059.001]
    grouping:
      event: SingleAlert
      alert:
        enabled: false
    entities:
      - entity: Account
        mappings:
          - identifier: Name
            column: Account
```

NRT omits the schedule window:

```yaml
scheduling:
  nrt: true
```

Fixture: [fixtures/platforms/sentinel.yaml](../../fixtures/platforms/sentinel.yaml). The rule-object fixture [fixtures/valid/rule-1.0.yaml](../../fixtures/valid/rule-1.0.yaml) carries the same scheduled shape.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-09-30 | Initial field contract from the Sentinel configuration model and deployer. |
| 1.1 | 2026-10-19 | `tactics`: ATT&CK v19 renamed Defense Evasion (TA0005) to Stealth and split out Defense Impairment (TA0112). Both, and the ICS Evasion tactic, deploy as `DefenseEvasion`, the only Sentinel tactic for them. A stage with no Sentinel tactic is dropped ([opentide#568](https://github.com/opentidehq/opentide/issues/568)). Schema id unchanged. |
| 1.1 | 2026-10-19 | [Durations](#durations): ISO 8601 stays the documented form; shorthand, single-unit or compound (`30m`, `1h10m`, `1d2h`, `2m30s`), with the grammar of [Elastic Security](elastic-1.0.md#durations), is accepted and converted to ISO 8601 at deploy ([opentide#564](https://github.com/opentidehq/opentide/pull/564) and the opentide 0.16.0 follow-up, which makes shorthand case-sensitive and adds seconds). Applies to `scheduling.frequency`, `scheduling.lookback`, `alert.suppression`, and `grouping.alert.grouping_lookback`. Schema id unchanged. |
| 1.2 | 2026-11-03 | `alert.techniques` takes [ATT&CK v18](#attck-techniques) technique and sub-technique ids only, the version Sentinel is aligned to: the active techniques and sub-techniques of the ATT&CK 18.1 Enterprise, Mobile, and ICS matrices. The list is Sentinel's, not the `att&ck` vocabulary's. Deploy sends sub-technique ids in `subTechniques` and their parents in `techniques` ([opentide#686](https://github.com/opentidehq/opentide/issues/686)). A non-structural narrowing: schema id unchanged. |
| 1.3 | 2026-11-23 | [ATT&CK techniques](#attck-techniques): `alert.techniques` and `alert.tactics` are sent when set, and the rule's objective's techniques otherwise; they used to be replaced by the objective's. A resolved id newer than v18 is sent as its v18 replacement or parent instead of being left out, and deploy warns for each id it maps or leaves out (opentide#1801, opentide#1810). Schema id unchanged. |
| 1.4 | 2026-12-13 | Drift read-back: the ARM `GET` by the recorded id, the not-found signal (a `404` with ARM's `ResourceNotFound` or `NotFound` naming the rule id; any other `404` is `not_reached`, opentide#3630), the other statuses, `holds` as the verdict with the members ARM writes and its default trigger, durations by their seconds, and the disablement and deletion expectations ([drift](../drift.md) 1.4). Unverified: that a missing workspace never answers `ResourceNotFound` naming the rule id, ARM's exact code, the answer's shape against a recorded answer, the members ARM writes, the default trigger of other kinds. Fixtures synthetic. Schema id unchanged. |
| 1.5 | 2026-12-16 | `DELETION` reads the rule first (the `GET` a write makes), as ARM answers the `DELETE` of a rule the workspace does not hold with `204`: ARM's [not-found](#not-found) sends no `DELETE` and is `skipped`, already gone; any other failed read fails the rule ([opentide#3849](https://github.com/opentidehq/opentide/issues/3849)). The not-found signal, of drift and deploy, also needs `not found` in the message and the rule id as a token (`'<id>'` or `/<id>'`), so a `NotFound` that only quotes the request's path is the route's. Unverified, as in 1.4: what a missing or un-onboarded workspace answers. Schema id unchanged. |
| 1.6 | 2026-12-21 | Pull-request staging: no lookup, the analytics rule id is `metadata.uuid`; a pull or merge request run records it in the inflight id record, and `retire-staging` deletes a closed change's rule (`GET` then `DELETE` of the `alertRules` id, ARM not-found counted as deleted, a failure kept as `staging_retire_failed`), only when the read answers a Scheduled or NRT rule, since the rule carries no marker. ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)). The record is kept for a `PREVIEW`-only tenant's address always, and for a tenant that accepts `RELEASE` only for an address production does not deploy there; retire deletes a binding with no open and no merged holder whether or not the default branch holds the rule, after the ownership check and never when a shard or another record binds it. Schema id unchanged. Retire never deletes an address the fetched default-branch tip would deploy on a tenant that accepts `RELEASE`; a failed ownership check, a shard or other record binding the address, or that guard leaves the rule, removes the binding, and logs `staging_retired` as left (`staging_retire_failed` stays for a refused delete or an unreadable answer); limitation: unmerged content on a both-strategies tenant is overwritten at the rule's next production deploy. |
| 1.7 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging) ([opentidehq/opentide#4434](https://github.com/opentidehq/opentide/issues/4434)): a `2xx` read must be that rule (a JSON object with a string `kind`, and a `name` equal to the recorded id when answered); any other `2xx`, or one that does not read, is `staging_retire_failed` with the binding kept. |
| 1.8 | 2026-12-23 | **Breaking.** `exclusions[]` takes the shared entry of [exclusions](../exclusions.md) 1.0: `name` and `owner`, `tenants`, `expires`, and `match` or `raw`. The old form (`query`, `tenant`) is `exclusion_invalid`; `opentide migrate` rewrites it ([RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.9 | 2026-12-24 | [Limits](#limits): a block with more than 10 entity mappings, more than three identifiers in one, or more than 20 custom details fails static validation (`sentinel_entity_mapping_limit`, `sentinel_custom_details_limit`), from Microsoft's documented limits ([opentidehq/opentide#4693](https://github.com/opentidehq/opentide/issues/4693)). A non-structural narrowing: schema id unchanged. |
