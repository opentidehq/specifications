---
spec: platform-crowdstrike
version: "1.4"
schema_id: platform::crowdstrike::1.0
status: normative
supersedes: null
---

# CrowdStrike Falcon (`platform::crowdstrike::1.0`)

## Summary

`configurations.crowdstrike` is a CrowdStrike Falcon correlation rule. The detection text is the correlation filter. There is no query validator: `opentide validate query --platform crowdstrike` reports unsupported. CrowdStrike assigns the remote rule id; opentide stores it per tenant in [deployment state](../deployment-state.md).

Shared fields are defined in [platforms](index.md#shared-platform-block). `contributors` on this block are joined into the update comment. When the list is empty, deploy uses `metadata.author`.

## Requirements

- Static validation MUST require `details`, `schedule`, and a non-blank `query`.
- `details.trigger` and `details.outcome` MUST be present for validation. They are unconstrained strings at validation time.
- `schedule.frequency` and `schedule.lookback` MUST be present for validation.
- Deploy MUST reject `outcome` unless, after lowercasing, it is `detection` or `incident`.
- Deploy MUST reject `trigger` unless, after lowercasing, it is `verbose` or `summary`.
- Deploy MUST reject `severity` unless it is `Informational`, `Low`, `Medium`, `High`, or `Critical`.
- The block MUST NOT contain `rule_id_bundle`, `rule_id`, or `rule_id::<tenant>`. Each fails `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).
- `schedule.start` and `schedule.end` MAY be omitted. When set, they SHOULD be UTC timestamps `YYYY-MM-DDTHH:MM:SSZ`. An unquoted YAML timestamp MUST be rewritten to that form before it is sent.

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `details` | [CrowdstrikeDetails](#details-crowdstrikedetails) | yes | — | Correlation outcome, trigger mode, and alert metadata. |
| `schedule` | [CrowdstrikeSchedule](#schedule-crowdstrikeschedule) | yes | — | How often the correlation search runs and how far it looks back. |
| `query` | string | yes | — | Correlation filter. Multiline. Sent as the rule `filter`. |

### `details` (CrowdstrikeDetails)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `trigger` | string | yes | `verbose` or `summary`, any case. Deploy lowercases the value. |
| `outcome` | string | yes | `detection` or `incident`, any case. Deploy lowercases the value. |
| `name` | string | optional | Falcon rule name. Deploy uses the Tide rule `name` when omitted. |
| `description` | string | optional | Falcon description. Deploy uses the Tide rule `description` when omitted. |
| `severity` | string | optional | `Informational`, `Low`, `Medium`, `High`, or `Critical`. Deploy uses `response.alert_severity` when omitted. |
| `tactic` | string | optional | Falcon tactic. Sent as given; an update sends `""` when omitted (see [Deploy](#deploy)). |
| `technique` | string | optional | Falcon technique. Sent as given; an update sends `""` when omitted (see [Deploy](#deploy)). |

Severity is sent as an integer:

| Tide severity | Falcon severity |
|---------------|-----------------|
| `Informational` | 10 |
| `Low` | 30 |
| `Medium` | 50 |
| `High` | 70 |
| `Critical` | 90 |

### `schedule` (CrowdstrikeSchedule)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `frequency` | string | yes | Run interval. Deploy sends it as `@every <frequency>` (`@every 1h`). |
| `lookback` | string | yes | How far back each run searches. Sent as the search lookback. |
| `start` | string | optional | Do not run before this UTC time. |
| `end` | string | optional | Stop running at this UTC time. |

### Deploy

The customer id is the tenant `customer_id` with the segment after the first hyphen removed, lowercased.

| Block status strategy | CrowdStrike result |
|-----------------------|--------------------|
| `DISABLEMENT` | Update the bound remote rule with Falcon status `inactive`; without a binding, report `external_id_missing` and make no HTTP call. |
| `DELETION` | `DELETE {api}/correlation-rules/entities/rules/v1?ids=<id>`; a `200` removes the binding. A `404` (Falcon's answer for a rule it does not hold, and a route's) or a `409` (a delete already running) is followed by the read of the rule the [drift read-back](#drift-read-back) makes: only a `2xx` that holds no item for the id (no `errors`, or only errors of `code` `404`) makes the rule `skipped`, already gone ([deployment](../deployment.md)), and removes the binding. A rule the read holds with `status` `deleting` is still held, since Falcon deletes in the background and that delete may fail: it is read again, after a pause, three reads in all, and is gone once a read holds no item for it; still `deleting` after the third read, it fails the rule (`the tenant still lists the rule (deleting) after 3 reads`). A read answered otherwise (a `404` included, whatever it names), or one that holds the rule in another status, fails the rule with the `DELETE`'s answer and keeps the binding. Without a binding, report `external_id_missing`. |
| any other | Falcon status `active`. Update when a binding exists; otherwise create and durably record the returned id. |

The binding is the tenant's entry under `crowdstrike` in `.opentide/states/deployment/<uuid>.json`, the create-response id verbatim. A create is refused when the shard directory is gitignored or the run cannot persist state. The decision order and codes are in [deployment-state.md](../deployment-state.md#deploy-decisions).

The rule comment records the contributors and that opentide performed the update.

An update (`PATCH`) sends `tactic` and `technique` as `""` when the block leaves them out, so a value removed from the block is cleared on the tenant; Falcon keeps a field an update omits. A create leaves them out.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET {api}/correlation-rules/entities/rules/v1?ids=<remote id>`, one id per call.
- **Answer.** The envelope `{meta, resources: [rule], errors: []}`. The rule is the `resources` item whose `id` or `rule_id` is the bound id: Falcon's `id` names the rule's version, which every `PATCH` changes, while `rule_id` stays ([CrowdStrike's Terraform provider](https://github.com/CrowdStrike/terraform-provider-crowdstrike/blob/main/internal/correlation_rules/correlation_rule_resource.go), 2026-12-17).
- **Not found.** An id absent from `resources` with `errors` empty or holding only errors of `code` `404` (Falcon's read of a deleted rule answers `200` with a `404` error, [the same source](https://github.com/CrowdStrike/terraform-provider-crowdstrike/blob/main/internal/correlation_rules/correlation_rule_resource.go)), or a `404` naming the id, is `missing`. Any other `404` is `not_reached`. An absent id beside an error of another code is `unreadable`.
- **Disablement.** A rule that is absent is `missing`, even when expected disabled. Removed `start` and `end` stay on the tenant ([opentide#3580](https://github.com/opentidehq/opentide/issues/3580)) and read `drifted`.
- **Unverified.** The not-found signal; the limit on ids; the members Falcon writes beyond those named.

The fixtures of this read-back are synthetic: no recorded CrowdStrike answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields, no query validation, external ids
- [deployment-state.md](../deployment-state.md) — where the Falcon rule id is stored
- [rule-1.0.md](../objects/rule-1.0.md) — parent object
- [validation.md](../validation.md) — `supported: false` for query validation

## Defaults & overrides

| Field | Default |
|-------|---------|
| Name and description | Tide rule `name` and `description` |
| Severity | `response.alert_severity` |
| Comment authors | `contributors`, else `metadata.author` |
| Schedule definition | `@every` plus `frequency` |

## Examples

```yaml
configurations:
  crowdstrike:
    enabled: true
    schema: platform::crowdstrike::1.0
    status: STAGING
    query: |
      event_simpleName=ProcessRollup2 FileName=cmd.exe
    details:
      trigger: summary
      outcome: detection
      severity: High
      tactic: Execution
      technique: T1059
    schedule:
      frequency: 1h
      lookback: 2h
      start: "2026-04-15T19:00:00Z"
```

Fixture: [fixtures/platforms/crowdstrike.yaml](../../fixtures/platforms/crowdstrike.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-09-30 | Initial field contract from the CrowdStrike configuration model and deployer. |
| 1.1 | 2026-10-16 | `rule_id_bundle` and the `rule_id::<tenant>` alias are removed and fail `external_id_in_rule`. Deploy reads and writes the Falcon rule id in [deployment state](../deployment-state.md). `DISABLEMENT` updates the bound rule as `inactive` and every other deployed strategy sends `active`, matching [deployment.md](../deployment.md); the note recording the reversed mapping is removed. `DISABLEMENT` and `DELETION` without a binding report `external_id_missing` ([RFC 0010](../../rfcs/0010-deployment-external-ids.md)). Schema id unchanged. |
| 1.2 | 2026-12-13 | An update sends `tactic` and `technique` as `""` when the block leaves them out, so the tenant's values are cleared; a create still leaves them out ([opentide#3576](https://github.com/opentidehq/opentide/issues/3576), [RFC 0024](../../rfcs/0024-drift-detection.md) §11.2). Schema id unchanged. |
| 1.3 | 2026-12-13 | Drift read-back: the endpoint (one id per call), the envelope, the not-found signal, absent is `missing` even when expected disabled, removed `start` and `end` read `drifted` ([drift](../drift.md) 1.4). Unverified: the not-found signal, the id limit, members Falcon writes. Fixtures synthetic. Schema id unchanged. |
| 1.4 | 2026-12-17 | `DELETION`: a `DELETE` answered `404` or `409` is read back (`GET ?ids=`); only a `2xx` that does not hold the rule is `skipped`, already gone, and removes the binding; a rule held `deleting` is read again, three reads at most, as CrowdStrike's Terraform provider waits while a rule is `deleting`; any other read, or a rule still `deleting` after the third, fails the rule and keeps the binding ([opentide#3849](https://github.com/opentidehq/opentide/issues/3849)). Drift: the rule is the item whose `id` or `rule_id` is the bound id, and a `200` whose only errors have `code` `404` is `missing`, as CrowdStrike's Terraform provider reads both. Unverified: the `DELETE`'s answer for an absent id, from that provider and not a recording. Schema id unchanged. |
