---
spec: platform-splunk
version: "1.3"
schema_id: platform::splunk::1.0
status: normative
supersedes: null
---

# Splunk (`platform::splunk::1.0`)

## Summary

`configurations.splunk` is a Splunk saved search. The detection text is SPL. Query validation is supported. Enterprise Security notable events, risk, and correlation search are optional blocks on top of the saved search.

The current block is the v3 layout. A `splunk::2.x` rule that still uses the flat keys is accepted and normalised onto this layout before validation. Both `opentide validate` and deploy use that normalisation.

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

- Static validation MUST require a non-blank `query`, or a non-blank legacy `search` which is copied into `query`.
- `scheduling`, `trigger`, `actions`, and `correlation_search` MAY be omitted and still validate.
- Legacy flat keys (`search`, `cron_schedule`, `throttling`, `threshold`, `notable`, `risk`, `email`, and `scheduling.frequency` / `scheduling.lookback` / `scheduling.cron` / `scheduling.custom_time`) MUST be accepted and moved as defined in [Legacy splunk::2.x keys](#legacy-splunk2x-keys).
- A `query` or `scheduling.schedule` set on the v3 layout MUST win over `search` and `cron_schedule`.
- `search` and `cron_schedule` MUST be retained after normalisation so the object round-trips.
- Unknown keys that are not in the legacy set MUST fail static validation.
- The Splunk loader drops unknown keys inside `scheduling` other than `type`, `expires`, `schedule`, and `timerange`. An unknown key at the block root still fails load.
- Deploy of a block whose `scheduling.schedule` is set, or whose `scheduling.type` is set to anything other than real time, MUST mark the saved search scheduled. A schedule with no `type` MUST still be scheduled.
- `scheduling.type: Real Time` (any case) MUST deploy a real-time search and MUST NOT require a cron schedule.

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | SPL. Multiline. Legacy `search` fills this when `query` is empty. |
| `scheduling` | [SplunkScheduling](#scheduling-splunkscheduling) | optional | null | Cron or frequency, and the search time range. |
| `trigger` | [SplunkTrigger](#trigger-splunktrigger) | optional | null | Alert threshold, severity, and throttling. |
| `actions` | [SplunkActions](#actions-splunkactions) | optional | null | Notable, risk, and email actions. |
| `correlation_search` | boolean | optional | null | Force the Enterprise Security correlation-search action on or off. `null` follows the tenant. |
| `advanced` | map[string, any] | optional | null | Extra `savedsearches.conf` keys, stringified at deploy. Hidden from templates. Generated schema marks the field deprecated in favour of the nested blocks. A [modifier](../modifiers.md) writes a key that no field sets here: `advanced."alert.expires"`. |
| `search` | string | optional | null | Legacy v2 search string. Hidden from templates. Kept after it is copied to `query`. |
| `cron_schedule` | string | optional | null | Legacy v2 cron. Hidden from templates. Kept after it is copied into `scheduling.schedule.cron`. |

### `scheduling` (SplunkScheduling)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | optional | `Real Time` deploys `dispatch.earliest_time` and `dispatch.latest_time` as `rt`. Any other non-empty value, or a `schedule` with no `type`, deploys `is_scheduled = 1`. |
| `expires` | string | optional | Splunk `alert.expires` (`2h`, `1d`). |
| `schedule` | [SplunkSchedule](#schedulingschedule-splunkschedule) | optional | When the search runs. |
| `timerange` | [SplunkTimerange](#schedulingtimerange-splunktimerange) | optional | Window the search covers. |

#### `scheduling.schedule` (SplunkSchedule)

Provide `cron`, or `frequency`. `frequency` is converted to cron using the tenant's `frequency_scheduling` mode (`random`, `current`, or `custom`).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `frequency` | string | optional | `Nm`, `Nh`, or `Nd` (`5m`, `1h`, `1d`). Expected ranges are 1–59 minutes, 1–23 hours, 1–30 days. Values outside the range still convert, with a warning. |
| `cron` | string | optional | Cron expression. Wins over `frequency` when both are set. |
| `custom_time` | string | optional | Anchor for `frequency` when the tenant mode is `custom`. Format `HHhmm` (`09h15`). Required at deploy for that mode. |

#### `scheduling.timerange` (SplunkTimerange)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `lookback` | string | optional | `Nm`, `Nh`, or `Nd`. Deploy converts it to a Splunk earliest time (`-90m@m`), including the tenant skew and offset. |
| `earliest` | string | optional | Raw Splunk earliest time. Wins over `lookback`. |
| `latest` | string | optional | Raw Splunk latest time. |

### `trigger` (SplunkTrigger)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `condition` | string | optional | Splunk `counttype` (`number of events`, `number of hosts`, …). |
| `comparator` | string | optional | Splunk `relation` (`greater than`, `less than`, …). |
| `threshold` | int | optional | Splunk `quantity`. |
| `severity` | int | optional | Splunk `alert.severity` (1–6). When omitted, deploy maps `response.alert_severity`. |
| `custom_condition` | string | optional | Splunk `alert_condition` search. |
| `type` | string | optional | `once` (any case) sets `alert.digest_mode` true. Any other value sets it false. |
| `throttling` | [SplunkThrottling](#triggerthrottling-splunkthrottling) | optional | Suppression window. |

`response.alert_severity` maps to Splunk as:

| Tide severity | Splunk `alert.severity` |
|---------------|-------------------------|
| `Informational` | 2 |
| `Low` | 3 |
| `Medium` | 4 |
| `High` | 5 |
| `Critical` | 6 |

An unmapped value is sent as `3`.

#### `trigger.throttling` (SplunkThrottling)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `fields` | list[string] | optional | `alert.suppress.fields`, joined with commas. |
| `duration` | string | optional | `alert.suppress.period`. When set, deploy also sets `alert.suppress` true. |
| `group_name` | string | optional | `alert.suppress.group_name`. |

### `actions` (SplunkActions)

Notable and risk are sent only when the tenant has Enterprise Security enabled. Email is always eligible.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `allowed` | list[string] | optional | The actions of the tenant's `actions_enabled` (its `default_actions` included) this rule may trigger. Unset: every one. `[]`: none. A name the tenant does not enable is ignored. A [modifier](../modifiers.md) sets it to narrow a rule's actions by status, flag or tenant. |

#### `actions.notable`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `event.title` | string | optional | `action.notable.param.rule_title`. |
| `event.description` | string | optional | `action.notable.param.rule_description`. |
| `drilldown.name` | string | optional | `action.notable.param.drilldown_name`. |
| `drilldown.search` | string | optional | `action.notable.param.drilldown_search`. |
| `security_domain` | string | optional | `action.notable.param.security_domain`, lowercased. |

#### `actions.risk`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `message` | string | optional | `action.risk.param._risk_message`. |
| `risk_objects` | list[object] | optional | Each item requires `field` (string), `type` (string), and `score` (int). |
| `threat_objects` | list[object] | optional | Each item requires `field` (string) and `type` (string). |

Risk and threat objects are sent together as `action.risk.param._risk`.

#### `actions.email`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `to`, `cc`, `bcc` | string | optional | Recipients. |
| `priority` | string | optional | Mail priority. |
| `subject` | string | optional | Subject line. Deploy key `action.email.subject`. |
| `message` | string | optional | Body. Deploy key `action.email.message.alert`. |
| `content_type` | string | optional | `action.email.content_type`. |
| `send_csv` | boolean | optional | `action.email.sendcsv` as 1 or 0. |
| `send_pdf` | boolean | optional | `action.email.sendpdf` as 1 or 0. |
| `inline_results` | boolean | optional | `action.email.inline` as 1 or 0. |
| `include.results_link` | boolean | optional | `action.email.include.results_link`. |
| `include.search_string` | boolean | optional | `action.email.include.search`. |
| `include.trigger_condition` | boolean | optional | `action.email.include.trigger`. |
| `include.trigger_time` | boolean | optional | `action.email.include.trigger_time`. |

### `correlation_search`

| Value | Deploy |
|-------|--------|
| `true` / `false` | That value. |
| omitted | The tenant's `correlation_searches` flag, which defaults to true. |

When enabled, deploy sets `action.correlationsearch.enabled` and a label of `<rule name> - Rule`. Resolved ATT&CK techniques are written to `action.correlationsearch.annotations.mitre_attack`.

### Legacy `splunk::2.x` keys

Normalisation runs before field validation. It is idempotent.

| Legacy key | Moved to |
|------------|----------|
| `search` | `query`, only when `query` is missing or blank |
| `cron_schedule` | `scheduling.schedule.cron`, only when that schedule has neither `cron` nor `frequency` |
| `scheduling.frequency`, `scheduling.cron`, `scheduling.custom_time` | `scheduling.schedule.*` |
| `scheduling.lookback` | `scheduling.timerange.lookback` |
| `throttling` | `trigger.throttling` |
| `threshold` | `trigger.threshold` |
| top-level `notable` | `actions.notable` |
| top-level `risk` | `actions.risk` |
| top-level `email` | `actions.email` |

A flat key is not moved when the nested destination is already present. `search` and `cron_schedule` stay on the object.

### Deploy

The saved-search description is the Tide rule `description`. `response.responders` is sent as `alert.managedBy`.

| Block status strategy | Splunk result |
|-----------------------|---------------|
| `DISABLEMENT` | `disabled = true` |
| `DELETION` | Handled by deploy's removal path for the saved search |
| any other | Saved search enabled |

Only `DISABLEMENT` sends `disabled`. A saved search that another strategy deploys but that the tenant holds disabled (disabled by hand) is not unchanged: the update sends `disabled = false` ([opentide#3577](https://github.com/opentidehq/opentide/issues/3577)). A saved search the tenant holds enabled is not sent `disabled` at all.

Tenant modifiers in `splunk.toml` edit the block before it is compiled, as on every platform ([modifiers](../modifiers.md)). Splunk has no overlay of its own: a `savedsearches.conf` key is a path under `advanced`, gap-filling is `fill`, and the 1.2.0 `allowed_actions` is `actions.allowed`.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET saved/searches/<name>`. For a rule expected absent, the saved searches whose description carries the rule's UUID are listed: any of them is `lingering`.
- **Verdict.** `SavedSearch::unchanged`, on the dry run's settings.
- **Answer.** Booleans are compared as `1`/`0`. In `current` scheduling, the send-time minute and hour of `cron_schedule` match any value. `action.*` is redacted.
- **Omitted settings.** An omitted typed setting is restored to Splunk's documented default (`alert.expires`, `alert.suppress*`, `alert.digest_mode`, `alert.severity`, `alert_condition`, `dispatch.earliest_time`, `dispatch.latest_time`); the rest are left to the tenant ([drift](../drift.md#deploy-defects)). The defaults' source is `savedsearches.conf.spec`, read from a mirror of v10.6.1.1 (docs.splunk.com refused the read).
- **Unverified.** Those defaults against the tenant's version.

The fixtures of this read-back are synthetic: no recorded Splunk answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields
- [rule-1.0.md](../objects/rule-1.0.md) — parent object
- [configuration.md](../configuration.md) — tenant `correlation_searches`, `frequency_scheduling`, `actions_enabled`
- [modifiers.md](../modifiers.md) — tenant `[[modifiers]]`, which edit this block per tenant
- [validation.md](../validation.md) — SPL query validation

## Defaults & overrides

| Field | Default |
|-------|---------|
| `correlation_search` | tenant `correlation_searches`, else true |
| `trigger.severity` | mapped from `response.alert_severity` |
| `frequency` cron minute and hour | tenant `frequency_scheduling` (`random` when unset on a tenant block) |
| `lookback` earliest | tenant skew (`allow_skew`) and `schedule_offset` |

## Examples

v3:

```yaml
configurations:
  splunk:
    enabled: true
    schema: platform::splunk::1.0
    status: STAGING
    query: |
      index=main sourcetype=WinEventLog EventCode=4688
      | head 1
    scheduling:
      schedule:
        frequency: 1h
      timerange:
        lookback: 2h
    trigger:
      condition: number of events
      comparator: greater than
      threshold: 0
      throttling:
        duration: 1h
        fields: [host]
    actions:
      notable:
        event:
          title: Suspicious process
        security_domain: threat
```

Legacy v2, still valid:

```yaml
configurations:
  splunk:
    schema: splunk::2.0
    search: index=main | head 1
    cron_schedule: "0 * * * *"
    threshold: 0
    throttling:
      fields: [host]
      duration: 1h
```

Fixtures: [fixtures/platforms/splunk.yaml](../../fixtures/platforms/splunk.yaml), [fixtures/platforms/splunk-legacy.yaml](../../fixtures/platforms/splunk-legacy.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-09-30 | Initial field contract, including the splunk::2.x normalisation the engine already applies. |
| 1.1 | 2026-12-10 | Optional `actions.allowed`. Tenant modifiers edit the block through [modifiers](../modifiers.md); Splunk's own `savedsearches.conf` overlay, its gap-filling defaults and `allowed_actions` are removed ([RFC 0026](../../rfcs/0026-typed-tenant-modifiers.md)). `schema_id` stays `platform::splunk::1.0`. |
| 1.2 | 2026-12-13 | "Saved search enabled" is enforced: a saved search the tenant holds disabled, under any strategy but `DISABLEMENT`, is not unchanged, and the update sends `disabled = false` ([opentide#3577](https://github.com/opentidehq/opentide/issues/3577), [RFC 0024](../../rfcs/0024-drift-detection.md) §11.2). `schema_id` unchanged. |
| 1.3 | 2026-12-13 | Drift read-back: the endpoint, the verdict (`SavedSearch::unchanged`), booleans as `1`/`0`, the send-time minute and hour of `cron_schedule` matching any value, `action.*` redacted, omitted typed settings at Splunk's documented defaults, and a rule expected absent `lingering` when a saved search's description carries its UUID ([drift](../drift.md) 1.4). Unverified: the defaults against the tenant's version. Fixtures synthetic. Schema id unchanged. |
