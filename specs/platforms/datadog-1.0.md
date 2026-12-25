---
spec: platform-datadog
version: "1.13"
schema_id: platform::datadog::1.0
status: normative
supersedes: null
---

# Datadog Cloud SIEM (`platform::datadog::1.0`)

## Summary

`configurations.datadog` is one **detection rule** of Datadog Cloud SIEM, of type `log_detection`. Deploy creates, updates, disables, and deletes it through the v2 Security Monitoring API (`/api/v2/security_monitoring/rules`), and checks it with the same API's validation endpoint, which creates nothing. Every call it makes is generally available.

A rule is one or more **queries**, each a search in the [Datadog search syntax](../languages/datadog-1.0.md) (profile `rule`) over logs, audit trail, events, or security signals, a **detection method** that turns the queries into matches, and one or more **cases** that turn a match into a signal with a severity and notifications. The block groups Datadog's single `options` object by meaning: `detection` holds what detects (the method, the window, the method's own settings), and `signal` holds what happens to the signal once it exists. Deploy derives the name, the severity, the message, and the tags from the opentide rule, so they are not retyped.

Datadog assigns every rule an id at create time. That id is kept in [deployment state](../deployment-state.md).

1.2 offers six detection methods: `threshold`, `new_value`, `anomaly`, `impossible_travel`, `third_party` (signals from another product's findings, one per case query), and `sequence` (steps that must match in order). Any rule may run on a **schedule** instead of in real time, and a scheduled rule may define **calculated fields** its queries read. A rule correlates the signals of other rules with a `from: signals` query whose `rules` name other opentide rules: deploy resolves each to the Datadog id deployment state holds for it on the tenant ([rule references](#rule-references)).

Datadog's own `hardcoded` method and the `signal_correlation` rule type are not offered. Datadog refuses to create either: `hardcoded` with `400` (`Cannot create rule with type log_detection & detection method hardcoded`), and `signal_correlation` with `403` (`Cannot create signal correlation rules. Create a threshold rule with security signals as a data source instead.`) even though its validation endpoint accepts the body ([RFC 0031](../../rfcs/0031-datadog-third-party-sequence-scheduled-rules.md#research)). A threshold rule over `from: signals` is Datadog's replacement for the second, and the one this spec offers. The other rule types (`workload_security`, `application_security`) are not part of this spec.

Shared fields are defined in [platforms](index.md#shared-platform-block). Research, sources, and alternatives are in [RFC 0022](../../rfcs/0022-datadog-cloud-siem-platform.md); 1.1 corrects 1.0 to what a live organisation answered ([RFC 0027](../../rfcs/0027-datadog-live-tenant-corrections.md)), and 1.2 adds the third-party, sequence, scheduled, and signal-correlating forms that organisation accepts ([RFC 0031](../../rfcs/0031-datadog-third-party-sequence-scheduled-rules.md)). It follows Datadog's published API reference and the 3,229 queries Datadog publishes. Where neither settles a behaviour, the spec takes the reading that cannot lose or duplicate a rule, and the [RFC](../../rfcs/0022-datadog-cloud-siem-platform.md#unresolved-questions) records it.

## Requirements

Static validation (`opentide validate`) and registry load:

- `status` MUST be present, as on `elastic`, `sysdig`, `bitdefender`, and `exabeam`.
- `queries` and `cases` MUST each be a list of at least one. Every query MUST have a non-blank `query`.
- Every `query`, and every case's `query` under `third_party`, MUST be checked against the [Datadog search syntax](../languages/datadog-1.0.md) under the `rule` profile. Its errors fail the rule, and its warnings are reported. In a scheduled block, `datadog_calculated_field_in_rule` is not reported for a `#name` that one of the block's `calculated_fields` defines.
- A block MUST satisfy every [constraint](#constraints). Each violation MUST be reported with its constraint code, at its own field path, as its own finding.
- Unknown keys MUST fail as unknown keys, never as a constraint code, at the key's own path, at the block root and inside every object in the field tables (`queries.0.groupby`, `cases.0.status`). A key set to `null` is the same as an absent key, at every level.
- Legacy external-id keys (`rule_id`, `rule_id_bundle`, `rule_id::<tenant>`) MUST fail with `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).
- Field paths in `group_by`, `count_distinct`, `sum`, `max`, `new_value`, and `signal.group_by` name attributes in the tenant's data. They MUST NOT be checked against a closed list.
- Every UUID in a query's `rules` MUST name a rule of the workspace that has a `datadog` block, and not the rule itself; otherwise validation reports `datadog_rule_reference` at `configurations.datadog.queries.<N>.rules.<M>` ([rule references](#rule-references)).

Deploy:

- Datadog is state-backed. Deploy MUST follow the [deploy decisions](../deployment-state.md#deploy-decisions) of deployment state, storing the rule id under `platforms.datadog.<tenant>`. A rule with no binding is looked up by its `opentide_uuid` tag before a create, and bound only when exactly one rule holds it ([pull-request staging](#pull-request-staging)); deploy MUST NOT bind a rule by name or by any other property.
- Every create and every update MUST be checked with the validation endpoint first, so an invalid body is reported before anything changes. A `DISABLEMENT` is not checked.
- An update MUST be sent only when a property opentide owns differs from the compiled body ([unchanged rules](#unchanged-rules)), and MUST carry the `version` the `GET` before it returned.
- Deploy MUST NOT change or delete a Datadog default rule (`isDefault: true`), nor a rule whose id it does not hold.
- Deploy MUST NOT write to the rule file.
- A rule whose queries name other rules in `rules` MUST be sent only once each named rule has a Datadog id on the tenant ([rule references](#rule-references)).

Query validation:

- `opentide validate` checks every query offline. `opentide validate query --platform datadog --live` checks a block's whole compiled rule on a tenant through the validation endpoint, and a search through Logs Search ([Query validation](#query-validation)).

## Definition

### Block (DatadogConfig)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `queries` | list[[DatadogQuery](#queries-datadogquery)] | yes | — | One or more searches, each with the name conditions call it by. |
| `detection` | [DatadogDetection](#detection-datadogdetection) | optional | `{method: threshold, window: 5m}` | How the queries become a match. Default: `method: threshold`, `window: 5m`. |
| `cases` | list[[DatadogCase](#cases-datadogcase)] | yes | — | One or more cases, tested in order: the first that matches creates or updates the signal. |
| `signal` | [DatadogSignal](#signal-datadogsignal) | optional | see the table | What happens to the signal: grouping, how long it stays open, how it reads. |
| `message` | string | optional | [derived](#message) | The signal's message: Markdown with Datadog template variables. Default: derived from the rule's description and response. |
| `tags` | list[string] | optional | `[]` | Datadog tags, added to the derived ones, such as `team:identity`. Datadog keeps their case on the rule; signals show them in lower case. |
| `schedule` | [DatadogSchedule](#schedule-datadogschedule) | optional | — | Run the rule on a schedule instead of in real time. Default: real time. |
| `calculated_fields` | list[[DatadogCalculatedField](#calculated_fields-datadogcalculatedfield)] | optional | — | Fields computed from each event, which the queries read as `#name`. Scheduled rules only. |

The shared keys (`enabled`, `name`, `schema`, `status`, `tenants`, `flags`, `contributors`) are those of [every block](index.md#shared-platform-block). `name` replaces the rule's name on Datadog. The rule type is always `log_detection` and is not written.

### `queries[]` (DatadogQuery)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | The Datadog search syntax, profile `rule`. Multiline in YAML. |
| `name` | string | optional | `a`, `b`, … | What conditions call the query: `[a-z][a-z0-9_]*`, unique in the block. Default: `a`, `b`, … by position; a `new_value` query has none unless it is set. |
| `from` | string | optional | `logs` | `logs`, `audit`, `events`, or `signals` (security signals). Default: `logs`. |
| `group_by` | list[string] | optional | `[]` | Matches are counted per distinct combination of these fields' values. |
| `keep_missing_groups` | boolean | optional | `false` | Keep an event that lacks a `group_by` value, grouped as `N/A`, instead of dropping it. Default: `false`. |
| `count_distinct` | string | optional | — | The cases compare the number of distinct values of this field instead of events. |
| `sum` | string | optional | — | The cases compare this numeric field's sum. |
| `max` | string | optional | — | The cases compare this numeric field's maximum. |
| `new_value` | list[string] | with `new_value` | — | `method: new_value` only: one to five fields whose unseen values trigger. |
| `location` | string | optional | `@network.client.geoip` | `method: impossible_travel` only: the field whose geolocation is compared between two events of a user. Default: `@network.client.geoip`. |
| `rules` | list[string] | optional | — | `from: signals` only: the UUIDs of other opentide rules whose signals the query counts. Deploy matches their Datadog ids. |

Under `third_party`, a query is a **root query**: it sets `query` and `group_by` only, and selects the findings the rule turns into signals.

`count_distinct`, `sum`, `max`, and `new_value` are a query's **measure**. A query sets at most one; with none, it counts events. Positions past the 26th are named `q26`, `q27`, and so on. An `impossible_travel` query sets no measure: the method measures the distance between two events on the query's `location` field (`@network.client.geoip` by default; Datadog's own rules also use `@network.client.ip`), and `location` goes with `impossible_travel` only.

### `detection` (DatadogDetection)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `method` | string | optional | `threshold` | `threshold`, `new_value`, `anomaly`, `impossible_travel`, `third_party`, or `sequence`. Default: `threshold`. |
| `window` | duration | optional | `5m` | The sliding window the cases are tested over: `0`, `1m`, `5m`, `10m`, `15m`, `30m`, `1h`, `2h`, `3h`, `6h`, `12h`, or `1d`. Default: `5m`. `anomaly`: `30m` only, the window Datadog stores. Not set with `new_value` or `sequence`, which have none. |
| `learning` | duration | optional | per method | How long Datadog learns what is normal. `new_value`: `0d` to `30d` (default `1d`). `anomaly`: `1h`, `6h`, `12h`, `1d`, `2d`, `7d`, or `14d`. `impossible_travel`: `1d` to `30d`, a baseline of each user's locations. |
| `learning_threshold` | integer | optional | — | `new_value` only, instead of `learning`: learn until a value has been seen this many times, `0` or `1`. |
| `forget_after` | duration | with `new_value` | — | `new_value` only, required: a learned value unseen for this long is new again, `1d` to `30d`, at least `learning`. |
| `bucket` | duration | optional | Datadog's | `anomaly` only: the time bucket the baseline is computed on: `5m`, `10m`, `15m`, `30m`, `1h`, or `3h`. |
| `tolerance` | integer | optional | Datadog's | `anomaly` only: how far above the baseline counts as anomalous, 1 to 5. |
| `baseline_user_locations` | boolean | optional | whether `learning` is set | `impossible_travel` only: learn each user's usual locations first. Default: `true` when `learning` is set (its duration), else `false`; `true` alone takes Datadog's duration. |
| `detect_ip_transitions` | boolean | optional | `false` | `impossible_travel` only: detect transitions between IP addresses of the same user. |
| `signal_title` | string | optional | Datadog's | `third_party` only: the signal's title, with template variables such as `{{@title}}`. |
| `default_severity` | string | optional | [derived](#severity) | `third_party` only: the severity of a finding no case matches. Default: from `response.alert_severity`, else `info`. |
| `default_notify` | list[string] | optional | `[]` | `third_party` only: who is notified of a finding no case matches, as a case's `notify`. |
| `steps` | list[[DatadogStep](#detectionsteps-datadogstep)] | with `sequence` | — | `sequence` only: two to ten steps, in the order they must match. |

Each method takes only its own settings:

| Method | Settings it takes | Notes |
|--------|-------------------|-------|
| `threshold` | none | Every case has a `condition`, whose numbers are whole. |
| `new_value` | `learning` or `learning_threshold`, `forget_after` (required) | Every query has `new_value`. No `window` (Datadog refuses one) and no case `condition`. `learning: 0d` means a signal for every new value after the first is learned; `learning_threshold` learns until a value has been seen that many times instead. |
| `anomaly` | `learning`, `bucket`, `tolerance` | `window` is `30m`. A case's `condition` is optional; its numbers are the percentiles `0.95`, `0.99`, `0.995`, or `0.999`, with `>` or `>=`: `a > 0.995` fires when the count beats 99.5% of past periods. |
| `impossible_travel` | `learning`, `baseline_user_locations`, `detect_ip_transitions` | Cases have no `condition`. Setting `learning` turns on the location baseline, for that long; `baseline_user_locations: true` alone turns it on for Datadog's duration. No setting is required. |
| `third_party` | `signal_title`, `default_severity`, `default_notify` | Each query is a root query (`query` and `group_by`). Every case has a `query`, which picks its findings out of the root queries', and no `condition`; a finding no case matches takes `default_severity`. Cases may go unnamed or share a name. |
| `sequence` | `steps` (required) | No `window`. Each step's `condition` compares the queries, and every query is in some step's condition; each case's `condition` compares the **steps** by name, and every case has one. A step after the first must match within its `within` of the step before it. |

### `detection.steps[]` (DatadogStep)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | What case conditions call the step: `[a-z][a-z0-9_]*`, unique among the steps. |
| `condition` | string | yes | — | Comparisons of query names, in [the condition grammar](#the-condition-grammar), with whole numbers: `failed > 5`. |
| `window` | duration | yes | — | The window the step's condition is tested over: `1m` to `1d`, a `detection.window` value other than `0`. |
| `within` | duration | after the first | — | Every step but the first: how soon after the step before it this one must match, `1m` to `1d`. Not set on the first step. |

Datadog links steps by transitions, each from a parent step to a child step. It accepts only a chain (every step but one is the child of exactly one transition, and no step is the parent of two), so the steps' order says the transitions, and `within` is the transition's window.

### `schedule` (DatadogSchedule)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `rrule` | string | yes | — | When the rule runs: an RFC 5545 recurrence rule without its `RRULE:` prefix, in upper case: `FREQ=HOURLY;INTERVAL=1`. |
| `timezone` | string | yes | — | The IANA time zone the rule's times are read in: `UTC`, `Europe/Brussels`. |
| `start` | string | optional | — | The first run, local time in `timezone`, as `YYYY-MM-DDThh:mm:ss`. With `start`, runs are at least 30 minutes apart. |

A scheduled rule keeps its `detection.window` (still at most `1d`) and `signal` durations: each run reads the window before it.

### `calculated_fields[]` (DatadogCalculatedField)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | What queries call the field, as `#name` in a search or in `group_by`: a letter, then letters, digits, `_`, `.`, or `-`; unique in the block. |
| `expression` | string | yes | — | How the field is computed from the event, in Datadog's calculated field syntax: `lower(@network.client.host)`. |

### `cases[]` (DatadogCase)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | optional | `""` | The case's name. Required, and unique, when the block has more than one case, but under `third_party`. |
| `condition` | string | with `threshold` | — | Comparisons of query names with whole numbers or other queries, joined by `&&` or `\|\|`, grouped by parentheses, two conditions ordered by `THEN`: `failed > 10 && success > 0`. Required with `threshold` and `sequence` (whose conditions name steps); under `anomaly`, the number is a percentile (0.95, 0.99, 0.995, or 0.999); none with `new_value`, `impossible_travel`, or `third_party`. |
| `query` | string | with `third_party` | — | `third_party` only, required there: the findings of the root queries this case takes, in the Datadog search syntax. |
| `severity` | string | optional | [derived](#severity) | `info`, `low`, `medium`, `high`, or `critical`. Default: from `response.alert_severity`, else `info`. |
| `notify` | list[string] | optional | `[]` | Tenant notification aliases or raw `@handles`. Left out in a `PREVIEW` deploy. |

### `signal` (DatadogSignal)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `group_by` | list[string] | optional | none | Matches with the same values of these fields update one signal. Each is in some query's `group_by`. Default: no signal grouping. |
| `keep_alive` | duration | optional | `1h` | The signal stays open while a case matches again within this time: a `detection.window` value, at least the window. Default: `1h`. |
| `max_duration` | duration | optional | `1d` | The signal closes this long after its first match: a `detection.window` value, at least the window. Default: `1d`. |
| `downgrade_non_production` | boolean | optional | `false` | One severity level lower when the `env` tag starts with `staging`, `test`, or `dev`. Default: `false`. |
| `group_in_notification_title` | boolean | optional | `false` | Notifications put the group-by values in their title. Default: `false`. |

### Durations

Datadog takes each duration as a number in one unit, from a fixed list. A duration is written as text from the list below (`0` may also be the number `0`), never as a number of seconds, and never as ISO 8601.

`detection.window`, `signal.keep_alive`, and `signal.max_duration` take the window values, sent in seconds; a step's `window` and `within` take them too, but `0`:

| Written | Seconds |
|---------|---------|
| `0` | 0 |
| `1m` | 60 |
| `5m` | 300 |
| `10m` | 600 |
| `15m` | 900 |
| `30m` | 1800 |
| `1h` | 3600 |
| `2h` | 7200 |
| `3h` | 10800 |
| `6h` | 21600 |
| `12h` | 43200 |
| `1d` | 86400 |

- `detection.bucket` is sent in seconds: `5m` (300), `10m` (600), `15m` (900), `30m` (1800), `1h` (3600), or `3h` (10800).
- `detection.learning` under `anomaly` is sent in hours: `1h` (1), `6h` (6), `12h` (12), `1d` (24), `2d` (48), `7d` (168), or `14d` (336).
- `detection.learning` under `new_value` (`0d` to `30d`) and `impossible_travel` (`1d` to `30d`), and `detection.forget_after` (`1d` to `30d`), are whole days, `<n>d` with no sign and no leading zero, sent as the number of days.

### The condition grammar

```text
condition  = expr ( "THEN" expr )?
expr       = and_expr ( "||" and_expr )*
and_expr   = operand ( "&&" operand )*
operand    = comparison | "(" expr ")"
comparison = query_name ( ">" | ">=" | "<" | "<=" ) ( number | query_name )
query_name = [a-z][a-z0-9_]*
number     = [0-9]+ ( "." [0-9]+ )?
```

White space between tokens is ignored. The query name comes first (Datadog: "`a > 3` is allowed; `3 < a` is not"); the right side is a number or another query (`exits > enters`). Every name MUST be a query's name in the block, its own or its default; in a case condition under `sequence`, a step's name instead. `THEN`, in upper case, at most once and outside parentheses, orders two conditions: the first holds, then the second, within the window (`failed > 4 THEN success > 0`, as Datadog's own rules write it). Datadog refuses `=`, `==`, `!=`, `!`, `and`, `or`, a lower-case `then`, a second `THEN`, a sign, an exponent, and `THEN` when `detection.window` is `0`; the grammar has no room for them. Datadog does not document whether `&&` binds tighter than `||` in a condition, so a group (between a pair of parentheses, or either side of `THEN`) that mixes them is a warning ([advisories](#advisories)). The condition is sent as written, trimmed.

### Constraints

Static validation MUST reject a block that breaks any of these, and report the code at the path given:

| Code | Constraint | Path |
|------|------------|------|
| `datadog_method_unsupported` | `detection.method` is `threshold`, `new_value`, `anomaly`, `impossible_travel`, `third_party`, or `sequence`. Datadog's `hardcoded` is refused with its own message: Datadog creates no such rule | `detection.method` |
| `datadog_duration` | A duration is one its key accepts ([durations](#durations)): `window`, `keep_alive`, and `max_duration` from the window list, and `window` `30m` under `anomaly`; a step's `window` and `within` from the window list but `0`; `bucket` from its list; `learning` in its method's unit and range; `forget_after` `1d` to `30d` | the key |
| `datadog_window_order` | `signal.keep_alive` and `signal.max_duration`, written or default, are each at least `detection.window` (none under `new_value` and `sequence`, `30m` under `anomaly`); `signal.max_duration` is at least `signal.keep_alive`; a `threshold` window of `0` has `keep_alive` and `max_duration` of `0`. Reported once per path | the signal key when written, else `detection.window`; for the order of the two signal keys, `signal.max_duration` unless only `keep_alive` is written |
| `datadog_query_name` | A written `name` matches `[a-z][a-z0-9_]*`, and no two queries go by one name, written or default | `queries.<N>.name`, or `queries.<N>` for an unnamed duplicate |
| `datadog_measure` | A query sets at most one measure. Under `new_value`, every query sets `new_value`, with one to five fields; under any other method, none does. An `impossible_travel` query sets no measure. `location` is a non-blank field, under `impossible_travel` only. | the second measure, `queries.<N>.new_value`, `queries.<N>.location`, or `queries.<N>` |
| `datadog_detection_option` | `detection` sets only the settings its method takes; `new_value` and `sequence` set no `window`, `sequence` sets `steps`; sets `forget_after`, at least `learning`, and sets `learning` or `learning_threshold` (`0` or `1`), not both; `impossible_travel` sets no `learning` with `baseline_user_locations: false`; `tolerance` is a whole number from 1 to 5 | the key, or `detection` for a missing `forget_after` |
| `datadog_signal_group_by` | Every `signal.group_by` field is in some query's `group_by` | `signal.group_by.<N>` |
| `datadog_condition` | Under `threshold` and `sequence`, every case has a `condition`; under `new_value`, `impossible_travel`, and `third_party`, none does (Datadog: `This detection method requires a case without a condition`). Under `sequence`, a case's condition names steps, not queries, with whole numbers. A condition is a string that follows [the grammar](#the-condition-grammar) and names only the block's queries. Under `threshold`, its numbers are whole; under `anomaly`, it uses `>` or `>=` and compares with `0.95`, `0.99`, `0.995`, or `0.999`. `THEN` needs a window other than `0`. Under `threshold` and `anomaly`, when at least one case has a condition and every condition parses and names only the block's queries, every query is named by some condition, on either side of a comparison. | `cases.<N>.condition`, or `cases.<N>` when missing; `queries.<N>.name`, or `queries.<N>` when unnamed, for an unused query |
| `datadog_severity` | A case `severity`, and `detection.default_severity`, is `info`, `low`, `medium`, `high`, or `critical`, in lower case | `cases.<N>.severity`, `detection.default_severity` |
| `datadog_case_name` | In a block with more than one case, every case has a `name` that is not blank, and no two cases share one: Datadog refuses an empty or a repeated case name then. Not under `third_party`, whose cases Datadog takes unnamed or alike | `cases.<N>.name`, or `cases.<N>` when missing |
| `datadog_tag` | A tag is at most 200 characters, starts with an ASCII letter or digit, holds only ASCII letters, digits, `_`, `-`, `:`, `.`, and `/`, and does not end with `:`: Datadog refuses any other. Upper case is allowed: Datadog keeps it on the rule | `tags.<N>` |
| `datadog_third_party` | Under `third_party`, a query sets only `query` and `group_by`, and every case has a non-blank `query`; under any other method, no case has a `query` | the query's other key, `cases.<N>.query`, or `cases.<N>` when missing |
| `datadog_sequence` | Under `sequence`: two to ten `steps`; each step's `name` matches `[a-z][a-z0-9_]*` and no two steps share one; each step's `condition` follows [the grammar](#the-condition-grammar), names only the block's queries, and compares with whole numbers; every query is named by some step's condition; every step but the first sets `within`, and the first does not | `detection.steps`, `detection.steps.<N>.name`, `.condition`, `.within`, or `detection.steps.<N>` when `within` is missing; `queries.<N>.name`, or `queries.<N>` when unnamed, for an unused query |
| `datadog_schedule` | `schedule.rrule` is an RFC 5545 recurrence rule without a prefix: `KEY=VALUE` parts in upper case joined by `;`, with exactly one `FREQ` (`SECONDLY`, `MINUTELY`, `HOURLY`, `DAILY`, `WEEKLY`, `MONTHLY`, or `YEARLY`), each key among RFC 5545's (`FREQ`, `UNTIL`, `COUNT`, `INTERVAL`, `BYSECOND`, `BYMINUTE`, `BYHOUR`, `BYDAY`, `BYMONTHDAY`, `BYYEARDAY`, `BYWEEKNO`, `BYMONTH`, `BYSETPOS`, `WKST`) at most once, and `INTERVAL` and `COUNT` positive whole numbers; with `start`, a `SECONDLY` rule has an `INTERVAL` of at least 1800 and a `MINUTELY` rule one of at least 30. `schedule.timezone` is an IANA time zone name. `schedule.start` is a date and time, `YYYY-MM-DDThh:mm:ss`, with no offset | `schedule.rrule`, `schedule.timezone`, `schedule.start` |
| `datadog_calculated_field` | `calculated_fields` is set only with `schedule` (Datadog: `Calculated fields are only allowed for Cloud SIEM scheduled rules`); each `name` is a letter followed by letters, digits, `_`, `.`, or `-`, and unique; each `expression` is not blank | `calculated_fields`, `calculated_fields.<N>.name`, `calculated_fields.<N>.expression` |
| `datadog_rule_reference` | A query's `rules` is set only with `from: signals`, is not empty, and lists UUIDs, each once | `queries.<N>.rules`, or `queries.<N>.rules.<M>` |

The same tag rule applies at deploy to the tenant's `tags`, reported as `datadog_tag` at deploy. A notification alias the tenant does not define fails deploy with `datadog_notification_alias` ([deploy codes](#deploy-codes)). `datadog_rule_reference` is also the code of a `rules` UUID that names no rule of the workspace, a rule without a `datadog` block, or the rule itself (workspace validation), and of a named rule with no Datadog id on the tenant (deploy).

Datadog's own limits that the block does not check are left to its validation endpoint: an expression's functions (`Invalid calculated field expression`), and the most queries a rule takes (ten).

### Advisories

Validation reports these as warnings ([validation](../validation.md#platform-advisories)):

| Code | When |
|------|------|
| `datadog_condition_mixed` | One group of a condition (between a pair of parentheses, or either side of `THEN`) joins comparisons with both `&&` and `\|\|`, whose precedence Datadog does not document. Reported at `cases.<N>.condition`. Add parentheses, split it into two cases, or keep to one operator. |
| `datadog_message_template` | `message` holds a template tag that is a conditional or a helper by its form and that Datadog's template-variable list does not name. Reported at `message`. |

### Name

The Datadog `name` is the block's `name`, else the opentide rule's `name`. Datadog does not require names to be unique, and deploy never looks a rule up by name.

### Severity

A case's `status` is its `severity`. Without one, it is mapped from the rule's `response.alert_severity`, compared without case:

| `response.alert_severity` | Case `status` |
|---------------------------|---------------|
| `Informational` | `info` |
| `Low` | `low` |
| `Medium` | `medium` |
| `High` | `high` |
| `Critical` | `critical` |
| missing | `info` |

### Message

The `message` is the block's, with trailing white space removed, sent as written: Datadog renders its template variables (`{{@usr.email}}`, `{{events_matched_per_query.failed}}`).

Without one, deploy writes it in the sections Datadog's own rules use, joined by a blank line:

1. `## Goal`, then the rule's `description`, trimmed.
2. `## Strategy`, then one line per query, ``- Query `<name>` searches <from>: `<query>` `` (``- Root query searches logs: `<query>` `` under `third_party`), the query as written, trimmed, and its backticks turned into `'`; then `- Detection method: <method>, over a <window> window.` (`- Detection method: <method>.` for `new_value` and `sequence`, which have no window; the window is `30m` for `anomaly`); under `sequence`, one line per step, ``- Step `<name>`: `<condition>` over <window>.``, or ``- Step `<name>`: `<condition>` over <window>, within <within> of `<previous step>`.`` after the first; with a schedule, ``- Runs on the schedule `<rrule>` (<timezone>).``; then one line per case, ``- <case name>: `<condition>` `` (``- <case name>: query `<query>` `` under `third_party`), or `- <case name>.` without either, where a case with no name is `A case`.
3. `## Triage and response`, then `response.procedure`, trimmed, when the rule has one. A procedure that is a mapping is written as one `### <key>` section per non-null entry.

Every text taken from the rule has `{{` written as `{ {` and `}}` as `} }`, so Datadog never reads it as a template.

### Tags

The rule's tags are, in this order, without duplicates:

1. the block's `tags`;
2. `source:<value>` for each plain `source:` term in the queries, lower-cased, in the order they appear: a term that starts the query or follows white space, `(` or `+`, with no wildcard (`*`, `?`), and not negated by `-` or `NOT`;
3. `tactic:<ta id>-<slug>` for each tactic of the rule's techniques, in ATT&CK's tactic order (Reconnaissance, Resource Development, Initial Access, Execution, Persistence, Privilege Escalation, Stealth, Defense Impairment, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact), `Defense Evasion` read as `Stealth`;
4. `technique:<t id>-<slug>` for each technique, a sub-technique replaced by its parent, in the rule's order;
5. `security:attack`, unless a block tag already names a category (`security:` followed by anything, in any case, such as `security:compliance`): `security:` tags are Datadog's rule categories, and a block that names any says which the rule has (`security:attack` too, when it is one);
6. `opentide_uuid:<metadata.uuid>`, lower-case;
7. the tenant's `tags`;
8. `opentide_strategy:preview`, in a `PREVIEW` deploy.

The rule's techniques are its `techniques`, then those inherited through `detection_model`, the same union [elastic-1.0](elastic-1.0.md#attck) uses, read from the [ATT&CK vocabulary](../../vocabularies/att&ck.vocab.toml); techniques outside Enterprise ATT&CK are left out. A slug is the name lower-cased, with each run of other characters than `a`–`z` and `0`–`9` replaced by one `-`, and no `-` at either end: `T1110` is `technique:t1110-brute-force`. A source tag that would break the [tag rule](#constraints) is left out. The `opentide_uuid` tag helps people find opentide's rules in Datadog. It is advisory only: deploy never reads it.

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline.
- **Target:** every `queries[].query`: `(<query>) -((E1) OR (E2))`.
- **Operators:** `cidr` on an `@` attribute (IPv4 and IPv6), `is` with numbers and booleans (a negative number is escaped, `@f:\-1`, since a leading `-` negates a term; [datadog 1.0](../languages/datadog-1.0.md)), and the string operators for a value that has no letter (`"123456789012"`, `10.20.`). A value with a letter is `exclusion_operator_unsupported`: Datadog documents attribute search as case-sensitive ([search syntax](https://docs.datadoghq.com/logs/explorer/search_syntax/)) and has no flag. Tags are not documented either way and are refused the same.
- **Consequence:** most user, host and process names cannot be excluded with `match` here. `raw` does it, with the case written by its author (`@usr.name:svc_scanner`), in the rule.
- **Missing fields:** an event without the attribute does not match the term, so the negation keeps it.
- **Not used:** Datadog's own suppressions, a separate object with its own expiry: two mechanisms would need two behaviours for one entry.
- **Goldens:** [datadog.yaml](../../fixtures/exclusions/compiled/datadog.yaml).

### Compiled body

Keys are sent in the order of this table. A key marked "when set" is left out otherwise.

| Datadog property | From |
|------------------|------|
| `name` | [Name](#name) |
| `type` | `log_detection` |
| `isEnabled` | `false` under `DISABLEMENT`, else `true` |
| `queries[]` | Each query, in order: `name` (its own, else the default; a `new_value` query without one is sent without), `query` (trimmed; with `rules`, [the reference clause](#rule-references) first), `dataSource` (`from`; `signals` is `security_signals`), `aggregation`, `groupByFields` (`group_by`, `[]` when unset), `distinctFields`, `metrics` (when set), `hasOptionalGroupByFields: true` (when `keep_missing_groups` is `true`). Not sent under `third_party`: Datadog derives it from `thirdPartyCases`, and refuses an update that sends it |
| `cases[]` | Each case, in order: `name` (`""` when unset), `status` ([severity](#severity)), `condition` (when set), `notifications` (each alias resolved through the tenant, each `@handle` as written; `[]` under `PREVIEW`). Not sent under `third_party`, as `queries[]` |
| `thirdPartyCases[]` | `third_party` only: each case, in order: `name` (`""` when unset), `status`, `query` (trimmed), `notifications` (as in `cases[]`) |
| `options` | `detectionMethod` (`anomaly` is `anomaly_detection`, `sequence` is `sequence_detection`), `evaluationWindow` (`0` under `new_value` and `sequence`, `1800` under `anomaly`), `keepAlive`, `maxSignalDuration` (seconds), `decreaseCriticalityBasedOnEnv`, then the method's own options (below) |
| `schedulingOptions` | `schedule`, when set: `rrule`, `timezone`, then `start` when set, each as written |
| `calculatedFields` | `calculated_fields`, when set: each `name` and `expression`, as written |
| `groupSignalsBy` | `signal.group_by`, when set and not empty |
| `hasExtendedTitle` | `signal.group_in_notification_title` is `true` |
| `message` | [Message](#message) |
| `tags` | [Tags](#tags) |

The measure becomes `aggregation` and its field:

| Measure | `aggregation` | Field |
|---------|---------------|-------|
| none | `count` | — |
| `count_distinct` | `cardinality` | `distinctFields: [field]` |
| `sum` | `sum` | `metrics: [field]` |
| `max` | `max` | `metrics: [field]` |
| `new_value` | `new_value` | `metrics: fields` |
| (method `impossible_travel`) | `geo_data` | `metrics: [location]`, `["@network.client.geoip"]` by default |

`distinctFields` is always sent, `[]` when the measure has no distinct field. The method's options:

| Method | Option | Keys, in order |
|--------|--------|----------------|
| `threshold` | none | — |
| `new_value` | `newValueOptions` | `forgetAfter` (days), then `learningMethod: duration` and `learningDuration` (days, `1d` when unset), or, with `learning_threshold`, `learningMethod: threshold` and `learningThreshold` |
| `anomaly` | `anomalyDetectionOptions` | `bucketDuration` (seconds), `learningDuration` (hours), `detectionTolerance`, each when set; `{}` when none is |
| `impossible_travel` | `impossibleTravelOptions` | `baselineUserLocations` (`baseline_user_locations`, else whether `learning` is set), `baselineUserLocationsDuration` (days, when `learning` is set), `detectIpTransition: true` (when `detect_ip_transitions` is `true`) |
| `third_party` | `thirdPartyRuleOptions` | `signalTitleTemplate` (`signal_title`, when set), `defaultStatus` (`default_severity`, else [derived](#severity) as a case's), `defaultNotifications` (`default_notify`, resolved as a case's `notify`; `[]` under `PREVIEW`), `rootQueries` (each query: `query` trimmed, `groupByFields`, `[]` when unset) |
| `sequence` | `sequenceDetectionOptions` | `steps` (each: `name`, `condition` trimmed, `evaluationWindow` in seconds), then `stepTransitions` (for each step after the first: `parent`, the step before it; `child`, the step; `evaluationWindow`, its `within` in seconds) |

The complete fixture's first deploy sends:

```json
{
  "method": "POST",
  "path": "/api/v2/security_monitoring/rules",
  "body": {
    "name": "Okta brute force followed by a successful login",
    "type": "log_detection",
    "isEnabled": true,
    "queries": [
      {
        "name": "failed",
        "query": "source:okta @evt.name:user.session.start @evt.outcome:FAILURE",
        "dataSource": "logs",
        "aggregation": "count",
        "groupByFields": [
          "@usr.email"
        ],
        "distinctFields": []
      },
      {
        "name": "success",
        "query": "source:okta @evt.name:user.session.start @evt.outcome:SUCCESS",
        "dataSource": "logs",
        "aggregation": "count",
        "groupByFields": [
          "@usr.email"
        ],
        "distinctFields": []
      }
    ],
    "cases": [
      {
        "name": "brute force then success",
        "status": "high",
        "condition": "failed > 10 && success > 0",
        "notifications": [
          "@slack-soc-alerts"
        ]
      }
    ],
    "options": {
      "detectionMethod": "threshold",
      "evaluationWindow": 300,
      "keepAlive": 3600,
      "maxSignalDuration": 86400,
      "decreaseCriticalityBasedOnEnv": true
    },
    "groupSignalsBy": [
      "@usr.email"
    ],
    "hasExtendedTitle": true,
    "message": "{{@usr.email}} failed to log in {{events_matched_per_query.failed}} times, then succeeded.",
    "tags": [
      "team:identity",
      "source:okta",
      "tactic:ta0006-credential-access",
      "technique:t1110-brute-force",
      "security:attack",
      "opentide_uuid:00000000-0000-4000-8003-000000000110",
      "managed-by:opentide"
    ]
  }
}
```

### Rule references

A query with `from: signals` counts the signals other rules create. Its `rules` names them by their opentide UUID, so the file never holds a Datadog id, which differs per tenant and exists only once a rule is deployed. Deploy, compiling for a tenant, reads each named rule's id on that tenant from [deployment state](../deployment-state.md) (`platforms.datadog.<tenant>` of its shard) and sends the query as

```text
@workflow.rule.id:(<id> OR <id> …) (<query>)
```

the ids in the order of `rules`, and the clause alone when the query is `*`. `@workflow.rule.id` is the attribute every Datadog signal carries for the rule that created it (Datadog's own correlation rules filter on it; a signals search on it returns that rule's signals and only those). A Datadog rule's own id, such as a default rule's, is written in the query as it is (`@workflow.rule.id:def-000-h6a`): `rules` is for opentide's rules only.

- **Order.** In one deploy, a tenant's rules are sent so that every rule named by another's `rules` goes before it, the rest in their usual order. A rule created in the run records its id as soon as its create returns ([deploy](#deploy)), so the rule after it reads that id. Rules that name each other in a cycle keep their usual order.
- **No id.** A named rule with no id on the tenant (not deployed there, refused, or deleted) fails the rule that names it with `datadog_rule_reference`, naming both rules and the tenant, before any request for it. Nothing is created or changed.
- **Dry run.** Without a tenant, each id is shown as `<rule:<uuid>>`, as notification aliases show as `<tenant:notifications.<alias>>`.
- **Drift.** The ids are part of the compiled query, so a redeploy is unchanged while the named rules keep their ids, and updates the query when one is created again with a new id.
- **`--live`.** `validate query --live` resolves the ids the same way, from the deployment state of the tenant it checks; a named rule with no id there fails that rule's check with `datadog_rule_reference`.

### Rule id

The deployment state keeps Datadog's rule id as text. No pattern is set on the id: every id in Datadog's published content is three groups of three characters (`m0o-hto-lkb`), but Datadog documents no format, and a pattern would refuse real shards if the format differs ([deployment state](../deployment-state.md#shard-format)).

### Tenant setup

```toml
[platform]
enabled = true
name = "Datadog Cloud SIEM"
description = "Datadog Cloud SIEM detection rules."

[[tenants]]
name = "datadog-eu"
strategies = ["RELEASE"]
[tenants.setup]
site = "datadoghq.eu"
api_key = "$DD_API_KEY"
app_key = "$DD_APP_KEY"
tags = ["managed-by:opentide"]
[tenants.setup.notifications]
soc = "@slack-soc-alerts"
```

| `tenants.setup` field | Type | Required | Default | Meaning |
|-----------------------|------|----------|---------|---------|
| `site` | string | yes, unless `api_url` | — | The Datadog site: `datadoghq.com`, `us3.datadoghq.com`, `us5.datadoghq.com`, `datadoghq.eu`, `ap1.datadoghq.com`, `ap2.datadoghq.com`, `uk1.datadoghq.com`, `ddog-gov.com`, or `us2.ddog-gov.com`. Calls go to `https://api.<site>`. |
| `api_url` | string | no | from `site` | An HTTPS base URL that replaces the site's, for a site Datadog adds later or a proxy |
| `api_key` | string | yes | — | The organisation's API key, sent as `DD-API-KEY`. MUST be a `$ENV` reference. |
| `app_key` | string | yes | — | An application key, sent as `DD-APPLICATION-KEY`. MUST be a `$ENV` reference. |
| `tags` | list[string] | no | `[]` | Tags added to every rule on the tenant |
| `notifications` | table | no | `{}` | Alias to Datadog handle (`soc = "@slack-soc-alerts"`): what a case's `notify` aliases resolve to |

The application key needs `security_monitoring_rules_read` and `security_monitoring_rules_write` (validation needs write), and `logs_read_data` for `opentide query` and for checking searches live. Use a service account's scoped key. `opentide doctor --live` reads the rule list with the key to check it. A `site` outside the list with no `api_url` fails the tenant with `datadog_site`.

### Deploy

Datadog is **state-backed**, like SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, and Google SecOps:

- **Where.** `platforms.datadog.<tenant>` in `.opentide/states/deployment/<uuid>.json`. The tenant key is the configured tenant `name`, whitespace-stripped.
- **Shape.** The `id` of the create response, verbatim ([rule id](#rule-id)).
- **No orphan creates.** Deploy MUST NOT create a rule unless the returned id can be kept (`deployment_state_ignored`, `deployment_state_unpersisted`), as on every state-backed platform. A CI run that can keep the id in no record (a push run without `RELEASE`) still adopts a rule by its tag and creates only a rule no tag matches, with its id in the `external_id_recorded` log line; a pull-request run keeps it in the [inflight id record](#pull-request-staging).
- **Writes.** The binding is written as soon as the create returns, and removed after a successful `DELETE`, or when the rule is found gone under `DISABLEMENT` or `DELETION` (a `404` only once the organisation's rule list confirms it, [failure handling](#deploy)).

Paths are relative to `https://api.<site>` (or the tenant's `api_url`), and every request carries `DD-API-KEY` and `DD-APPLICATION-KEY`.

| Block status strategy | Binding | Datadog calls |
|-----------------------|---------|---------------|
| `INERT` | any | none |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | `POST /api/v2/security_monitoring/rules/validation` with the compiled body (`204`), then `POST /api/v2/security_monitoring/rules` with it; the `id` of the answer is recorded |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | `GET /api/v2/security_monitoring/rules/{id}`; when a property opentide owns differs ([unchanged rules](#unchanged-rules)), validation, then `PUT` the same path with the update body; else nothing (`rule_unchanged`) |
| `DISABLEMENT` | present | `GET`, then, unless the rule is already disabled, `PUT` with `{"isEnabled": false, "version": <version>}`. Not validated: a rule Datadog would now refuse is still disabled. |
| `DELETION` | present | `GET`, then `DELETE /api/v2/security_monitoring/rules/{id}` (`204`), then the binding is removed. A `404` to the `GET` or the `DELETE` is confirmed against the organisation's custom rules (`GET /api/v2/security_monitoring/rules`, 100 per page, every page until the paging metadata says the last, at most 1000 pages), listed after the `404`: an id absent from the complete list is gone, `skipped`, already gone ([deployment](../deployment.md)), and the binding is removed with `datadog_rule_missing`; a list that holds the id, fails on any page, or exceeds 1000 pages fails the rule (`datadog_request_failed`, with the `404` and what the list showed) and keeps the binding. A `DELETE` resent after a gateway's answer (`502` to `504`) and answered `404` is the first copy's work, a delete, on the same confirmation. A `GET` answering `isDeleted: true` is gone as read, with no list. |
| `DISABLEMENT`, `DELETION` | none | `external_id_missing` (warning), no call |

Every rule form of 1.2 (third-party, sequence, scheduled, and a rule with `rules`) takes these calls and records its id in deployment state as every other rule does; none has a lifecycle of its own.

**An unconfirmed create.** A `POST /api/v2/security_monitoring/rules` that gets no answer (a timeout, a reset connection) or a `5xx` may have created the rule. Deploy MUST NOT report it deployed or failed until it has looked for it: it lists the organisation's custom rules (`GET /api/v2/security_monitoring/rules?page[size]=100&page[number]=N`, from `0` until the paging metadata of the answer says the last page was read, as [Pull-request staging](#pull-request-staging) states; rules with `isDefault: true` or `isDeleted: true` are left out) and matches a whole tag, trimmed, equal to `opentide_uuid:<uuid>`, exact case.

- **No rule matches:** the create is sent once more, and only once. If that create is unconfirmed too, the rule fails with `datadog_create_unconfirmed`.
- **Exactly one rule matches:** its `id` is recorded in the deployment state as the create's, through the same write as any create's id, and the rule is reported created, with the warning `datadog_create_confirmed`.
- **More than one rule matches:** the rule fails with `datadog_rule_duplicated`, naming every matching `id`; nothing is recorded.
- **The listing fails** (any non-2xx after the retries, an answer that is not a list of rules, or more than 100 000 rules): the rule fails with `datadog_create_unconfirmed`, and the listing's error is reported with it.

Deploy MAY reuse one listing of a tenant for several unconfirmed creates of a run, but only for creates that had failed (their `5xx` received, or the wait for an answer over) before that listing began: a listing begun while a create was still on its way may miss the rule the create made, and sending it once more would make two. A run that may not keep an id (`deployment_state_unpersisted`) sends no create, so it never has one to recover.

**Concurrency.** Deploy MAY send several rules of one tenant at once; opentide sends at most four. Results, log lines, and deployment-state writes MUST follow the plan's order whatever order the answers arrive in, and a rule sent at once with one that stops the tenant MUST still have its deployment-state change written. Rate limits are the organisation's: each request waits out its own `429` (`X-RateLimit-Reset`) as below, whatever the other requests in flight do.

A `PREVIEW` deploy creates or updates the rule **enabled**, with every case's `notifications` empty, and tags it `opentide_strategy:preview`. Datadog has no mode that runs a rule without creating signals, so a preview rule's signals show in the Signals Explorer, and Datadog's notification rules, which route signals whatever a rule says, may still notify: teams exclude `opentide_strategy:preview` from them. Promoting a preview rule changes its notifications and tags, which may restart a `new_value` or `impossible_travel` rule's learning period.

**The update body** is the compiled body without `type`, with the defaults Datadog holds for what it leaves out written in (each query's `hasOptionalGroupByFields: false`, `groupSignalsBy: []`, an impossible travel rule's `detectIpTransition: false`, `schedulingOptions: null` for a rule without a `schedule`, and `calculatedFields: []` for one without `calculated_fields`, whether or not it has the other: a `PUT` keeps what it leaves out, so each is cleared on its own) and with the `version` the `GET` returned, last. Its update, on a rule whose `GET` answered `version: 3`, sends:

```json
{
  "method": "PUT",
  "path": "/api/v2/security_monitoring/rules/q7x-2mf-k9d",
  "body": {
    "name": "Okta brute force followed by a successful login",
    "isEnabled": true,
    "queries": [
      {
        "name": "failed",
        "query": "source:okta @evt.name:user.session.start @evt.outcome:FAILURE",
        "dataSource": "logs",
        "aggregation": "count",
        "groupByFields": [
          "@usr.email"
        ],
        "distinctFields": [],
        "hasOptionalGroupByFields": false
      },
      {
        "name": "success",
        "query": "source:okta @evt.name:user.session.start @evt.outcome:SUCCESS",
        "dataSource": "logs",
        "aggregation": "count",
        "groupByFields": [
          "@usr.email"
        ],
        "distinctFields": [],
        "hasOptionalGroupByFields": false
      }
    ],
    "cases": [
      {
        "name": "brute force then success",
        "status": "high",
        "condition": "failed > 10 && success > 0",
        "notifications": [
          "@slack-soc-alerts"
        ]
      }
    ],
    "options": {
      "detectionMethod": "threshold",
      "evaluationWindow": 300,
      "keepAlive": 3600,
      "maxSignalDuration": 86400,
      "decreaseCriticalityBasedOnEnv": true
    },
    "groupSignalsBy": [
      "@usr.email"
    ],
    "hasExtendedTitle": true,
    "message": "{{@usr.email}} failed to log in {{events_matched_per_query.failed}} times, then succeeded.",
    "tags": [
      "team:identity",
      "source:okta",
      "tactic:ta0006-credential-access",
      "technique:t1110-brute-force",
      "security:attack",
      "opentide_uuid:00000000-0000-4000-8003-000000000110",
      "managed-by:opentide"
    ],
    "schedulingOptions": null,
    "calculatedFields": [],
    "version": 3
  }
}
```

#### Leaving `third_party`

A stored rule that holds third-party cases and whose block now sets another `method` is updated in place, with `cases` and without `thirdPartyCases`: Datadog refuses a `PUT` that has both ([RFC 0031](../../rfcs/0031-datadog-third-party-sequence-scheduled-rules.md)), and whether an empty list counts as having them is not known. A `PUT` keeps what it leaves out, so the old third-party cases may stay.

- Deploy MUST warn `datadog_third_party_cases_kept` when the rule in the `PUT`'s answer still has a non-empty `thirdPartyCases`. The rule's id stays recorded.
- When Datadog refuses that `PUT` with a `400`, the rule fails with `datadog_rule_invalid` and deploy MUST give the same warning beside it.
- The warning says how to replace the rule: a deploy with a `DELETION` status, then one with its own status. Deploy MUST NOT replace it by itself, as that ends the rule's id, and in a pull request it would delete production's rule.

**Unverified:** which of the two Datadog does, or whether it drops the old cases itself. No tenant has answered this update.

### Unchanged rules

The deployment state keeps only the id, so drift is found by comparing the rule Datadog holds with the compiled body, with the defaults above written in:

- **Compared:** `name`, `isEnabled`, `queries`, `cases`, `thirdPartyCases`, `options`, `schedulingOptions`, `calculatedFields`, `message`, `tags`, `groupSignalsBy`, and `hasExtendedTitle`. A third-party rule's `queries` and `cases`, which Datadog derives from its `thirdPartyCases`, are not compared.
- **Left to the tenant ([drift](../drift.md#the-unchanged-check)):** every top-level key not in the compared list above (what the answer adds, such as `id`, `version`, `createdAt`, `creationAuthorId`, `defaultTags` and `filters`), and every key inside a compared object that the body does not send, apart from Datadog's own defaults below. These are stated by this rule, not by a list of names.
- **Absent equals default.** A top-level key the body leaves out is compared only when it is in the compared list, where the update body writes its default in; a key the answer leaves out equals `false`, `0`, an empty text, list, or object, or null. Inside an object only the body's keys are compared, and the rest is the tenant's.
- **Lists.** Tags are compared as a set; queries, cases, and other lists keep their order. Text is compared without trailing white space, and `300` equals `300.0`.
- **Datadog's own defaults.** Datadog fills in the method options it was not sent, and a compare fills them in the compiled body first, when the body has that options object and does not set the key: `anomalyDetectionOptions` `bucketDuration: 300`, `learningDuration: 24`, `detectionTolerance: 5`, `instantaneousBaseline: false`, `instantaneousBaselineTimeoutMinutes: 30`; `newValueOptions` `learningThreshold: 0`, `instantaneousBaseline: false`, `instantaneousBaselineTimeoutMinutes: 30`.
- **The anomaly window.** Under `anomaly_detection`, `options.evaluationWindow` is not compared: Datadog stores `1800` on every new anomaly rule whatever it was sent, and keeps an older rule's own value. An update still sends the compiled value.

An unchanged rule is sent no `PUT` and no validation.

**Failure handling.**

- **Rule gone.** A `GET` or `PUT` answered `404`, or a `GET` answering `isDeleted: true`, means the rule is gone. Under `DISABLEMENT` or `DELETION`, the binding is removed with the warning `datadog_rule_missing`, once a `404` is confirmed: Datadog's `404` body does not name the rule, so a route's reads the same, and the organisation's custom rules, listed after the `404` as in the `DELETION` row, must lack the id; a list that holds it or fails fails the rule (`datadog_request_failed`) and keeps the binding. Otherwise deploy creates the rule again and warns `datadog_rule_recreated`, unless the run may not create (`deployment_state_unpersisted`), when the binding is kept and the rule fails.
- **Default rule.** A `GET` answering `isDefault: true` fails the rule with `datadog_rule_default`. Deploy changes and deletes nothing.
- **Invalid.** A `400` from the validation endpoint or a write fails the rule with `datadog_rule_invalid` and Datadog's reasons ([error bodies](#error-bodies)).
- **Concurrent modification.** A `409` on a `PUT` (Datadog's `ConcurrentModification`) means the rule changed after the `GET` read it: `datadog_concurrent_modification`. The next run reads it again.
- **Unauthorized.** A `401` or a `403` stops the tenant with `datadog_tenant_unauthorized`. Its message says what a `403` means once the keys are valid: an application key without the scopes opentide uses (`security_monitoring_rules_read`, `security_monitoring_rules_write`, `logs_read_data`), or Cloud SIEM not activated in the organisation, which makes the rules API answer `403` whatever the key's scopes. DNS, TLS, and timeouts stop it with `datadog_tenant_unreachable`.
- **Unconfirmed create.** A create with no answer, or a `5xx`, is looked for among the organisation's rules before it is resent, at most once ([deploy](#deploy)): `datadog_create_confirmed` when the listing finds it, `datadog_rule_duplicated` when it finds more than one, `datadog_create_unconfirmed` when the listing cannot settle it.
- **Rate limits.** A `429` on any call is retried after the seconds `X-RateLimit-Reset` gives (10 when it gives none), at most three times. A `429` means Datadog did not take the request, so even a create may be resent. A reset more than 120 seconds away is not waited for. Either way the rule then fails with `datadog_rate_limited`.
- **Other answers.** A `GET` or a `DELETE` that got a `502`, `503`, or `504`, or could not connect, is resent on the shared retry policy. A `POST` and a `PUT` are sent once. Any other answer fails the rule with `datadog_request_failed`, with the status and Datadog's message.

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run, and a rule it created is never created a second time. Datadog **adopts**: a rule with no binding for the tenant is looked up on the tenant by its marker before any create, in every run, as the [deploy decisions](../deployment-state.md#deploy-decisions) of deployment state require, and RFC 0041 adds no other way to find a rule.

**The marker.** The tag `opentide_uuid:<uuid>`, the rule's lower-case `metadata.uuid`, which a [compiled body](#tags) already carries in `tags` on every create and update. The tag is sent today (it is how `datadog_create_confirmed` settles an unconfirmed create), so no request golden under [fixtures/platforms/datadog/](../../fixtures/platforms/datadog/) changes: every create and update golden already holds it, and the validation and disable goldens do not send tags.

**The listing.** Adoption reuses the listing of an unconfirmed create ([deploy](#deploy)), call for call:

- `GET /api/v2/security_monitoring/rules?page[size]=100&page[number]=N`, from `0` until the API's own paging metadata says the last page has been read: `meta.page.total_count` (or the total of pages Datadog's list answer carries) reached by the distinct rules read (by `id`, default and deleted rules included), the largest total a page gave, never on a short page alone. Fewer distinct rules read than that total, when a page comes back short or empty, is a shortfall and fails the lookup (`datadog_rule_lookup_failed`). The name of the paging members (`meta.page.total_count`, `meta.page.total_filtered_count`) is not verified against a recording of this endpoint (see Not verified). The calls carry the headers of every call. Rules with `isDefault: true` or `isDeleted: true` are left out. Any other listed rule MUST have an `id`, and `tags` that are a list, `null` or absent; one that does not could be the rule looked for, so it fails the lookup.
- There is **no server-side filter**: the endpoint has none that matches a tag, so the listing reads every custom rule of the organisation, and the tag is matched client-side. A match is exact: one whole tag of the rule, trimmed, equals `opentide_uuid:<uuid>`, in the lowercase deploy writes, with no case folding. A rule whose tags merely contain the uuid does not match. A candidate whose id is already bound to another rule uuid in a shard or an inflight record on this platform and tenant, or listed in any record's `displaced` or `duplicates`, is not a candidate.
- The cap is the same as for a create's listing: more than 100 000 rules (1000 pages of 100) MUST fail the lookup (`datadog_rule_lookup_failed`), never read as "none found". A page that is not a list of rules fails it too.
- **Requests per tenant: one listing per run**, `ceil(n / 100)` requests for `n` custom rules (at least one), made when the first rule of the tenant with no binding needs a lookup, and cached for the run: every later rule of that tenant reads its marker from the cached listing, and a tenant whose rules all have bindings is never listed. A rule is looked up once, before its create, so the cache needs no update for the rules the run creates.
- The listing is shared with the unconfirmed-create path, with one limit that path already has: a listing settles a create only when it began after the create failed. The adoption listing begins before any create of the run, so it MUST NOT settle an unconfirmed create; that create takes a new listing that begins after it, as [deploy](#deploy) states, and that listing replaces the cache.

**Outcomes.** Per rule and tenant, for a rule with no binding (in the deployment shard or the inflight id record ([deployment state](../deployment-state.md))):

| Lookup | Result | Code | Level |
|--------|--------|------|-------|
| No rule holds the tag | The create proceeds ([deploy](#deploy)), and its id is recorded | none | none |
| Exactly one | Adopted: the rule is treated as bound to that `id`, which is recorded exactly as a create's id is, and the rule continues as a rule with a binding: the `GET`, the update on drift, the disable, or the delete of the [calls table](#deploy) | `datadog_rule_adopted` (tenant, `id`, rule uuid) | log record at WARNING, as `external_id_recorded`: it does not set `DEPLOYMENT_WARNING_RAISED` and does not change the exit code |
| More than one | The rule fails, naming every `id`; nothing is written | `datadog_rule_duplicated` | error |
| The lookup fails (non-2xx after the retries, an answer that is not a list of rules, or more than 100 000 rules) | The rule fails, naming the listing's error; nothing is written, and the rule is never created | `datadog_rule_lookup_failed` | error |
| `DISABLEMENT` or `DELETION`, none found | No call | `external_id_missing` (warning) | warning |

`datadog_rule_duplicated` is the code the unconfirmed-create path already uses for the same condition, so one code now covers both. `datadog_create_confirmed` and `datadog_create_unconfirmed` keep their meaning for a create that got no answer or a `5xx`: they apply after a create was sent, and share the listing call described above. An adoption that finds the rule is `datadog_rule_adopted`, not `datadog_create_confirmed`, because no create was sent.

A rule whose recorded binding answers `404`, in every run and not only a pull-request run, is treated as no binding: it is looked up by its tag before it is created again, one match is adopted and replaces the stale id (in a run that persists state the shard id is replaced), none is created and warns `datadog_rule_recreated`. This is for the copy removed by hand; a `DISABLEMENT` or `DELETION` keeps the confirmation of [failure handling](#deploy).

**The inflight id record.** A pull or merge request run records the `id` of a rule it created or adopted in `.opentide/inflight/deployment/<uuid>.json`, under `platforms.datadog.<tenant>`, with the shard's binding shape (the `id` verbatim, [rule id](#rule-id)), and under `changes.datadog.<tenant>` the change that holds it. The shard's rules for a run that may not persist state otherwise stand: a rule with no binding in the shard is bound by the record, and the shard wins when both hold one.

**Retiring a closed pull request.** `opentide deploy retire-staging` removes the closed change (closed unmerged, or merged into a non-default base) from every list that names it, and never writes a shard. A binding whose list becomes empty (no open or merged change holds it) is deleted on the tenant after the ownership check and the release guard below, and then removed. The ownership check comes first: no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and deploy reads the rule (`GET /api/v2/security_monitoring/rules/{id}`) and deletes it only when its `tags` hold this rule's marker; a rule the read does not find counts as deleted. The delete is `DELETE /api/v2/security_monitoring/rules/{id}` with the tenant's keys (`204`). A `404` counts as done, and the binding is removed once the delete succeeds; any other answer is `staging_retire_failed` and keeps the binding. The release guard: on a tenant that accepts `RELEASE`, retire never deletes a rule that the fetched default-branch tip holds and that targets this platform and tenant (read from the tip, never the pull request's merge ref), because production owns it. A rule beside another id the shard binds is not protected ([deployment state](../deployment-state.md#the-release-tenant-guard), [opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)). A binding that fails the ownership check or the release guard is removed from this record, the rule is left on the tenant, and `staging_retired` is logged as left; this is not `staging_retire_failed`, which is only for a delete the vendor refused or an answer that cannot be read. Unmerged content left on a tenant that accepts both strategies is overwritten at that rule's next production deploy, as on any such tenant today. A binding that still lists a merged change is kept. The scheduled run is a sweep over every record: it also retires a PREVIEW-only tenant's binding that no open or merged change holds or whose rule the tip no longer targets at that platform or tenant, and it covers a stacked pull request merged into another base, which the GitHub `closed` trigger does not fire for. Retire never writes a shard. `staging_cleanup` deletes the record's `displaced` and `duplicates` entries on the tenant with the same `DELETE` and the same ownership check; for a `displaced` entry the shard proved ownership, so the marker requirement is skipped, and the `isDefault` guard stays: a rule whose `GET` answers `isDefault: true` is never deleted, and is left like a failed ownership check. The release guard applies to the rule a `changes` list holds, not to `displaced` or `duplicates` entries, which production no longer deploys.

**Not verified.** Against Datadog's reference and not a recording: the names of the list answer's paging members (`meta.page.total_count`), which this spec reads as the end marker and could not confirm; that the list endpoint returns `tags` for every custom rule on every page, and that its pages are stable while rules are created in the organisation, so a rule made by a concurrent run may be missed by a listing already begun. The 100 000 cap is the deploy limit, not a documented API limit. No live tenant has been run through an adoption.

### Error bodies

Datadog answers a refusal in one of three shapes, read in this order:

| Shape | Where | Reasons reported |
|-------|-------|------------------|
| `{"errors": [...]}` | most `4xx` | each entry: a text, or an object's `detail`, `title`, or `message` |
| `{"error": {"code", "message", "details": [{"code", "message", "target"}]}}` | the rule API's validation, create, and update | each detail as `<path>: <message>`, where `<path>` is the block field its `target` names (`evaluationWindow` is `detection.window`, `cases[0].condition` is `cases.0.condition`), else the `target` as Datadog wrote it; the `message` (else the `code`) when there are no details |
| `{"title", "detail"}` | some `4xx` | the `detail`, else the `title` |

Reasons are joined with `; `. A body of no known shape is reported by its status alone.

### Deploy codes

| Code | When |
|------|------|
| `datadog_notification_alias` | A case's `notify` names an alias the tenant's `notifications` does not define |
| `datadog_tenant_unauthorized` | A `401` or a `403`: a refused key, a missing scope, or Cloud SIEM not activated |
| `datadog_tenant_unreachable` | DNS, TLS, or a timeout |
| `datadog_site` | A `site` outside the known list, with no `api_url` |
| `datadog_rate_limited` | A `429` after the retries, or a reset more than 120 seconds away |
| `datadog_rule_invalid` | A `400` from validation or a write |
| `datadog_create_unconfirmed` | A create that got no answer, or a `5xx`, that the listing could not settle (it failed, or the create sent once more was unconfirmed too) |
| `datadog_create_confirmed` | A create that got no answer, or a `5xx`, whose rule the listing found: its id is recorded (warning) |
| `datadog_rule_duplicated` | More than one custom rule holds the rule's `opentide_uuid` tag, found before a create or after an unconfirmed one; nothing is recorded |
| `datadog_rule_adopted` | A rule with no binding found one custom rule with its `opentide_uuid` tag: its id is recorded and the rule is updated, disabled, or deleted as a bound rule (log record at WARNING) |
| `datadog_rule_lookup_failed` | The listing that looks for the rule's tag failed (non-2xx after the retries, not a list of rules, or more than 100 000 rules); nothing is created |
| `datadog_concurrent_modification` | A `409` on a `PUT`: the rule changed since the `GET` |
| `datadog_rule_missing` | The stored id is gone, under `DISABLEMENT` or `DELETION` (warning) |
| `datadog_rule_recreated` | The stored id was gone, and deploy created a new rule (warning) |
| `datadog_third_party_cases_kept` | A rule that leaves `third_party` still holds its third-party cases, or its update was refused with a `400` ([leaving `third_party`](#leaving-third_party)) (warning) |
| `datadog_rule_default` | The stored id is a Datadog default rule |
| `datadog_request_failed` | Any other answer Datadog gave a rule's request |
| `datadog_rule_reference` | A rule named in a query's `rules` has no Datadog id on the tenant ([rule references](#rule-references)); nothing is sent for the rule that names it |

### Query validation

| Check | Datadog |
|-------|---------|
| `opentide validate` (offline) | yes: the block constraints and every query under the language's `rule` profile |
| `opentide validate query` (offline) | yes: a rule's queries (`rule`), a hunt (`search`), or a `.datadog` file (`search`) |
| `opentide validate query --live` | yes: a block's whole compiled rule through the validation endpoint, then its `system: datadog` hunts; a `.datadog` file; each search through Logs Search (below) |
| `opentide query` | yes: a hunt or a `.datadog` file through Logs Search |

**`--live` on a block** sends the compiled body, as a create would (with its [rule references](#rule-references) resolved on the tenant), to `POST /api/v2/security_monitoring/rules/validation`. A `204` is valid. A `400` is invalid, with Datadog's `errors[]`. Any other answer is an error, never a pass. The endpoint creates nothing, and checks the queries, the cases, and the options together.

**`--live` on a search** (a `.datadog` file, or a `system: datadog` hunt of a rule with a block; profile `search`) sends the search to `POST /api/v2/logs/events/search` over the last minute, for one event, so a search is judged as Log Explorer judges it. A `200` is valid; a `400` is `query_rejected` with Datadog's error, placed on the query (a file's first line, a hunt's `query` key). A `401` or a `403` is `authentication_failed` for that tenant, and the next tenant is checked. A rule's hunts are checked after the rule, on each tenant its own check reaches, each a check of the rule labelled `hunt <n>` by its 1-based place in `response.procedure.searches`; a hunt with no query, an empty one, or another system's is not sent, and a hunt in a rule with no `datadog` block is checked offline only. A `.datadog` file is checked live on its own: with a rule file, `--uuid`, or `--changed`, `--live` is a usage error. For the complete fixture's first query, at 2026-11-26T12:00:00Z:

```json
{
  "method": "POST",
  "path": "/api/v2/logs/events/search",
  "body": {
    "filter": {
      "query": "source:okta @evt.name:user.session.start @evt.outcome:FAILURE",
      "from": "2026-11-26T11:59:00Z",
      "to": "2026-11-26T12:00:00Z"
    },
    "page": {
      "limit": 1
    },
    "sort": "-timestamp"
  }
}
```

**`opentide query`** sends the hunt as `filter.query` of `POST /api/v2/logs/events/search`, with the run's time range as `filter.from` and `filter.to`, the tenant's indexes when set, `sort: -timestamp`, and `page.limit` at most 5,000, following `meta.page.after` as `page.cursor`. A run returns at most the `--limit` it was given, at most 5,000 as on every platform, and reads one event more to say whether it was truncated. Nothing is saved on the tenant.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads. The comparison is stated under [Unchanged rules](#unchanged-rules); this section adds the read.

- **Endpoint.** `GET https://api.<site>/api/v2/security_monitoring/rules/<id>` with the `DD-API-KEY` and `DD-APPLICATION-KEY` headers, the read a deploy makes before an update, by the id deployment state records.
- **Not found.** A body with `isDeleted: true` on a `200` is absent. A `404` on the `GET` by id is read without its body: the read then lists the organisation's custom rules, 100 per page, every page until the paging metadata says the last, at most 1000 pages, once per tenant per run (kept on the connector and cleared at the start of each run). An id absent from the complete list is `missing`. An id present in the list despite the `404`, a list that fails or is refused, or a list over the 1000-page cap is `not_reached` ([opentide#3630](https://github.com/opentidehq/opentide/pull/3630)). A `401` or `403` on the `GET` is `not_reached` for the rest of the tenant; a `429` or a `5xx` is `unavailable`; a site that cannot be reached or does not answer in time stops the tenant; any other status is `refused`; a `2xx` that is not a JSON object is `unreadable`. Never `in_sync`.
- **Answer.** A JSON object, the rule. The verdict is the deploy's own check, `unchanged_check`: only the compared members of [Unchanged rules](#unchanged-rules) count, and what the answer adds is the tenant's. A DISABLEMENT compares `isEnabled` alone, which must be `false`. A rule with `isDefault: true` is not special-cased by the read-back.
- **Disablement.** A rule held disabled is in sync whatever else it holds. A rule absent (from the complete list, or `isDeleted: true`) is in sync too, because Datadog's disable creates nothing.
- **Deletion.** As in [drift](../drift.md#the-expectation): a rule absent (from the complete list, or `isDeleted: true`) is in sync, a rule held is `lingering`.
- **Redaction.** A difference at `message` says only that it changed, as the message carries notification handles.
- **Unverified.** That the rules list is complete for every custom rule the `GET` by id can read; how a rule with `isDefault: true` reads; that `isDeleted` is answered on a deleted rule rather than a `404`.

The fixtures of this read-back are synthetic: no recorded Datadog answer exists (the held bodies are written by hand), and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [Datadog search syntax](../languages/datadog-1.0.md) — the `query` of every query, and `system: datadog` hunts
- [platforms](index.md) — shared block fields and the capability matrix
- [deployment-state.md](../deployment-state.md) — where the Datadog rule id lives
- [deployment.md](../deployment.md) — status strategies
- [validation.md](../validation.md) — advisories, language diagnostics, query validation
- [rule-1.0.md](../objects/rule-1.0.md), [rule-1.1.md](../objects/rule-1.1.md) — `configurations.datadog`, `searches[]` with `system: datadog`
- [RFC 0022](../../rfcs/0022-datadog-cloud-siem-platform.md) — research and design

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| Block `status` | none (required) | Per-block YAML |
| Detection method | `threshold` | `detection.method` |
| Evaluation window | `5m`; `30m` under `anomaly`; none (`0`) under `new_value` | `detection.window`, except under `anomaly` and `new_value` |
| Query name | `a`, `b`, … by position | `queries[].name` |
| Data source | `logs` | `queries[].from` |
| Case severity | from `response.alert_severity`, else `info` | `cases[].severity` |
| Keep alive, maximum duration | `1h`, `1d` | `signal.keep_alive`, `signal.max_duration` |
| `new_value` learning | `1d` | `detection.learning`, or `detection.learning_threshold` |
| Third-party default severity | from `response.alert_severity`, else `info` | `detection.default_severity` |
| Schedule | none: the rule runs in real time | `schedule` |
| Impossible travel location | `@network.client.geoip` | `queries[].location` |
| Message | [derived](#message) | `message` |
| Tags | [derived](#tags), plus the tenant's | `tags` (added to the derived ones) |

## Examples

Fixtures and the bodies deploy sends for them:

| Fixture | What it shows | Golden |
|---------|---------------|--------|
| [platforms/datadog.yaml](../../fixtures/platforms/datadog.yaml) | The minimal block: one query, one case, every default | — |
| [rule-datadog-threshold-1.0.yaml](../../fixtures/valid/rule-datadog-threshold-1.0.yaml) | The complete block: two named queries, a two-query condition, notifications, every `signal` key, a message, tags | [create](../../fixtures/platforms/datadog/rule-datadog-threshold-1.0.create.api.json), [validate](../../fixtures/platforms/datadog/rule-datadog-threshold-1.0.validate.api.json), [update](../../fixtures/platforms/datadog/rule-datadog-threshold-1.0.update.api.json), [disable](../../fixtures/platforms/datadog/rule-datadog-threshold-1.0.disable.api.json), [search](../../fixtures/platforms/datadog/rule-datadog-threshold-1.0.search.api.json) |
| [rule-datadog-count-distinct-1.0.yaml](../../fixtures/valid/rule-datadog-count-distinct-1.0.yaml) | `count_distinct`, a `STAGING` (`PREVIEW`) deploy: no notifications, the preview tag | [create](../../fixtures/platforms/datadog/rule-datadog-count-distinct-1.0.create.api.json) |
| [rule-datadog-new-value-1.0.yaml](../../fixtures/valid/rule-datadog-new-value-1.0.yaml) | `new_value` with `learning` and `forget_after` | [create](../../fixtures/platforms/datadog/rule-datadog-new-value-1.0.create.api.json) |
| [rule-datadog-anomaly-1.0.yaml](../../fixtures/valid/rule-datadog-anomaly-1.0.yaml) | `anomaly` with every setting, a percentile condition | [create](../../fixtures/platforms/datadog/rule-datadog-anomaly-1.0.create.api.json) |
| [rule-datadog-impossible-travel-1.0.yaml](../../fixtures/valid/rule-datadog-impossible-travel-1.0.yaml) | `impossible_travel` with a baseline and IP transitions | [create](../../fixtures/platforms/datadog/rule-datadog-impossible-travel-1.0.create.api.json) |
| [rule-datadog-then-1.1.yaml](../../fixtures/valid/rule-datadog-then-1.1.yaml) | Parentheses and `THEN` in a condition, a query compared with a query, an upper-case tag | [create](../../fixtures/platforms/datadog/rule-datadog-then-1.1.create.api.json) |
| [rule-datadog-new-value-threshold-1.1.yaml](../../fixtures/valid/rule-datadog-new-value-threshold-1.1.yaml) | `new_value` with a named query, `learning_threshold`, and signal durations of `0` | [create](../../fixtures/platforms/datadog/rule-datadog-new-value-threshold-1.1.create.api.json) |
| [rule-datadog-impossible-travel-location-1.1.yaml](../../fixtures/valid/rule-datadog-impossible-travel-location-1.1.yaml) | `impossible_travel` on another `location`, the baseline on without a duration | [create](../../fixtures/platforms/datadog/rule-datadog-impossible-travel-location-1.1.create.api.json) |
| [rule-datadog-third-party-1.2.yaml](../../fixtures/valid/rule-datadog-third-party-1.2.yaml) | `third_party` with a root query, a signal title, a default severity and notification, and two cases on a query | [create](../../fixtures/platforms/datadog/rule-datadog-third-party-1.2.create.api.json), [update](../../fixtures/platforms/datadog/rule-datadog-third-party-1.2.update.api.json) |
| [rule-datadog-sequence-1.2.yaml](../../fixtures/valid/rule-datadog-sequence-1.2.yaml) | `sequence` with two steps, the second within `2h` of the first, and a case on a step | [create](../../fixtures/platforms/datadog/rule-datadog-sequence-1.2.create.api.json) |
| [rule-datadog-scheduled-1.2.yaml](../../fixtures/valid/rule-datadog-scheduled-1.2.yaml) | A `schedule` with a start, and a calculated field the query and `group_by` use | [create](../../fixtures/platforms/datadog/rule-datadog-scheduled-1.2.create.api.json) |
| [rule-datadog-signal-correlation-1.2.yaml](../../fixtures/valid/rule-datadog-signal-correlation-1.2.yaml) | Two `from: signals` queries with `rules`: one on every signal of a rule, one narrowed by a query, and a `THEN` case | [create](../../fixtures/platforms/datadog/rule-datadog-signal-correlation-1.2.create.api.json) |

The goldens use the tenant in [platforms/datadog/tenant.toml](../../fixtures/platforms/datadog/tenant.toml), the rule id `q7x-2mf-k9d`, and `version: 3`. The 1.0 create goldens are what opentide 1.2.0's `deploy --dry-run --json` printed for those fixtures on that tenant; the `new_value` and `anomaly` ones were corrected in 1.1, and every create golden is what `deploy --dry-run --json` prints with RFC 0027's changes. The 1.2 goldens use the rule id `q7x-2mf-k9d` for the rule they update, and, for the rules the signal-correlation fixture names, the ids its deployment state records on that tenant: `q7x-2mf-k9d` for `00000000-0000-4000-8003-000000000110` and `k2p-8vn-4cx` for `00000000-0000-4000-8003-000000000141`. The update golden of every rule without a `schedule` carries `schedulingOptions: null`, and that of every rule without `calculated_fields` `calculatedFields: []` (see [Deploy](#deploy)).

Invalid fixtures, one per constraint code: [rule-datadog-method-hardcoded.yaml](../../fixtures/invalid/rule-datadog-method-hardcoded.yaml) (`datadog_method_unsupported`), [rule-datadog-window.yaml](../../fixtures/invalid/rule-datadog-window.yaml) (`datadog_duration`), [rule-datadog-window-order.yaml](../../fixtures/invalid/rule-datadog-window-order.yaml) (`datadog_window_order`), [rule-datadog-query-name.yaml](../../fixtures/invalid/rule-datadog-query-name.yaml) (`datadog_query_name`), [rule-datadog-two-measures.yaml](../../fixtures/invalid/rule-datadog-two-measures.yaml) (`datadog_measure`), [rule-datadog-bucket-threshold.yaml](../../fixtures/invalid/rule-datadog-bucket-threshold.yaml) (`datadog_detection_option`), [rule-datadog-signal-group-by.yaml](../../fixtures/invalid/rule-datadog-signal-group-by.yaml) (`datadog_signal_group_by`), [rule-datadog-condition-order.yaml](../../fixtures/invalid/rule-datadog-condition-order.yaml) (`datadog_condition`), [rule-datadog-severity.yaml](../../fixtures/invalid/rule-datadog-severity.yaml) (`datadog_severity`), [rule-datadog-case-name.yaml](../../fixtures/invalid/rule-datadog-case-name.yaml) (`datadog_case_name`), [rule-datadog-tag.yaml](../../fixtures/invalid/rule-datadog-tag.yaml) (`datadog_tag`), [rule-datadog-third-party-case-query.yaml](../../fixtures/invalid/rule-datadog-third-party-case-query.yaml) (`datadog_third_party`), [rule-datadog-sequence-one-step.yaml](../../fixtures/invalid/rule-datadog-sequence-one-step.yaml) (`datadog_sequence`), [rule-datadog-schedule-timezone.yaml](../../fixtures/invalid/rule-datadog-schedule-timezone.yaml) (`datadog_schedule`), [rule-datadog-calculated-field-unscheduled.yaml](../../fixtures/invalid/rule-datadog-calculated-field-unscheduled.yaml) (`datadog_calculated_field`), and [rule-datadog-rules-not-signals.yaml](../../fixtures/invalid/rule-datadog-rules-not-signals.yaml) (`datadog_rule_reference`).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.2 | 2026-12-11 | Third-party, sequence, and scheduled rules, and rule references ([RFC 0031](../../rfcs/0031-datadog-third-party-sequence-scheduled-rules.md)): methods `third_party` (root queries, `signal_title`, `default_severity`, `default_notify`, cases on a `query`) and `sequence` (`detection.steps` with `window` and `within`, compiled to a chain of transitions); block keys `schedule` and `calculated_fields`; `queries[].rules` on `from: signals`, resolved to the named rules' Datadog ids from deployment state, the named rules deployed first; `hardcoded` and `signal_correlation` refused, as Datadog refuses to create them; new constraints `datadog_third_party`, `datadog_sequence`, `datadog_schedule`, `datadog_calculated_field`, and `datadog_rule_reference` (also a workspace and deploy code); an update sends `schedulingOptions: null` and `calculatedFields: []` for a rule without a schedule; the drift compare covers `thirdPartyCases`, `schedulingOptions`, and `calculatedFields`; a third-party rule is sent without `queries` and `cases`, which Datadog derives; a create with no answer, or a `5xx`, is looked for by its `opentide_uuid` tag before it is resent at most once (`datadog_create_confirmed`, `datadog_rule_duplicated`), and up to four rules of a tenant may be sent at once, results and deployment-state writes in plan order ([opentide#3433](https://github.com/opentidehq/opentide/issues/3433), [opentide#3415](https://github.com/opentidehq/opentide/issues/3415)); `--live` checks a rule's `system: datadog` hunts on Logs Search after the rule, labelled `hunt <n>` ([opentide#3416](https://github.com/opentidehq/opentide/issues/3416)). |
| 1.6 | 2026-12-21 | Pull-request staging ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): a rule with no binding is looked up before a create by its `opentide_uuid` tag, with the unconfirmed-create listing (`GET /api/v2/security_monitoring/rules`, 100 per page, at most 100 000 rules, no server-side filter, one listing per tenant per run, cached); one match is adopted (`datadog_rule_adopted`), several fail (`datadog_rule_duplicated`, now also before a create), a failed listing fails the rule and creates nothing (`datadog_rule_lookup_failed`); a pull-request run records ids in the inflight id record, and `opentide deploy retire-staging` removes the closed change and deletes the rule when its list empties; matching is exact case on a whole trimmed tag, excluding ids bound to another rule uuid; the listing ends on the API's paging total, not a short page, and a shortfall is `datadog_rule_lookup_failed`; a binding answering `404` is re-looked-up in every run; a push run without `RELEASE` adopts and creates instead of only updating. Second and third review rounds: `retire-staging` never writes a shard and deletes a binding whose list empties (no open or merged change holds it) after an ownership check (no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and the rule read back carries this rule's marker; not found counts as deleted) and, on a tenant that accepts `RELEASE`, a release guard (it never deletes a rule the fetched default-branch tip holds that targets this platform and tenant); a binding that fails either check is removed and the rule left, logged `staging_retired` as left, and `staging_retire_failed` is only for a refused delete or an unreadable answer; a binding that still lists a merged change is kept; `staging_cleanup` deletes `displaced` and `duplicates` entries the same way (for `displaced` the marker requirement is skipped, the shard having proved ownership); lookups exclude ids listed in any record's `displaced` or `duplicates`. No request golden changes. Unverified: the list answer's paging member names (`meta.page.total_count`). Schema id unchanged. |
| 1.7 | 2026-12-23 | [Exclusions](#exclusions): inline, a negated group in every query; string values with letters are refused ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.8 | 2026-12-24 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)): the release guard does not protect a closed change's rule beside another id the shard binds (production's was deleted on the tenant by hand, and the pull request's run created it again): it is deleted, not left. |
| 1.9 | 2026-12-24 | Erratum, [the update body](#deploy) ([opentidehq/opentide#4778](https://github.com/opentidehq/opentide/issues/4778)): `calculatedFields: []` is sent for every rule without `calculated_fields`, not only for one without a schedule. A `PUT` keeps what it leaves out, so the removed fields stayed on the tenant and every deploy found the same difference. No golden changes. Schema id unchanged. |
| 1.10 | 2026-12-24 | Erratum, the listing's end ([opentidehq/opentide#4792](https://github.com/opentidehq/opentide/issues/4792)): distinct rules against the largest total a page gave, as [deployment-state](../deployment-state.md#pull-request-staging) 1.52 says for every platform. A listed rule that does not read, with no `id` or with `tags` that are not a list, fails the lookup. |
| 1.11 | 2026-12-24 | [Leaving `third_party`](#leaving-third_party) ([opentidehq/opentide#4835](https://github.com/opentidehq/opentide/issues/4835)): an update that changes the method of a stored third-party rule still sends no `thirdPartyCases`, and deploy warns `datadog_third_party_cases_kept` when the rule Datadog answers holds the old ones, or when Datadog refuses the update with a `400`. Unverified: which of these Datadog does. No request changes. Schema id unchanged. |
| 1.13 | 2026-12-25 | Erratum, [an unconfirmed create](#deploy) ([opentidehq/opentide#5354](https://github.com/opentidehq/opentide/issues/5354)): only a listing begun after the create failed settles it, not one begun after it was sent. Rules deploy at once, so another rule's listing could begin before Datadog had made this one's, and the create was sent again. Schema id unchanged. |
| 1.12 | 2026-12-25 | [Exclusions](#exclusions): a negative number is escaped, `@f:\-1`; written bare it negated the term ([opentidehq/opentide#5016](https://github.com/opentidehq/opentide/issues/5016)). |
| 1.5 | 2026-12-17 | `DELETION` and `DISABLEMENT`: a `404` to the `GET`, the `PUT` or the `DELETE` is the rule gone only when the organisation's custom rules, listed after it (every page, at most 1000), lack its id, as the [drift read-back](#drift-read-back) confirms a `404`; a list that holds the id or fails fails the rule (`datadog_request_failed`) and keeps the binding. A resent `DELETE`'s `404` is a delete on the same confirmation. `isDeleted: true` is gone as read ([opentide#3849](https://github.com/opentidehq/opentide/issues/3849)). Schema id unchanged. |
| 1.4 | 2026-12-13 | Drift read-back: the endpoint and headers, the not-found signal (a `404` falls back to the organisation's rule list, 100 per page, at most 1000 pages, read once per tenant per run; absent from the complete list is `missing`, in sync under a disablement or a deletion; present despite the `404`, or a failed or over-cap list, is `not_reached`; opentide#3630), the other statuses, `unchanged_check` as the verdict, `isEnabled` alone under a disablement, and the deletion expectation ([drift](../drift.md) 1.4). Unverified: that the list is complete for every custom rule, how `isDefault: true` reads, that `isDeleted` is answered. Fixtures synthetic. Schema id unchanged. |
| 1.3 | 2026-12-13 | Unchanged rules: what is left to the tenant is stated as a rule (top-level keys outside the compared list, and keys inside a compared object the body does not send), as [drift](../drift.md) 1.3 requires; no behaviour change. Schema id unchanged. |
| 1.1 | 2026-12-10 | Corrected to what a live organisation answered ([RFC 0027](../../rfcs/0027-datadog-live-tenant-corrections.md)): tags keep their case; conditions take parentheses, a query on the right, and one `THEN`; `threshold` numbers are whole and `anomaly` percentiles four values; an `anomaly` case may have no condition, a `new_value` case has none; every query is used by a condition; `new_value` has no window (`evaluationWindow: 0`) and may name its query; the `anomaly` window is `30m`; new `queries[].location`, `detection.learning_threshold`, and `detection.baseline_user_locations`; `datadog_window_order` also orders `keep_alive` and `max_duration`; a stale `version` is `409`; Datadog's three error bodies; the drift compare's defaults and the anomaly window; `--live` on a `.datadog` file; new constraint `datadog_case_name`; the derived `security:attack` tag is left out when a block tag names a `security:` category. |
| 1.0 | 2026-12-04 | Initial normative contract ([RFC 0022](../../rfcs/0022-datadog-cloud-siem-platform.md)), written to the behaviour opentide 1.2.0 shipped: one `log_detection` rule per block; `threshold`, `new_value`, `anomaly`, and `impossible_travel`; queries with a measure, cases with a condition grammar, the `detection` and `signal` groups; derived name, severity, message, and tags; preview without notifications; validation before every write, updates only on drift with the rule's `version`; the rule id in deployment state; `--live` through the validation endpoint and Logs Search. |
