---
spec: platform-exabeam
version: "1.7"
schema_id: platform::exabeam::1.0
status: normative
supersedes: null
---

# Exabeam New-Scale SIEM (`platform::exabeam::1.0`)

## Summary

`configurations.exabeam` is one **correlation rule** of Exabeam's New-Scale Security Operations Platform (the New-Scale SIEM, Threat Detection Management). Deploy creates, replaces, disables, and deletes it through the Correlation Rules API (`/correlation-rules/v2/rules`), as every opentide platform deploys through its vendor's API.

A correlation rule is one or more **sequences**. Each sequence is a filter in the [Exabeam Query Language](../languages/exabeam-1.0.md) (profile `rule`) and a condition. The condition is either *any match* or a *threshold* (a function over the matching events within a window). Two or more sequences correlate within a common window, optionally on common fields. The author writes the sequences and the response settings. Deploy derives the rule name, description, and severity from the opentide rule, so those are not retyped.

Exabeam assigns every rule a UUID at create time. That id is kept in [deployment state](../deployment-state.md).

Shared fields are defined in [platforms](index.md#shared-platform-block). Research, sources, and alternatives are in [RFC 0018](../../rfcs/0018-exabeam-platform.md). It follows Exabeam's published API reference and the 2,371 correlation rules Exabeam publishes. Where neither settles a behaviour, the spec takes the reading that cannot lose or duplicate a rule, and the [RFC](../../rfcs/0018-exabeam-platform.md#unresolved-questions) records it.

## Requirements

Static validation (`opentide validate`) and registry load:

- `status` MUST be present, as on `elastic`, `sysdig`, and `bitdefender`.
- `sequences` MUST be a non-empty list. Every sequence MUST have a non-blank `query`.
- Every `query` MUST be checked against the [Exabeam Query Language](../languages/exabeam-1.0.md) under the `rule` profile. Its errors fail the rule, and its warnings are reported.
- A block MUST satisfy every [constraint](#constraints). A violation MUST be reported with its constraint code.
- Unknown keys MUST fail as unknown keys, never as a constraint code, at the key's own path, at the block root and inside every object in the field tables (`sequences.0.thresold`, `suppression.unit`). A key set to `null` is the same as an absent key, at every level.
- Legacy external-id keys (`rule_id`, `rule_id_bundle`, `rule_id::<tenant>`) MUST fail with `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).
- Field names in `sequences[].group_by`, `threshold.field`, `correlation.group_by`, and `suppression.group_by` name fields in the tenant's data. They MUST NOT be checked against a closed list. An implementation MAY report a field the CIM catalogue does not have as the warning `exabeam_unknown_field`, at that field's path.

Deploy:

- Exabeam is state-backed. Deploy MUST follow the [deploy decisions](../deployment-state.md#deploy-decisions) of deployment state, storing the rule id under `platforms.exabeam.<tenant>`. A rule with no binding is looked up by the `opentide: <uuid>` line of its description in the tenant's unfiltered rule list before a create, and bound only when exactly one rule holds it ([pull-request staging](#pull-request-staging)); deploy MUST NOT bind a rule by name, by `nameContains`, or by a listing match that is not exact. The [name check](#deploy) before a create can only refuse a create.
- Every update MUST send the whole rule (`PUT`, which replaces the rule), whatever the console changed in between.
- Deploy MUST NOT use the import or export endpoints.
- Deploy MUST NOT create, change, or delete a context table.
- Deploy MUST NOT write to the rule file.

Query validation:

- `opentide validate` checks every sequence query offline. `opentide validate query --platform exabeam --live` checks each query's filter on a tenant through Search ([Query validation](#query-validation)). It MUST NOT report the condition, window, or grouping as checked: Exabeam has no API to preview a rule.

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `sequences` | list[[ExabeamSequence](#sequences-exabeamsequence)] | yes | — | One or more sequences, in the order the author reads them |
| `correlation` | [ExabeamCorrelation](#correlation-exabeamcorrelation) | conditional | — | Required with two or more sequences; not allowed with one |
| `severity` | string | optional | [derived](#severity) | `none`, `low`, `medium`, `high`, or `critical` |
| `outcome` | string | optional | `alert` | `alert` (an alert in Threat Center), `case` (a case), or `none` |
| `email` | [ExabeamEmail](#email-exabeamemail) | optional | null | Also send an email when the rule triggers |
| `suppression` | [ExabeamSuppression](#suppression-exabeamsuppression) | optional | null | Suppress repeated triggers |
| `delay` | duration | optional | null | Evaluation delay, `7m` to `180m` (`3h`). Null means Exabeam's default delay of 7 minutes. |
| `schedule` | list[[ExabeamRecurrence](#schedule-exabeamrecurrence)] | optional | null | When the rule is active. Null means always. |
| `test_mode` | boolean | optional | tenant `test_mode` | Run the rule in test mode: it triggers, writes a `rule-trigger-test` event, and has no outcome |

The shared `name` is the Exabeam rule name. Empty means the opentide rule `name`.

### `sequences[]` (ExabeamSequence)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | A filter in the [Exabeam Query Language](../languages/exabeam-1.0.md), profile `rule`. Multiline in YAML. |
| `name` | string | optional | null | Sequence name, shown in the console |
| `threshold` | [ExabeamThreshold](#threshold-exabeamthreshold) | optional | null | The condition. Without it, the sequence triggers on any matching event. |
| `group_by` | list[string] | optional | null | One to three fields. A threshold is evaluated per value. With any match, the rule still triggers on every matching event; to trigger once per value, also set `suppression.group_by` to these fields (Exabeam's granular suppression). |

### `threshold` (ExabeamThreshold)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `function` | string | yes | — | `count`, `unique_count`, `value`, `max`, `min`, `sum`, or `average` |
| `field` | string | conditional | null | The field the function reads. Required except for `count`. `count` without a field counts events. |
| `operator` | string | yes | — | `more_than`, `less_than`, `in`, or `not_in` |
| `value` | number, list, or absent | conditional | — | See the table below |
| `within` | duration | yes | — | The window: whole `m`, `h`, or `d` |

| `function` | `operator` | `value` |
|------------|------------|---------|
| `count`, `unique_count`, `max`, `min`, `sum`, `average` | `more_than`, `less_than` | a number (`count` and `unique_count`: a non-negative integer) |
| `value` | `in`, `not_in` | a non-empty list of strings or numbers. No string is blank or holds a `,`: the list is sent joined by `,`. |

An absence rule is a threshold with `less_than` (`count less_than 1 within 24h`).

The API also lists the operators `between` and `changed`. Neither Exabeam's reference nor any rule it publishes shows how their `value` is written, so this revision leaves them out. Adding them later is additive.

### `correlation` (ExabeamCorrelation)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `within` | duration | yes | — | The window every sequence's condition must be met in: whole `m`, `h`, or `d` |
| `group_by` | list[string] | optional | `[]` | Up to three fields every sequence shares (the API's limit; the console allows more) |

The sequences are evaluated in the order they are listed. The create and update calls have no ordering setting, and every rule Exabeam exports or publishes has `sequencesExecution: CREATION_ORDER`, the order of creation ([RFC 0018](../../rfcs/0018-exabeam-platform.md#research-round-2)). Write the sequences in the order the events happen.

Exabeam evaluates ordered sequences one after another: it waits one minute before it evaluates the next sequence, and an any-match sequence after the first evaluates events for one minute only. So `correlation.within` has to be more than the sum of the sequence windows (`threshold.within`, one minute for an any-match sequence) plus one minute for each sequence after the first. For a 3-minute and a 5-minute sequence, Exabeam's guide asks for more than nine minutes ([`exabeam_correlation_window`](#advisories)).

### `suppression` (ExabeamSuppression)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `for` | duration | yes | — | Suppress repeated triggers for this long: whole `m`, `h`, `d`, or `w` |
| `group_by` | list[string] | optional | null | One to three fields. Suppress per value instead of for the whole rule. |

### `email` (ExabeamEmail)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `recipients` | list[string] | yes | — | One or more email addresses |
| `subject` | string | optional | the Exabeam rule name | Email subject |
| `attach_csv` | boolean | optional | `false` | Attach the matching events as CSV |

### `schedule[]` (ExabeamRecurrence)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `every` | string | yes | — | `day`, `week`, `month`, or `days` (a range of weekdays) |
| `from` | string | yes | — | Start time, UTC, `H:MMZ` or `HH:MMZ` (`8:00Z`, `08:00Z`) |
| `to` | string | yes | — | End time, UTC, `H:MMZ` or `HH:MMZ` |
| `days` | list | conditional | — | `week`: one or more weekday names (`monday` … `sunday`). `month`: day numbers 1–31. Not allowed otherwise. |
| `last_day` | boolean | optional | `false` | `month` only: also the last day of the month. A `month` recurrence has `days`, `last_day: true`, or both. |
| `first` | string | conditional | — | `days` only: the first weekday of the range |
| `last` | string | conditional | — | `days` only: the last weekday of the range |

### Durations

A duration is a positive whole number and one unit, with no space: `m` (minutes), `h` (hours), `d` (days), and, for `suppression.for` only, `w` (weeks). Exabeam takes a number and a unit, so a duration is sent as written: `90m` is 90 minutes, not 1h30m. Compound durations (`1h30m`) and ISO 8601 are invalid. `delay` is sent in minutes, and MUST be 7 to 180 minutes (`7m` to `180m`, `1h` to `3h`).

| Written | Sent |
|---------|------|
| `30m` | `{time: 30, unit: "minutes"}` |
| `4h` | `{time: 4, unit: "hours"}` |
| `1d` | `{time: 1, unit: "days"}` |
| `2w` (suppression) | `{suppressTime: 2, suppressUnit: "weeks"}` |
| `15m` (delay) | `{delay: true, delayTimeInMinutes: 15}` |
| `2h` (delay) | `{delay: true, delayTimeInMinutes: 120}` |

### Constraints

Static validation MUST reject a block that breaks any of these, and report the code:

| Code | Constraint |
|------|------------|
| `exabeam_sequences` | `sequences` is a non-empty list of objects, and every sequence has a non-blank `query` |
| `exabeam_correlation` | `correlation` is set when there are two or more sequences, and not set when there is one. Its `within` is a duration. |
| `exabeam_threshold_function` | `threshold.function` is one of the seven functions. `field` is a non-blank string, and is set unless the function is `count`. |
| `exabeam_threshold_operator` | `threshold.operator` is allowed with the function ([threshold](#threshold-exabeamthreshold)) |
| `exabeam_threshold_value` | `threshold.value` has the shape its operator takes, and `count` and `unique_count` compare with integers. An `in` or `not_in` item is not blank and holds no `,`. |
| `exabeam_group_by` | Every `group_by` (sequence, correlation, suppression) is a list of one to three distinct non-blank strings. `correlation.group_by` may be empty. |
| `exabeam_duration` | Every duration is a [duration](#durations) with a unit its field allows; `delay` is 7 to 180 minutes |
| `exabeam_severity` | `severity` is `none`, `low`, `medium`, `high`, or `critical` |
| `exabeam_outcome` | `outcome` is `alert`, `case`, or `none` |
| `exabeam_email` | `email.recipients` is a non-empty list of distinct addresses (`local@domain`); `subject` is non-blank when set |
| `exabeam_schedule` | Each recurrence has a known `every`, `from` and `to` matching `^([01]?[0-9]\|2[0-3]):[0-5][0-9]Z$`, and exactly the day keys its `every` takes, with valid weekday names and day numbers |
| `exabeam_name_length` | The Exabeam rule name (shared `name`, else the rule `name`) is at most 128 characters |
| `exabeam_context_table_trigger` | A sequence whose query uses a context table (`IN "…"`) has no `threshold`. Exabeam requires "Trigger on first match" with a context table lookup. |
| `exabeam_name_duplicate` | Workspace check: two enabled blocks resolve to the same Exabeam rule name, compared case-insensitively. Exabeam's import refuses a rule whose name exists, and the [name check](#deploy) would refuse the second create. |

Every implementation reports each code at the path in this table:

| Code | Field path |
|------|------------|
| An unknown key (not a constraint code) | The key's path: `sequences.<N>.<key>`, `sequences.<N>.threshold.<key>`, `correlation.<key>`, `suppression.<key>`, `email.<key>`, `schedule.<N>.<key>`, or `<key>` at the root |
| `exabeam_sequences` | `sequences`; `sequences.<N>` when a sequence is not an object; `sequences.<N>.query` |
| `exabeam_correlation` | `correlation` |
| `exabeam_threshold_function`, `exabeam_threshold_operator`, `exabeam_threshold_value` | `sequences.<N>.threshold` |
| `exabeam_group_by` | `sequences.<N>.group_by`, `correlation.group_by`, or `suppression.group_by` |
| `exabeam_duration` | `sequences.<N>.threshold.within`, `correlation.within`, `suppression.for` (also when `suppression` is not an object or has no `for`), or `delay` |
| `exabeam_severity`, `exabeam_outcome`, `exabeam_email` | `severity`, `outcome`, `email` |
| `exabeam_schedule` | `schedule.<N>` (a day key its `every` does not take is `exabeam_schedule`, not an unknown key), or `schedule` when it is not a non-empty list |
| `exabeam_name_length` | `name` |
| `exabeam_context_table_trigger` | `sequences.<N>.threshold` |
| `exabeam_name_duplicate` | `name` |
| language codes ([exabeam-1.0](../languages/exabeam-1.0.md#diagnostics)) | `sequences.<N>.query` |
| `exabeam_unknown_field` (warning) | The field's path: `sequences.<N>.group_by`, `sequences.<N>.threshold.field`, `correlation.group_by`, `suppression.group_by`, or `sequences.<N>.query` for a field in a query |

### Advisories

Validation reports these as warnings ([validation](../validation.md#platform-advisories)):

| Code | When |
|------|------|
| `exabeam_outcome_silent` | `outcome` is `none` and there is no `email`. The rule only writes a `rule-trigger` event. |
| `exabeam_correlation_window` | Two or more sequences, and `correlation.within` is not more than the sum of the sequence windows (`threshold.within`, one minute for an any-match sequence) plus one minute for each sequence after the first ([correlation](#correlation-exabeamcorrelation)). Reported at `correlation.within`. |

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline.
- **Target:** every `sequences[].query`: `(<query>) AND NOT ((E1) OR (E2))`.
- **Operators:** all five. `:` is a token match and `==` compares with case, so strings compile to `RGXi`, anchored as the operator says. `cidr` is `field:[10.20.0.0/24]`, IPv4 only ([Exabeam Query Language](../languages/exabeam-1.0.md)). In a pattern `\` is written `\x5c` and `"` `\x22`.
- **Field types:** where the [catalogue](../languages/exabeam-1.0.md) types a field, a value of another type MUST be refused (`exclusion_operator_unsupported`): a number or a boolean without quotes on a text field, since `:` matches it as one word of a longer value and would remove more than was meant; a string on a number, boolean or time field; `cidr` on a field that holds no IP address. A field the catalogue does not list is compiled as written.
- **Missing fields:** an event whose field is null does not match, so `NOT` keeps it.
- **`raw`:** an expression that is removed (`src_ip IN "Scanners"`). It counts toward the query's limit on context tables. Exabeam joins a context table lookup by `AND` or `AND NOT` only, so a `raw` that has one MUST be a negated group of its own, after the group of the others: `(<query>) AND NOT ((E1)) AND NOT ((src_ip IN "Scanners"))`.
- **Goldens:** [exabeam.yaml](../../fixtures/exclusions/compiled/exabeam.yaml).

### Name and description

| Exabeam field | Derivation |
|---------------|------------|
| `name` | Shared `name`, else the opentide rule `name` |
| `description` | The opentide `description` with whitespace collapsed to single spaces, then a blank line, then `ATT&CK: ` and the rule's ATT&CK technique ids joined by `, ` (the line is left out when there are none), then a line `opentide: <metadata.uuid>` |

Technique ids are the rule's `techniques`, then those inherited through `detection_model`, without duplicates: the same union [elastic-1.0](elastic-1.0.md#attck) uses. The create and update calls have no MITRE, use case, or tag field, so the description carries the mapping for analysts. Deploy never reads it back.

### Severity

`severity`, else from `response.alert_severity`:

| `alert_severity` | Exabeam `severity` |
|------------------|--------------------|
| `Critical` | `critical` |
| `High` | `high` |
| `Medium` | `medium` |
| `Low` | `low` |
| `Informational` | `none` |
| missing | `medium` |

### Compiled body

The body of `POST /correlation-rules/v2/rules` (create) and `PUT /correlation-rules/v2/rules/{id}` (update) is the same:

| Exabeam key | From |
|-------------|------|
| `name`, `description`, `severity` | [Name and description](#name-and-description), [Severity](#severity) |
| `enabled` | `false` under `DISABLEMENT`, else `true` |
| `testMode` | `test_mode`, else tenant `test_mode`, else `false` |
| `sequencesConfig.sequences[]` | Per sequence: `name` (when set), `query` (trimmed), and `condition` |
| `condition`, any match | `{triggerOnAnyMatch: true, groupByOption, groupBy}` |
| `condition`, threshold | `{triggerOnAnyMatch: false, groupByOption, groupBy, functionType, subject, field, operator, value, time, unit}`: `subject` is `field` when `field` is set, else `event`; `field` is left out for `event`; `value` is a string (below) |
| `groupByOption`, `groupBy` | `true` and the list when `group_by` is set; `false` and `[]` otherwise |
| `sequencesConfig.commonProperties` | Two or more sequences: `{groupBy, time, unit}` from `correlation`. One sequence: left out. |
| `sequencesConfig.outcomes` | `sendAlertTriage` (`outcome: alert`), `createCase` (`outcome: case`), and `sendEmail` (`email` set), each `true` or `false`; then `alertTriage: {name: <name>}` for `alert`, `case: {description: <name>}` for `case`, and `email: {recipients, subject, attachCsv}` with `email` (`subject` defaults to the Exabeam rule name) |
| `suppressConfig` | `{suppressOption: true, suppressTime, suppressUnit, granularSuppressOption, suppressGroupFields}` (the last two only with `group_by`), else `{suppressOption: false}` |
| `delayConfig` | `{delay: true, delayTimeInMinutes}`, else `{delay: false}` |
| `scheduleConfig` | `{recurrences: […]}` when `schedule` is set, else left out |

`value` is sent as a string, as the API takes it: a number in its shortest decimal form (`3`, `2.5`), and a list joined by `,` with no spaces (`0.0.0.0,1.1.1.1`). `triggerOnAnyMatch` is always sent, `false` on a threshold, as the rules Exabeam returns carry it.

A recurrence is sent as `{recurrenceType, startTime, endTime, …}`: `day` → `DAILY`; `week` → `WEEKLY` with `daysOfWeek` (upper case); `month` → `MONTHLY` with `daysInMonth` and `lastDayOfMonth`; `days` → `CUSTOM` with `dayFrom` and `dayTo` (upper case).

Keys are sent in the order of this table. The [goldens](#examples) are the exact bodies.

### Tenant setup

```toml
[platform]
enabled = true
name = "Exabeam New-Scale SIEM"
description = "Correlation rules for Exabeam New-Scale Security Operations Platform."

[[tenants]]
name = "exabeam-eu"
strategies = ["RELEASE"]
[tenants.setup]
ssl = true
region = "eu"
client_id = "$EXABEAM_CLIENT_ID"
client_secret = "$EXABEAM_CLIENT_SECRET"
test_mode = false
```

| `tenants.setup` field | Type | Required | Default | Meaning |
|-----------------------|------|----------|---------|---------|
| `region` | string | yes | — | `us-west`, `us-east`, `ca`, `eu`, `sa`, `sg`, `ch`, `jp`, `au`, or `uk`. The API base URL is `https://api.<region>.exabeam.cloud`. It is not derived from the console URL (`use1` is `us-east`, `euw6` is `ch`). |
| `client_id` | string | yes | — | The API key. MUST be a `$ENV` reference. |
| `client_secret` | string | yes | — | The API key secret. MUST be a `$ENV` reference. |
| `api_url` | string | no | from `region` | An HTTPS base URL that replaces the region's, for a gateway Exabeam adds later |
| `test_mode` | bool | no | `false` | Default `test_mode` for blocks that do not set it. A staging tenant can run every rule in test mode. |
| `ssl` | bool | yes | — | Shared tenant setup (TLS verification) |

The API key needs the **Correlation Rules** permission at Read Write Delete. `--live` validation and `opentide query` also need **Search, Analyze and Export**. A tenant with an unknown setup key, a literal secret, or an unknown `region` fails configuration load.

### Deploy

Exabeam is **state-backed**, like SentinelOne, CrowdStrike, Sysdig, and Bitdefender:

- **Where.** `platforms.exabeam.<tenant>` in `.opentide/states/deployment/<uuid>.json`. The tenant key is the configured tenant `name`, whitespace-stripped.
- **Shape.** The `id` of the create response, a UUID, stored lower-case and canonical. It matches `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`.
- **No orphan creates.** Deploy MUST NOT create a rule unless the returned id can be kept (`deployment_state_ignored`, `deployment_state_unpersisted`), as on every state-backed platform.
- **Writes.** The binding is written as soon as the create returns, and removed after a successful `DELETE`, or a `404` to a `DELETION`'s `DELETE` or a `DISABLEMENT`'s `PUT` that the rule list confirms (below).

**Authentication.** Deploy gets a token with `POST /auth/v1/token` (`{"client_id", "client_secret", "grant_type": "client_credentials"}`) and sends `Authorization: Bearer <token>`. It requests one token per tenant per run and reuses it. A `401` whose body says the token expired gets one new token and one retry. Exabeam allows 50 token requests per 5 minutes per source IP and asks clients to keep to a few tokens a day. A key the token endpoint refuses (`400`, `401`, `403`) stops the tenant with `exabeam_tenant_unauthorized`. A token that cannot be had otherwise (no answer, another error, an answer with no `access_token`) stops the tenant with `exabeam_tenant_unreachable`: the request that needed it was never sent, so a create that needed it is not unconfirmed.

**Rate limit.** Exabeam allows 100 API requests per minute per source IP. The client MUST space its requests to at most 100 per rolling minute across every Exabeam tenant of the run. A `429` waits out `Retry-After`, given in seconds or as an HTTP date (60 seconds when absent or unreadable, none when the date has passed), and retries the same request. A `Retry-After` of more than 5 minutes is not waited out: the request fails as a `429`.

| Block status strategy | Binding | Exabeam calls |
|-----------------------|---------|---------------|
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | The [name check](#deploy), then `POST /correlation-rules/v2/rules` with the [compiled body](#compiled-body); `201` returns the rule, whose `id` is recorded |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | `PUT /correlation-rules/v2/rules/{id}` with the whole compiled body |
| `DISABLEMENT` | present | `PUT` with the whole compiled body and `enabled: false`. A `404` is confirmed against the rule list as under `DELETION`: only a list without the bound id removes the binding, with `exabeam_rule_missing` and nothing created; otherwise the rule fails (`exabeam_request_failed`) and keeps the binding |
| `DELETION` | present | `DELETE /correlation-rules/v2/rules/{id}`, then the binding is removed. A `404` is confirmed against the tenant's rule list, `GET /correlation-rules/v2/rules` without `nameContains` (a `--prune` delete has no body, so no name), under the [name check](#deploy)'s shape rules, each item an object with an `id`: a `2xx` list with no rule whose `id` is the bound id is gone, `skipped`, already gone ([deployment](../deployment.md)), and the binding is removed with `exabeam_rule_missing`; a list that holds the id, fails, or is not such a list fails the rule (`exabeam_request_failed`) and keeps the binding. |
| `DISABLEMENT`, `DELETION` | none | `external_id_missing` (warning), no call |

A `PUT` sets `enabled` too, so deploy never calls `/enable` or `/disable` separately.

**Name check.** Before every create, deploy calls `GET /correlation-rules/v2/rules?nameContains=<name>` and compares the names it returns with the rule name, case-insensitively and exactly (`nameContains` matches substrings). A match fails the rule with `exabeam_name_conflict`, naming the existing rule's `id`. Deploy MUST NOT adopt that rule or record its id: the operator renames one of the two, or deletes the old rule. An answer that is not a list of rules (or one object holding exactly one such list under `rules` or `items`) is never read as "no rule has this name": the create is refused with `exabeam_request_failed`. An update, disable, or delete makes no name check.

Failure handling:

- **Rule gone.** A `PUT` answered `404`, in every run, is treated as no binding (row 3b): deploy looks the rule up by its marker ([Pull-request staging](#pull-request-staging)), then adopts the rule it finds (the stale id replaced; `exabeam_rule_adopted`) or, finding none, warns `exabeam_rule_recreated` and creates the rule again. A create here is a create in every respect: the no-orphan refusals, the name check, and the unconfirmed-create and no-id handling below all apply. The stale binding stays until the new create returns an id, which replaces it; when the create is refused or unconfirmed, the stale binding is kept, and the next run's `PUT` gets `404` again and repeats the name check, so it cannot create a second rule. Under `DISABLEMENT` it creates nothing. A `DISABLEMENT`'s `PUT` or a `DELETE` answered `404`, which a route answers too, is confirmed against the rule list (the `DELETION` row): only a list without the id removes the binding and warns `exabeam_rule_missing`; otherwise the rule fails and keeps the binding.
- **No id.** A `2xx` create answer whose `id` is not a UUID, or that is not a rule at all, fails the rule with `exabeam_create_no_id`, naming the rule `name` so the operator can remove it in the console.
- **Unconfirmed create.** A create with no answer (timeout, connection reset) or a `5xx` answer MUST NOT be retried. It fails the rule with `exabeam_create_unconfirmed`, naming the rule. Exabeam may have created the rule; the next run finds it by its [marker](#pull-request-staging) and adopts it, so the create is not resent.
- **Rejected.** A `400` fails the rule with `exabeam_request_rejected` and Exabeam's `errors[].code`, `message`, and `fields`, and the `traceId`.
- **Not licensed.** A `409` ("Feature is not enabled for subscription") stops the tenant with `exabeam_feature_unavailable`.
- **Unauthorized.** A `401` after the retry, or a `403`, stops the tenant with `exabeam_tenant_unauthorized`.
- **Other answers.** Any other non-`2xx` answer to a name check, update, or delete (a `404` on create, a `5xx` on update, a `429` past the wait) fails the rule with `exabeam_request_failed`, with the status and Exabeam's message. A request other than a create that gets no answer stops the tenant with `exabeam_tenant_unreachable`.
- **Schedule kept.** The rule a `PUT` returns is the stored rule. When it still has a `scheduleConfig` the block no longer sets, deploy warns `exabeam_schedule_retained`: Exabeam does not document whether a `PUT` without `scheduleConfig` clears it. The operator clears it in the console.
- **Auto-disabled.** When the rule a `PUT` returns has `autoDisabled: true`, deploy warns `exabeam_rule_auto_disabled`. Exabeam stops a rule that matches more than 500 times or triggers more than 50 times in five minutes, or whose query or context table is broken.

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run, and a rule it created is never created a second time. Exabeam **adopts**: a rule with no binding for the tenant is looked up on the tenant by its marker before any create, in every run, as the [deploy decisions](../deployment-state.md#deploy-decisions) of deployment state require. [RFC 0018](../../rfcs/0018-exabeam-platform.md) refused identity by the marker because deploy then listed rules and `nameContains` is a substring match; this section replaces that refusal with an exact, client-side match, and the name check is unchanged.

**The marker.** The last line of the rule's `description`, `opentide: <uuid>`, with the rule's lower-case `metadata.uuid`, which every create and update body already sends ([name and description](#name-and-description)). No request golden changes: the `description` of every create, update, and disable golden under [fixtures/platforms/exabeam/](../../fixtures/platforms/exabeam/) already ends with the line.

**The listing.**

- `GET /correlation-rules/v2/rules`, **unfiltered**, on the shared pacer. The `description` is not filterable server side: the only filter this spec uses is `nameContains`, which matches the name, so the listing returns every rule of the tenant and the marker is matched client-side. Deploy MUST NOT use `nameContains` for the lookup.
- The API answers one array with no paging, so there is no page size and no paging loop; the answer is read under the shape rules of the [name check](#deploy) (an array, or one object holding exactly one list under `rules` or `items`, each item an object with an `id`). No cap exists in deploy. Should the answer carry a paging member (a next token or link), or any count or total field (`total`, `count`, `totalCount` or similar) that disagrees with the number of items returned, which Exabeam was not seen to send, the lookup MUST fail (`exabeam_rule_lookup_failed`), never read as a whole list or as "none found". **Known risk, stated.** When the answer carries no such field, a listing silently capped by the server cannot be told from a whole one, and a rule beyond the cap would read as "none found" and be created a second time. Exabeam documents no limit on this call, and none was seen (unverified). The position taken is to accept this risk: the unpaged shape is the API's documented one, deploy does not invent a cap, and the name check and the marker adoption of the next run still find a rule that was listed. A tenant that sees duplicate rules after a run SHOULD report the listing's size to the platform maintainers.
- A match is exact: the last line of the item's `description`, a string, equals `opentide: <uuid>` exactly (the last non-empty line, trimmed; the lowercase uuid deploy writes; no case folding). A name, a description that merely contains the uuid, or a marker on an earlier line, does not match. A candidate whose id is already bound to another rule uuid in a shard or an inflight record on this platform and tenant, or listed in any record's `displaced` or `duplicates`, is not a candidate.
- **Requests per tenant: one listing per run**, made when the first rule of the tenant with no binding needs a lookup, and cached for the run; every later rule reads its marker from the cached listing. It counts against the 100 requests a minute of every Exabeam tenant of the run. A rule is looked up once, before its name check and create, so the cache needs no update for the rules the run creates. It is the listing a `404` to a delete or disable already takes ([deploy](#deploy)), and a run MAY use one listing for both when it began after the `404`.
- A listing with at least one rule and no item carrying a `description` string fails the lookup: it is never read as "no rule holds the marker".

**Outcomes.** Per rule and tenant, for a rule with no binding (in the deployment shard or the inflight id record, see [deployment state](../deployment-state.md)):

| Lookup | Result | Code | Level |
|--------|--------|------|-------|
| No rule holds the marker | The name check and the create proceed ([deploy](#deploy)), and the id is recorded | none | none |
| Exactly one | Adopted: the rule is treated as bound to that `id`, recorded exactly as a create's id is, and continues as a rule with a binding: the whole-body `PUT`, the disabling `PUT`, or the `DELETE` of the [calls table](#deploy). No name check is made | `exabeam_rule_adopted` (tenant, `id`, rule uuid) | log record at WARNING, as `external_id_recorded`: it does not set `DEPLOYMENT_WARNING_RAISED` and does not change the exit code |
| More than one | The rule fails, naming every `id`; nothing is written | `exabeam_rule_duplicated` | error |
| The lookup fails (non-2xx after the retries, an answer that is not a list of rules, an item that is not an object with an `id`, or no item with a `description`) | The rule fails, naming the listing's error; nothing is written, and the rule is never created | `exabeam_rule_lookup_failed` | error |
| `DISABLEMENT` or `DELETION`, none found | No call | `external_id_missing` (warning) | warning |

The name check is not an adoption: a rule that holds the name but not the marker is still refused with `exabeam_name_conflict`, and deploy MUST NOT adopt it. A `PUT` answered `404`, in every run and not only a pull-request run, is treated as no binding: the rule is looked up by its marker before it is created again, one match is adopted and replaces the stale id (in a run that persists state the shard id is replaced), none warns `exabeam_rule_recreated` and creates. `exabeam_create_unconfirmed` is unchanged and a create is still never resent; the next run finds the rule it may have made by its marker, and adopts it.

| Code | When |
|------|------|
| `exabeam_rule_adopted` | A rule with no binding found one rule holding its marker: its id is recorded (log record at WARNING) |
| `exabeam_rule_duplicated` | More than one rule holds the marker; nothing is written |
| `exabeam_rule_lookup_failed` | The listing that looks for the marker failed; nothing is created |

**The inflight id record.** A pull or merge request run records the `id` of a rule it created or adopted in `.opentide/inflight/deployment/<uuid>.json`, under `platforms.exabeam.<tenant>`, with the shard's binding shape (a lower-case UUID), and under `changes.exabeam.<tenant>` the change that holds it.

**Retiring a closed pull request.** `opentide deploy retire-staging` removes the closed change (closed unmerged, or merged into a non-default base) from every list that names it, and never writes a shard. A binding whose list becomes empty (no open or merged change holds it) is deleted on the tenant after the ownership check and the release guard below, and then removed. The ownership check comes first: no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and deploy reads the rule (`GET /correlation-rules/v2/rules/{id}`) and deletes it only when the last non-empty line of its `description` is this rule's marker; a read answered `404` counts as deleted only when the tenant's rule list, `GET /correlation-rules/v2/rules` without `nameContains`, under the [name check](#deploy)'s shape rules, is a `2xx` list of objects with an `id` and holds no rule whose `id` is the bound id, as for a `DELETION`'s `404`; then the binding is removed and nothing is deleted. A list that holds the id, fails, or is not such a list is `staging_retire_failed` and keeps the binding. The delete is `DELETE /correlation-rules/v2/rules/{id}` with the tenant's token. The binding is removed once the delete succeeds. A `404` to the `DELETE` is confirmed against the same unfiltered rule list: a `2xx` list of objects with an `id` that holds no rule whose `id` is the bound id counts as done and the binding is removed; a list that holds the id, fails, or is not such a list, and any other non-`2xx` answer to the `DELETE`, is `staging_retire_failed` and keeps the binding. The release guard: on a tenant that accepts `RELEASE`, retire never deletes a rule that the fetched default-branch tip holds and that targets this platform and tenant (read from the tip, never the pull request's merge ref), because production owns it. A rule beside another id the shard binds is not protected ([deployment state](../deployment-state.md#the-release-tenant-guard), [opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)). A binding that fails the ownership check or the release guard is removed from this record, the rule is left on the tenant, and `staging_retired` is logged as left; this is not `staging_retire_failed`, which is only for a delete the vendor refused or an answer that cannot be read. Unmerged content left on a tenant that accepts both strategies is overwritten at that rule's next production deploy, as on any such tenant today. A binding that still lists a merged change is kept. The scheduled run is a sweep over every record: it also retires a PREVIEW-only tenant's binding that no open or merged change holds or whose rule the tip no longer targets at that platform or tenant, and it covers a stacked pull request merged into another base, which the GitHub `closed` trigger does not fire for. Retire never writes a shard. `staging_cleanup` deletes the record's `displaced` and `duplicates` entries on the tenant with the same `DELETE` and the same ownership check; for a `displaced` entry the shard proved ownership, so the marker requirement is skipped. The release guard applies to the rule a `changes` list holds, not to `displaced` or `duplicates` entries, which production no longer deploys.

**Not verified.** No recorded answer exists. That `GET /correlation-rules/v2/rules` answers without `nameContains` and returns every rule (as for the [drift read-back](#drift-read-back)); that each listed item carries `description`, and with its full text; that the listing is unpaged for a tenant with many rules, and whether the API truncates it (the risk is stated above, and no count field is known to exist to detect it); and that the last line of the description is returned unchanged by Exabeam. A listing without a `description` is treated as a failure (above), not as an absence.

### Query validation

| Check | Exabeam |
|-------|---------|
| `opentide validate` (offline) | yes: the block constraints and every sequence query under the language's `rule` profile |
| `opentide validate query` (offline) | yes: a rule's sequence queries (`rule`), a hunt (`search`), or a `.exabeam` file (`search`) |
| `opentide validate query --live` | yes, the filter only: each query is sent to Search on each tenant (below) |
| `opentide query` | yes: a hunt through Search |

**`--live`** sends each query as `POST /search/v2/events` with `filter` set to the query, `fields: ["*"]`, `limit: 1`, and the last 15 minutes (`startTime`, `endTime`), the window the console's "Test Last 15 mins" uses. A `200` means the tenant accepted the filter and is reported as valid, with the row count as information only. A `400` is invalid, with Exabeam's message. Any other answer is an error, never a pass. The condition, windows, grouping, outcomes, and the rule as a whole are not checked: no API previews a rule, and `testMode` creates one.

**`opentide query`** sends the hunt as the `filter` of `POST /search/v2/events`, with `fields` set to the columns the query's leading `SELECT` names (each by its `AS` name when it has one, else as written), or `["*"]` when the query has no leading `SELECT` or selects `*`, the run's time range, and `limit` at most 3,000 (the API's default and the most it returns). The search is synchronous and has no job id. A runner that stops waiting closes the connection; the API has no cancel. Nothing is saved on the tenant.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET /correlation-rules/v2/rules/{ruleId}`, the id one encoded path segment, on the shared 100 requests a minute pacer. Source: developers.exabeam.com, reference `correlation-get-rule-by-id`.
- **Answer.** A `RuleDetail` object: the body's members (`name`, `description`, `severity`, `enabled`, `testMode`, `sequencesConfig`, `suppressConfig`, `delayConfig`, `scheduleConfig`) plus the members Exabeam writes (`id`, `type`, `author`, `lastModifier`, `createdAt`, `updatedAt`, `lastTriggeredAt`, `timesTriggered`, `timesSuppressed`, `autoDisabled`).
- **Not found.** A `404` whose `errors[]` body names the rule id is `missing`. Any other `404` is `not_reached`; `401`, `403` and `409` are `not_reached`; `5xx` and `400` are `unreadable`.
- **Auto-disable.** `autoDisabled: true` is `drifted` at `autoDisabled`, unless the rule is expected disabled.
- **Disablement.** Under `DISABLEMENT`, a rule that is absent or held disabled is in sync.
- **Unverified.** The `404` body; that the rule list answers without `nameContains`, and lists every rule then (a refusal fails the rule; it never counts as gone); the values of `type`; how omitted members are filled; the number and list forms of `sequencesConfig`.

The fixtures of this read-back are synthetic: no recorded Exabeam answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [Exabeam Query Language](../languages/exabeam-1.0.md) — the `query` of every sequence, and `system: exabeam` hunts
- [platforms](index.md) — shared block fields and the capability matrix
- [deployment-state.md](../deployment-state.md) — where the Exabeam rule id lives
- [deployment.md](../deployment.md) — status strategies
- [validation.md](../validation.md) — advisories, language diagnostics, query validation
- [rule-1.0.md](../objects/rule-1.0.md), [rule-1.1.md](../objects/rule-1.1.md) — `configurations.exabeam`, `searches[]` with `system: exabeam`
- [RFC 0018](../../rfcs/0018-exabeam-platform.md) — research and design

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| Block `status` | none (required) | Per-block YAML |
| `severity` | from `response.alert_severity`, else `medium` | `severity` |
| `outcome` | `alert` | `outcome` |
| `test_mode` | tenant `test_mode`, else `false` | `test_mode` |
| `delay` | Exabeam's 7 minutes | `delay` |
| `schedule` | always active | `schedule` |
| Correlation group-by | none | `correlation.group_by` |

## Examples

Fixtures and the bodies deploy sends for them:

| Fixture | What it shows |
|---------|---------------|
| [fixtures/platforms/exabeam.yaml](../../fixtures/platforms/exabeam.yaml) | The smallest block: one sequence, any match |
| [fixtures/valid/rule-exabeam-threshold-1.0.yaml](../../fixtures/valid/rule-exabeam-threshold-1.0.yaml) | A threshold (`unique_count` of users per source IP), suppression, a case outcome |
| [fixtures/valid/rule-exabeam-sequence-1.0.yaml](../../fixtures/valid/rule-exabeam-sequence-1.0.yaml) | Two sequences correlated on `host`, a delay, a schedule, an email, and a `system: exabeam` hunt (`rule::1.1`) |
| [fixtures/platforms/exabeam/tenant.toml](../../fixtures/platforms/exabeam/tenant.toml) | The tenant the goldens deploy to |
| [fixtures/platforms/exabeam/](../../fixtures/platforms/exabeam/) `*.api.json` | Create, update, and disable bodies, a sequence create, and the `--live` search body |

A threshold block:

```yaml
configurations:
  exabeam:
    enabled: true
    schema: platform::exabeam::1.0
    status: STAGING
    outcome: case
    sequences:
      - name: Failed logins from outside
        query: |
          activity_type:"app-login" AND outcome:"fail"
          AND NOT src_ip:[10.0.0.0/8] AND NOT src_ip:[172.16.0.0/12] AND NOT src_ip:[192.168.0.0/16]
        group_by: [src_ip]
        threshold:
          function: unique_count
          field: user
          operator: more_than
          value: 3
          within: 30m
    suppression:
      for: 1h
      group_by: [src_ip]
```

Its sequence compiles to:

```json
{
  "name": "Failed logins from outside",
  "query": "activity_type:\"app-login\" AND outcome:\"fail\"\nAND NOT src_ip:[10.0.0.0/8] AND NOT src_ip:[172.16.0.0/12] AND NOT src_ip:[192.168.0.0/16]",
  "condition": {
    "triggerOnAnyMatch": false,
    "groupByOption": true,
    "groupBy": ["src_ip"],
    "functionType": "unique_count",
    "subject": "field",
    "field": "user",
    "operator": "more_than",
    "value": "3",
    "time": 30,
    "unit": "minutes"
  }
}
```

Invalid fixtures: [rule-exabeam-correlation-single.yaml](../../fixtures/invalid/rule-exabeam-correlation-single.yaml) (`exabeam_correlation`), [rule-exabeam-threshold-operator.yaml](../../fixtures/invalid/rule-exabeam-threshold-operator.yaml) (`exabeam_threshold_operator`), [rule-exabeam-context-table-threshold.yaml](../../fixtures/invalid/rule-exabeam-context-table-threshold.yaml) (`exabeam_context_table_trigger`), [rule-exabeam-delay.yaml](../../fixtures/invalid/rule-exabeam-delay.yaml) (`exabeam_duration`), and [rule-exabeam-advanced-query.yaml](../../fixtures/invalid/rule-exabeam-advanced-query.yaml) (`exabeam_advanced_in_rule`).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-11-25 | Prose only: Defender for Endpoint, now removed, is no longer cited as state-backed ([RFC 0021](../../rfcs/0021-defender-graph-beta-detection-rules.md)). No contract change. |
| 1.0 | 2026-11-12 | Initial normative contract ([RFC 0018](../../rfcs/0018-exabeam-platform.md)): one correlation rule per block; sequences with any-match or threshold (`more_than`, `less_than`, `in`, `not_in`) conditions, in creation order; correlation, suppression, delay, schedule, outcomes; derived name, description (with ATT&CK), and severity; unique names (`exabeam_name_duplicate`) and a name check before create; whole-body `PUT`; the rule UUID in deployment state; `--live` filter checks and hunts through Search. |
| 1.4 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging): a rule read answered `404`, and a `DELETE` answered `404`, count as deleted only when the unfiltered rule list is a `2xx` list of rules with ids that lacks the bound id, as for a `DELETION`'s `404`; a list that holds the id, fails, or is not such a list is `staging_retire_failed` and keeps the binding ([opentide#4414](https://github.com/opentidehq/opentide/issues/4414)). |
| 1.5 | 2026-12-23 | [Exclusions](#exclusions): inline, a negated group in every sequence ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.7 | 2026-12-25 | [Exclusions](#exclusions), found while opentide implemented them ([opentidehq/opentide#4463](https://github.com/opentidehq/opentide/issues/4463)): a `raw` that reads a context table is a negated group of its own, since Exabeam takes no `OR` beside a lookup; a value whose type the field does not hold is refused. |
| 1.6 | 2026-12-24 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)): the release guard does not protect a closed change's rule beside another id the shard binds (production's was deleted on the tenant by hand, and the pull request's run created it again): it is deleted, not left. |
| 1.3 | 2026-12-21 | Pull-request staging ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): a rule with no binding is looked up before a create by the `opentide: <uuid>` line of its description in the unfiltered `GET /correlation-rules/v2/rules` (no server-side filter on the description, no paging, one listing per tenant per run, cached, exact client-side match); one match is adopted (`exabeam_rule_adopted`), several fail (`exabeam_rule_duplicated`), a failed or description-less listing fails the rule and creates nothing (`exabeam_rule_lookup_failed`); the name check is unchanged and never adopts; a pull-request run records ids in the inflight id record, and `opentide deploy retire-staging` removes the closed change and deletes the rule when its list empties. Matching is exact case on the last non-empty description line, excluding ids bound to another rule uuid; a count or total field disagreeing with the items fails the lookup, and a server-side cap with no such field is a stated, unverified risk; a `404` binding is looked up by marker, then adopted or created, in every run (row 3b). Second and third review rounds: `retire-staging` never writes a shard and deletes a binding whose list empties (no open or merged change holds it) after an ownership check (no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and the rule read back carries this rule's marker; not found counts as deleted) and, on a tenant that accepts `RELEASE`, a release guard (it never deletes a rule the fetched default-branch tip holds that targets this platform and tenant); a binding that fails either check is removed and the rule left, logged `staging_retired` as left, and `staging_retire_failed` is only for a refused delete or an unreadable answer; a binding that still lists a merged change is kept; `staging_cleanup` deletes `displaced` and `duplicates` entries the same way (for `displaced` the marker requirement is skipped, the shard having proved ownership); lookups exclude ids listed in any record's `displaced` or `duplicates`. Replaces the rule that deploy never lists rules to find an unconfirmed create. No request golden changes. Unverified: the unfiltered listing and its `description` members, and whether Exabeam silently caps the unpaged listing. Schema id unchanged. |
| 1.2 | 2026-12-17 | `DELETION` and `DISABLEMENT`: a `DELETE` or a disabling `PUT` answered `404` is the rule gone only when the tenant's rule list, unfiltered and matched on `id`, does not hold it; a list that holds it, fails or is not a list of rules with ids fails the rule (`exabeam_request_failed`) and keeps the binding ([opentide#3849](https://github.com/opentidehq/opentide/issues/3849)). Unverified: the unfiltered listing, from the API reference and not a recording. Schema id unchanged. |
| 1.1 | 2026-12-13 | Drift read-back: the endpoint and its pacer, the `RuleDetail` answer, the not-found signal and the other statuses, `autoDisabled` as a difference, and the disablement expectation ([drift](../drift.md) 1.4). Unverified: the `404` body, `type` values, how omitted members are filled, the forms of `sequencesConfig`. Fixtures synthetic. Schema id unchanged. |
