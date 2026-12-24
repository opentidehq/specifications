---
spec: platform-splunk
version: "1.16"
schema_id: platform::splunk::1.0
status: normative
supersedes: null
---

# Splunk (`platform::splunk::1.0`)

## Summary

`configurations.splunk` is a Splunk saved search. The detection text is SPL. Query validation is supported. Enterprise Security notable events, risk, and correlation search are optional blocks on top of the saved search.

This is the first revision of the block, and the one a block with no `schema` uses. It stays normative and supported beside [`platform::splunk::2.0`](splunk-2.0.md), which deploys the block as written; a block chooses with its `schema` ([versioning](../versioning.md#platform-block-revisions)). The flat keys of the older `splunk::2.x` layout are not read ([Legacy keys](#legacy-splunk2x-keys)).

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

- Static validation MUST require a non-blank `query`.
- `scheduling`, `trigger`, `actions`, and `correlation_search` MAY be omitted and still validate.
- The flat keys of the `splunk::2.x` layout MUST fail static validation as unknown keys ([Legacy keys](#legacy-splunk2x-keys)).
- `schema` MUST be absent or `platform::splunk::1.0`. Any other identifier, `splunk::2.0` and `splunk::3.0` included, MUST fail static validation.
- Unknown keys MUST fail static validation, inside `scheduling` as anywhere else.
- Deploy of a block whose `scheduling.schedule` is set, or whose `scheduling.type` is set to anything other than real time, MUST mark the saved search scheduled. A schedule with no `type` MUST still be scheduled.
- `scheduling.type: Real Time` (any case) MUST deploy a real-time search that Splunk starts, as [Real-time searches](#real-time-searches) says, and MUST NOT require a cron schedule.
- Static validation MUST refuse a `frequency` deploy cannot convert or Splunk refuses, and MUST warn about one that does not run every `frequency` ([Frequencies](#frequencies)).

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | SPL. Multiline. |
| `scheduling` | [SplunkScheduling](#scheduling-splunkscheduling) | optional | null | Cron or frequency, and the search time range. |
| `trigger` | [SplunkTrigger](#trigger-splunktrigger) | optional | null | Alert threshold, severity, and throttling. |
| `actions` | [SplunkActions](#actions-splunkactions) | optional | null | Notable, risk, and email actions. |
| `correlation_search` | boolean | optional | null | Force the Enterprise Security correlation-search action on or off. `null` follows the tenant's `enterprise_security`. |
| `advanced` | map[string, any] | optional | null | Extra `savedsearches.conf` keys, stringified at deploy. Hidden from templates and completion, not deprecated. A [modifier](../modifiers.md) writes a key that no field sets here: `advanced."alert.expires"`. |

### `scheduling` (SplunkScheduling)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | optional | `Real Time` deploys a real-time search, which Splunk starts by `schedule` (every minute when there is none) and keeps running over `timerange.lookback`. Any other non-empty value, or a `schedule` with no `type`, deploys `is_scheduled = 1`. |
| `expires` | string | optional | Splunk `alert.expires` (`2h`, `1d`). |
| `schedule` | [SplunkSchedule](#schedulingschedule-splunkschedule) | optional | When the search runs. |
| `timerange` | [SplunkTimerange](#schedulingtimerange-splunktimerange) | optional | Window the search covers. |

#### `scheduling.schedule` (SplunkSchedule)

Provide `cron`, or `frequency`. `frequency` is converted to cron using the tenant's `frequency_scheduling` mode (`random`, `current`, or `custom`).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `frequency` | string | optional | `Nm`, `Nh`, or `Nd` (`5m`, `1h`, `1d`), at most `60m`, `24h` or `30d`. A cron step starts again with each hour, day or month, so `45m` or `7d` does not run evenly: use `cron`. |
| `cron` | string | optional | Cron expression. Wins over `frequency` when both are set. |
| `custom_time` | string | optional | Anchor for `frequency` when the tenant mode is `custom`. Format `HHhmm` (`09h15`). Required at deploy for that mode. |

##### Frequencies

`Nm` is the cron `*/N * * * *`, `Nh` is `<minute> */N * * *`, and `Nd` is `<minute> <hour> */N * *`. A cron step starts again with each hour, day or month, so only some values run every `N`. What deploy sends for a value it converts does not depend on this section: a schedule changes only when its author changes it.

| Code | Severity | When | Path |
|------|----------|------|------|
| `splunk_frequency` | error | `frequency` is not a whole number of 1 or more followed by `m`, `h` or `d`, or is more than `60m`, `24h` or `30d`: Splunk refuses the cron, so the rule never deployed | `scheduling.schedule.frequency` |
| `splunk_frequency_uneven` | warning | The runs are not `frequency` apart: minutes that do not divide 60, hours that do not divide 24, and days other than `1d` | `scheduling.schedule.frequency` |

Neither is reported when `cron` is set: `frequency` is then not read. When the block's `advanced` table sets `cron_schedule`, which is sent in place of the frequency's cron, `splunk_frequency` is reported only for a value deploy cannot convert (`90s`, `0m`), and `splunk_frequency_uneven` is not. Nor is `splunk_frequency_uneven` for a `Real Time` block, whose schedule only starts the search. An empty `frequency` is one left out. The message of `splunk_frequency_uneven` MUST name the nearest frequencies that run evenly, or, for days, say that `cron` sets a weekly or monthly schedule.

No gap between two runs is longer than `frequency`, so a lookback of at least `frequency` still reads every event. The cost is extra runs, and extra alerts from windows that overlap more than the author meant.

Measured on Splunk Enterprise 10.9.0.3 (2026-12-24, `saved/searches/<name>/scheduled_times`):

| `frequency` | Cron | Splunk |
|---|---|---|
| `45m` | `*/45 * * * *` | runs at `:00` and `:45` |
| `60m` | `*/60 * * * *` | runs at `:00`, every hour |
| `90m` | `*/90 * * * *` | `400`, `Invalid cron_schedule` |
| `5h` | `5 */5 * * *` | runs at 0, 5, 10, 15 and 20 h |
| `24h` | `5 */24 * * *` | runs once a day |
| `30h` | `5 */30 * * *` | `400`, `Invalid cron_schedule` |
| `7d` | `5 3 */7 * *` | runs on days 1, 8, 15, 22 and 29 |
| `30d` | `5 3 */30 * *` | runs on days 1 and 31 |
| `31d` | `5 3 */31 * *` | `400`, `Invalid cron_schedule` |

#### `scheduling.timerange` (SplunkTimerange)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `lookback` | string | optional | `Nm`, `Nh`, or `Nd`. Deploy converts it to a Splunk earliest time (`-90m@m`), including the tenant skew and offset. |
| `earliest` | string | optional | Raw Splunk earliest time. Wins over `lookback`. |
| `latest` | string | optional | Raw Splunk latest time. |

#### Real-time searches

A block with `scheduling.type: Real Time` whose `timerange` sets no `earliest` and no `latest`, or only times that start with `rt`, deploys what Splunk Web saves for a real-time alert, and what [`realtime`](splunk-2.0.md#realtime) sends in 2.0:

| Setting | Value |
|---|---|
| `is_scheduled` | `1` |
| `cron_schedule` | `* * * * *`, or the cron of `scheduling.schedule` when the block sets one: when Splunk starts the search, which then keeps running |
| `dispatch.earliest_time` | `rt`; with `timerange.lookback`, `rt-<lookback>` |
| `dispatch.latest_time` | `rt`; with `timerange.lookback`, `rt-0<unit>` |

A `lookback` is then the length of the window that moves with the search. The tenant's skew and offset do not change it: they make room for late runs, and a real-time search has none. `earliest` and `latest` still win as written.

A time that does not start with `rt` (`earliest: -15m`, `latest: now`) makes the search an ordinary one. Deploy then sends the times as for any other rule, with `rt` for the one the block does not set, and MUST NOT add `is_scheduled` or a default cron: started every minute over a window longer than that, the search would raise an alert again and again for one event. Splunk refuses a search where only one of the two times starts with `rt`, and never starts one with neither, which is not scheduled.

| Code | Severity | When | Path |
|------|----------|------|------|
| `splunk_real_time_bounds` | warning | A `Real Time` block sets an `earliest` or a `latest` that is not empty and does not start with `rt` (the first of the two), so the rule never runs. Not when `advanced` sets `is_scheduled`, `dispatch.earliest_time` or `dispatch.latest_time` | `scheduling.timerange.earliest` or `scheduling.timerange.latest` |

Measured on Splunk Enterprise 10.9.0.3 (2026-12-24): with `is_scheduled = 0`, Splunk starts no job and raises no alert for a matching event. With `is_scheduled = 1` and either `* * * * *` or `*/5 * * * *`, it starts one real-time job, and each matching event raises an alert. An earliest time of `-60m@m` beside a latest time of `rt` is refused with `400`, "Earliest and latest times should either both start with "rt" or none can".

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

| Tide severity | Splunk `alert.severity` | Splunk Web shows |
|---------------|-------------------------|------------------|
| `Informational` | 2 | Low |
| `Low` | 3 | Medium |
| `Medium` | 4 | High |
| `High` | 5 | Critical |
| `Critical` | 6 | no name of its own |

An unmapped value is sent as `3`. Splunk Web names `1` to `5` Info, Low, Medium, High and Critical ([RFC 0030](../../rfcs/0030-splunk-2.0-saved-searches.md#research) V12), so each severity shows one level higher than the rule's. This revision keeps the mapping, because a change would alter every deployed rule. A rule that needs Splunk's own level sets `trigger.severity`.

#### `trigger.throttling` (SplunkThrottling)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `fields` | list[string] | optional | `alert.suppress.fields`, joined with commas. |
| `duration` | string | optional | `alert.suppress.period`. When set, deploy also sets `alert.suppress` true. |
| `group_name` | string | optional | `alert.suppress.group_name`. |

### `actions` (SplunkActions)

Notable and risk are sent only when the tenant has Enterprise Security enabled. Email is always eligible.

An action of the tenant's `actions_enabled` is triggered when any setting deploy sends has a key that *contains* `action.<name>`. An `advanced` key of another action whose name starts the same, such as `action.risk_custom.param.x`, therefore also triggers `risk`.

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
| omitted | The tenant's `enterprise_security`, which defaults to false. The setup key `correlation_searches` is not read. |

When enabled, deploy sets `action.correlationsearch.enabled` and a label of `<rule name> - Rule`. Resolved ATT&CK techniques are written to `action.correlationsearch.annotations.mitre_attack`.

### Legacy `splunk::2.x` keys

The flat keys of the layout before this block are unknown keys, and the bare identifiers `splunk::2.0` and `splunk::3.0` are not accepted. Nothing moves them: rewrite the rule by hand.

| Legacy key | Write instead |
|------------|---------------|
| `search` | `query` |
| `cron_schedule` | `scheduling.schedule.cron` |
| `scheduling.frequency`, `scheduling.cron`, `scheduling.custom_time` | the same key under `scheduling.schedule` |
| `scheduling.lookback` | `scheduling.timerange.lookback` |
| `throttling` | `trigger.throttling` |
| `threshold` | `trigger.threshold` |
| top-level `notable`, `risk`, `email` | `actions.notable`, `actions.risk`, `actions.email` |

`splunk::2.0` is not `platform::splunk::2.0`: only the full identifier selects the [second revision](splunk-2.0.md).

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline.
- **Target:** SPL, after `query`: one `| search NOT ((E1) OR (E2))`, before the macros of [Search macros](#search-macros) resolve on the tenant.
- **Operators:** all five. `cidr` takes IPv4 networks; an IPv6 one is `exclusion_operator_unsupported`. A value with `*` or a backtick is too: `search` reads `*` as a wildcard with no escape, and a backtick as a macro call.
- **Case:** `search` compares field values without case, and field names with it. It accepts a network as a value (`ip="192.0.2.0/24"`). Source: Splunk Search Reference 10.0, `search`, and Splunk Search Manual, "Use fields to search".
- **Missing fields:** `NOT field=value` keeps an event that lacks the field, as the same page says.
- **`raw`:** stages of `search`, `where` or `regex` (`| where NOT cidrmatch("2001:db8::/32", src_ip)`).
- **Fields:** a field of the search's result. After `stats`, only its columns are left.
- **Goldens:** [splunk.yaml](../../fixtures/exclusions/compiled/splunk.yaml).

### Deploy

The saved search is named after the rule `name`, with ` - Rule` appended when the [correlation search](#correlation_search) is on. The block's own `name` ([shared block](index.md#shared-platform-block)) is not read. The description is the Tide rule `description`, then a last line `opentide rule <uuid>`. `alert.managedBy` is always sent, empty unless `advanced` sets it: `response.responders` is not sent.

| Block status strategy | Splunk result |
|-----------------------|---------------|
| `DISABLEMENT` | `disabled = true` |
| `DELETION` | Handled by deploy's removal path for the saved search |
| any other | Saved search enabled |

Only `DISABLEMENT` sends `disabled`. A saved search that another strategy deploys but that the tenant holds disabled (disabled by hand) is not unchanged: the update sends `disabled = false` ([opentide#3577](https://github.com/opentidehq/opentide/issues/3577)). A saved search the tenant holds enabled is not sent `disabled` at all.

**Order of an update.** An update is sent as two requests, so that a switch is turned on only once the settings it needs are set:

- each request opens with `search`: the tenant's held search in the first request, the new one in the second;
- the first request carries every other setting but `alert.suppress`, `is_scheduled` and `actions`; the second carries those, in that order, and is not sent when it holds nothing new;
- a switch turned *off* (`alert.suppress` or `is_scheduled` set to `0`) goes in the first request, with the members it clears. Splunk refuses to clear `alert.suppress.period` while `alert.suppress` is on (HTTP 400 `suppression relative time cannot be the empty string`). `is_scheduled` is treated the same way; no refusal is recorded for it;
- `actions` with the dropped names removed goes in the first request, because Splunk refuses `action.email.to` set to empty while `actions` lists `email`; names added wait for the second request.

Recorded on Splunk Enterprise 10.6.1.1 ([opentide#3840](https://github.com/opentidehq/opentide/pull/3840), [opentide#3847](https://github.com/opentidehq/opentide/pull/3847)).

**A saved search that is not the rule's.** A write and a delete go by the rule's name, so each reads the saved search first and looks at the last line of its `description` that is not blank:

| Last line | A write | A delete |
|-----------|---------|----------|
| `opentide rule <uuid>` of this rule | Updates it | Deletes it |
| `opentide rule <uuid>` of another rule | Replaces it: that rule left the name in the same push | MUST NOT delete it: it is that rule's, such as the rule that took the name |
| Anything else, or no description | MUST NOT write it: the rule fails with `splunk_saved_search_name_taken` (error), and nothing is written | MUST NOT delete it |

A `<uuid>` that is not a UUID names no rule. A saved search of the third row is taken for a person's. The create MUST send the `description`, so that a saved search whose first update failed is still the rule's. Two kinds that opentide wrote lack the line: those deployed by 0.28.1 or earlier, and those whose first update failed under 1.0.0 to 1.4.1, whose create did not send it. They are handed over by adding the line in Splunk. The message names the saved search and the line ([opentidehq/opentide#4653](https://github.com/opentidehq/opentide/issues/4653)).

A saved search a delete left counts as not there: the row is `skipped`, its reason naming the saved search and why it was left, and it is logged as `splunk_saved_search_not_the_rules`, a warning when it has no such line. The rename cleanup runs all the same ([opentidehq/opentide#4709](https://github.com/opentidehq/opentide/issues/4709)).

**A saved search that is not there.** Splunk's own answer for a saved search it does not hold is HTTP 404 with the message `Could not find object id=<name>`. Only that answer is "not there": a read gives none, a `DELETION` of it sends no `DELETE` (a `DELETE` answered the same way counts as done) and is `skipped` ("already gone from the tenant", [deployment](../deployment.md)), unless the rename cleanup deleted a copy, which is a delete. Any other 404 is the route: a wrong `app` answers `Action forbidden.`, a wrong path `Not Found`. The rule fails, and drift reports the tenant `not_reached` (`tenant route not found (HTTP 404)`). Any other failed answer to a delete's read or `DELETE` fails the rule and deletes nothing ([opentide#3857](https://github.com/opentidehq/opentide/pull/3857)).

Tenant modifiers in `splunk.toml` edit the block before it is compiled, as on every platform ([modifiers](../modifiers.md)). Splunk has no overlay of its own: a `savedsearches.conf` key is a path under `advanced`, gap-filling is `fill`, and the 1.2.0 `allowed_actions` is `actions.allowed`.

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run. Splunk needs no lookup and no adoption: the address of the rule is derived from the rule, the saved-search name (made from the rule `name`, [Deploy](#deploy)), which deploy already sends in every request path (`servicesNS/nobody/<app>/saved/searches/<name>`, the name URL-encoded) and in the create's `name`. A rerun, or a second open change that deploys the same rule to the tenant, therefore addresses the same remote rule and never creates a second one. Deploy MUST NOT list the tenant's rules to find a rule it created earlier. The [deploy decisions](../deployment-state.md#deploy-decisions) that need a marker lookup (adoption, row 3b) do not apply: there is no binding that can go stale.

**The inflight id record.** A pull or merge request run that created or updated the rule on a tenant records the derived address, the saved-search name, as deploy sent it, in `.opentide/inflight/deployment/<uuid>.json` under `platforms.splunk.<tenant>`, and under `changes.splunk.<tenant>` the change that holds it ([inflight id record](../deployment-state.md#inflight-id-record)). It does so, so that `opentide deploy retire-staging` can remove the staging copy of a change that closed, under this rule: on a tenant that only a `PREVIEW` run reaches, the address is always recorded, because the record is that tenant's state; on a tenant that accepts `RELEASE`, it is recorded only when production does not deploy that address there (a new rule, or a renamed address until the change merges). A saved search is written in several requests (a create, one or two updates, the rename cleanup): when one of them is accepted and a later one fails, the rule fails and the name is recorded all the same ([opentidehq/opentide#4646](https://github.com/opentidehq/opentide/issues/4646)). A run with no change metadata, and a dry run, write no record. The platform keeps no shard binding, so the record is never read to find the rule: it is read only by retire.

A rename in the pull request makes a new name, and what the run does with the old name depends on whose state the tenant is.

- **A `PREVIEW`-only tenant.** The record binding holds the old name, and it is that tenant's state. The pull or merge request run deletes the copy under the old name, as the rename cleanup of [Deploy](#deploy) does, only when the record binding names it and lists no open change but this one, after the ownership check below (a change the list marks `merged` holds nothing back: its copy is the tenant's state, which the rename moves, and the copy under the new name is this change's own, retired if it closes unmerged; the first run of a change the list does not name yet counts the same way; a deletion or `--prune` retirement deletes an earlier name only when the binding lists this change alone, [opentidehq/opentide#4694](https://github.com/opentidehq/opentide/issues/4694)); it then records the new name with its change. When that delete is refused, the new name is bound and the old one goes to the record's `duplicates`; the next pull or merge request run that writes the rule there deletes it, as `staging_cleanup` would. Every other saved search the cleanup would delete is left and reported `splunk_renamed_search_kept` (warning), naming it ([opentidehq/opentide#4587](https://github.com/opentidehq/opentide/issues/4587)): a name the record binding holds for another open change too, whose copy that change still uses, and a name no record binding holds (an orphan from a lost record), which is removed by hand. When the binding also lists another open change, the run creates no copy under the new name and leaves the binding as it is, reporting `splunk_renamed_search_kept`: the record has one binding for the rule on the tenant, which the other change reads as its copy, so the rename is staged by the first run in which no other open change holds the binding.
- **A tenant that accepts `RELEASE`.** No earlier name is deleted, whichever saved search the cleanup finds ([deployment](../deployment.md#in-a-run-that-cannot-persist-state) 1.21, [opentidehq/opentide#4587](https://github.com/opentidehq/opentide/issues/4587)). The old name is production's search: the run leaves it and reports `deployment_state_shard_kept`, as [deployment state](../deployment-state.md#deploy-decisions) row 3c does for a shard binding, since a run that cannot persist state never removes what production deployed. A name the record binding held for this change, a rename earlier in the same pull request that production does not deploy, is not deleted in the run either: it moves to the record's `duplicates` for that tenant, and `staging_cleanup` deletes it after the ownership check and the `RELEASE`-tenant guard. The new-name copy is recorded with its change, because production does not deploy that address yet. If the change closes unmerged, the new-name copy is retired like any unmerged binding. Once the change merges, production deploys the new name and its own rename cleanup removes the old name.

**Retiring a closed pull request.** `retire-staging` removes the closed (unmerged) change from every list that names it. When no open change and no merged change holds the binding, the rule is deleted on the tenant, whether or not the default branch holds it, after the ownership check below, and never when a shard, or another record's binding or `displaced` or `duplicates` entry, binds the address; the binding is then removed. On a tenant that accepts `RELEASE`, retire also never deletes an address the fetched default-branch tip would deploy there (a rule on the tip that targets this platform and tenant with the same address). A failed ownership check leaves, it never fails: when a shard or another record binds the address, when the platform's own check below fails, or when the tip would deploy the address, retire leaves the rule, removes this record's binding, and logs `staging_retired` as left. `staging_retire_failed` is only for a delete the vendor refused or an answer retire cannot read. Limitation: unmerged content left on a tenant that deploys by both strategies is overwritten at that rule's next production deploy, as on any both-strategies tenant today. A binding that still lists a merged change is kept ([deployment state](../deployment-state.md#closed-without-merging)); on a tenant that accepts `RELEASE` the production fold removes it, because production deploys that address. A binding still held by another open or merged change deletes nothing. Retire never writes a shard. The scheduled run is a sweep over every record: it also retires a `PREVIEW`-only tenant's binding whose rule the default branch tip no longer holds, or no longer targets at that platform or tenant, and that no open change lists. For a binding that qualifies, per tenant, in the tenant's `setup.app`:

1. `GET /servicesNS/nobody/<app>/saved/searches/<name>?output_mode=json`, `<name>` the recorded name, URL-encoded.
2. Splunk's [own not-found answer](#deploy) (HTTP 404 with `Could not find object id=<name>`): nothing is sent and the saved search counts as deleted. Any other `404` is the route's, and any other failed read fails the binding.
3. A `200` must be that saved search: a JSON object whose `entry` holds exactly one item, named the recorded name exactly, with a `content` object (a `description` absent from it is no description, and fails the ownership check below). Any other `200`, or one that does not read, is `staging_retire_failed` (error, exit 1): nothing is deleted and the binding is kept. A `200` that is that saved search goes to the ownership check. When it passes, `DELETE /servicesNS/nobody/<app>/saved/searches/<name>`: a `200` is deleted, and a `DELETE` answered with the same not-found message counts as deleted. Any other answer is `staging_retire_failed` (error, exit 1) and keeps the binding, with the closed change in its list, so the next run retries it.

**Ownership before delete (mandatory).** A saved search of the recorded name is deleted only when opentide is proven to have written it. Deploy writes the rule description with a last line `opentide rule <uuid>`, the lower-case `metadata.uuid`, after a blank line, on every create and update ([drift read-back](#drift-read-back), and the rename cleanup that finds a search by it). Retire MUST read the saved search and delete it only when the last non-empty line of its `description`, trimmed, equals `opentide rule ` and the record's `object_uuid`, exactly, in lower case, with no case folding. A same-named saved search that fails the check (no description, another last line, another uuid) is never deleted: it is a search someone else made under that name, and retire leaves it, removes this record's binding, and logs `staging_retired` as left, with a message that the object was not proven opentide's, naming the tenant, the app, and the name. The name alone is not proof, and the search text is not compared, because the closed change's text is not on the default branch retire runs from. This is the strongest check the spec supports, and it is the same marker the removal path and the drift read-back already use. A saved search a 2.0 block wrote has no such line and carries the uuid in `action.opentide.param.rule_id`. The closed change's revision is not known to retire, so for every recorded name the check is [splunk-2.0's](splunk-2.0.md#pull-request-staging): the parameter when it is there, else this line.

**Not verified.** That the `DELETE` uses the update's path (the spec records the create and update paths; the delete path is the same resource) and answers `200`; the read's `output_mode`; that Splunk returns the `description` untrimmed so the last line matches (the fixtures carry the marker as deploy writes it, `\n\nopentide rule <uuid>`); a saved search held in an app other than the tenant's `setup.app`, which retire does not look in. No live Splunk tenant has been run through a retire.

### Search macros

A rule's `query` may call search macros (`` `name` ``, `` `name(a, b)` ``). The organisation's own macros are the top-level `[[macros]]` of `platforms/splunk.toml`, beside `[[tenants]]`, each naming its tenants ([splunk-macros-1.0](splunk-macros-1.0.md), contract `splunk.macros::1.0`). For this block:

- **Validation.** Each call is resolved for every tenant the rule deploys to, in the tenant's `setup.app`: the file, then the tenant's snapshot (`opentide sync splunk`), then, without a snapshot, the bundled catalogue. The search is then checked with its macros expanded ([splunk-macros-1.0](splunk-macros-1.0.md#expansion)). The `query` itself is deployed as written: calls are not expanded into the saved search.
- **Deploy.** Deploy writes a macro only as an entry of the file. Per tenant, the file's macros are written before the saved searches, and macros are retired after them, only with `deploy --retire-definitions` ([splunk-macros-1.0](splunk-macros-1.0.md#ordering)). A macro that fails holds back the saved searches that call it.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET saved/searches/<name>`. A saved search whose last line does not name this rule ([deploy](#deploy)) is not the rule's: the rule is `missing`, and nothing of the saved search is compared or written back. For a rule expected absent, the saved searches whose description carries the rule's UUID are listed: any of them is `lingering`. When a deploy verifies its own delete, a saved search that run left and reported (`deployment_state_shard_kept`, `splunk_renamed_search_kept`) is not counted ([deployment](../deployment.md#deploy-verification) 1.22).
- **Verdict.** `SavedSearch::unchanged`, on the dry run's settings.
- **Answer.** Booleans are compared as `1`/`0`. Splunk stores some words sent to a text setting as a boolean: `t`, `T`, `true`, `True`, `TRUE`, `yes`, `Yes`, `YES` as `1`, and `f`, `F`, `false`, `False`, `FALSE`, `no`, `No`, `NO` as `0`. A held `1` or `0` equals a sent word only in that set; any other text (`y`, `on`, `off`, `n`, a word with spaces) is kept as sent and compared as text (recorded on 10.6.1.1, [opentide#3859](https://github.com/opentidehq/opentide/pull/3859)). In `current` scheduling, the send-time minute and hour of `cron_schedule` match any value. `action.*` is redacted.
- **Omitted settings.** Every setting the compile can emit has a default for when the block omits it ([opentide#3610](https://github.com/opentidehq/opentide/issues/3610)). A setting the tenant holds at another non-empty value is `drifted` and the update restores the default. A setting the tenant holds empty, or does not answer at all, is left as it is. The defaults:
  - the ten settings `savedsearches.conf.spec` defaults: `alert.expires` (`24h`), `alert.suppress` (`0`), `alert.suppress.period`, `.fields`, `.group_name` (empty), `alert.digest_mode` (`1`), `alert.severity` (`3`), `alert_condition`, `dispatch.earliest_time`, `dispatch.latest_time` (empty). The source is the spec file of v10.6.1.1, read from a mirror (docs.splunk.com refused the read);
  - the settings it does not default, as a saved search answered once each was cleared (recorded on 10.6.1.1): `cron_schedule` (empty), `is_scheduled` (`0`), `alert_type` (`always`), `alert_comparator`, `alert_threshold` (empty), `actions` (empty), `action.notable`, `action.risk`, `action.email`, `action.correlationsearch.enabled` (`0`).
- **`actions`.** Compared as a set: Splunk answers the names sorted.
- **An action's parameters.** For an action the rule turns on (`notable`, `risk`, `email`), an omitted parameter the compile can emit holds the value the tenant's `alert_actions` stanza gives it, read once per tenant and run from `GET alerts/alert_actions/<name>`. That value is compared and restored on the same terms as a default. If the stanza cannot be read, or the action is off, the parameter is left to the tenant. A failed read is not retried in that run and is not reported. Also left to the tenant: `action.email.to`, because its stanza default is empty and Splunk refuses to clear it while email is on (`action.email.to is required if email action is enabled`); `action.correlationsearch.label` and `.annotations`, which are not read from any `alert_actions` stanza; and keys the compile never emits. `disabled` has no default: only `DISABLEMENT` sends it, and a saved search the tenant holds disabled is sent `disabled = false` ([Deploy](#deploy)).
- **Unverified.** These defaults against tenant versions other than 10.6.1.1.

The fixtures of this read-back are synthetic, corrected from one recorded answer (`alert_type` `always`, [fixtures README](../../fixtures/drift/splunk/README.md)), and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields
- [rule-1.0.md](../objects/rule-1.0.md) — parent object
- [splunk-2.0.md](splunk-2.0.md): the second revision of the block
- [configuration.md](../configuration.md) — tenant `enterprise_security`, `frequency_scheduling`, `actions_enabled`
- [modifiers.md](../modifiers.md) — tenant `[[modifiers]]`, which edit this block per tenant
- [validation.md](../validation.md) — SPL query validation
- [splunk-macros-1.0.md](splunk-macros-1.0.md) — the organisation's search macros, `[[macros]]` of `splunk.toml`

## Defaults & overrides

| Field | Default |
|-------|---------|
| `correlation_search` | tenant `enterprise_security`, else false |
| `trigger.severity` | mapped from `response.alert_severity` |
| `frequency` cron minute and hour | tenant `frequency_scheduling` (`random` when unset on a tenant block) |
| `lookback` earliest | tenant skew (`allow_skew`) and `schedule_offset` |

## Examples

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

Fixtures: [fixtures/platforms/splunk.yaml](../../fixtures/platforms/splunk.yaml); refused, the legacy layout: [fixtures/invalid/rule-splunk-legacy.yaml](../../fixtures/invalid/rule-splunk-legacy.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-09-30 | Initial field contract, including the splunk::2.x normalisation the engine already applies. |
| 1.1 | 2026-12-10 | Optional `actions.allowed`. Tenant modifiers edit the block through [modifiers](../modifiers.md); Splunk's own `savedsearches.conf` overlay, its gap-filling defaults and `allowed_actions` are removed ([RFC 0026](../../rfcs/0026-typed-tenant-modifiers.md)). `schema_id` stays `platform::splunk::1.0`. |
| 1.2 | 2026-12-13 | "Saved search enabled" is enforced: a saved search the tenant holds disabled, under any strategy but `DISABLEMENT`, is not unchanged, and the update sends `disabled = false` ([opentide#3577](https://github.com/opentidehq/opentide/issues/3577), [RFC 0024](../../rfcs/0024-drift-detection.md) §11.2). `schema_id` unchanged. |
| 1.3 | 2026-12-13 | Drift read-back: the endpoint, the verdict (`SavedSearch::unchanged`), booleans as `1`/`0`, the send-time minute and hour of `cron_schedule` matching any value, `action.*` redacted, omitted typed settings at Splunk's documented defaults, and a rule expected absent `lingering` when a saved search's description carries its UUID ([drift](../drift.md) 1.4). Unverified: the defaults against the tenant's version. Fixtures synthetic. Schema id unchanged. |
| 1.4 | 2026-12-15 | From a live Splunk Enterprise 10.6.1.1 run of `opentide drift`: every setting the compile can emit has a default when the block omits it, compared and restored where the tenant holds another non-empty value (the schedule, the trigger condition, `actions` as a set, each action's switch, the correlation search's switch). An enabled action's omitted parameter is read from the tenant's `alert_actions` stanza (not `action.email.to`). The order of an update's two requests (`search` first in each). Only Splunk's `Could not find object` 404 means not there: a `DELETION` of it is `skipped`, and any other 404 is the route. The words Splunk stores as a boolean. Fixtures: `alert_type` `always` corrected. Schema id unchanged. |
| 1.5 | 2026-12-17 | [Search macros](#search-macros): a pointer to [splunk-macros-1.0](splunk-macros-1.0.md) (draft, [RFC 0033](../../rfcs/0033-splunk-search-macros.md)): `platforms/splunk.toml` holds the organisation's `[[macros]]`; a rule's calls are resolved per tenant and checked expanded; macros deploy before the saved searches and retire after them. The block and `schema_id` are unchanged. |
| 1.6 | 2026-12-21 | Pull-request staging: no lookup, the saved-search name is the address; a pull or merge request run records it in the inflight id record, and `retire-staging` deletes a closed change's saved search (`DELETE` of `saved/searches/<name>`, not-found counted as deleted) only after reading it and finding the last description line `opentide rule <uuid>`; a same-named search that fails the check is left and logged as `staging_retired` left. ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)). The record is kept for a `PREVIEW`-only tenant's address always, and for a tenant that accepts `RELEASE` only for an address production does not deploy there; retire deletes a binding with no open and no merged holder whether or not the default branch holds the rule, after the ownership check and never when a shard or another record binds it. Schema id unchanged. Retire never deletes an address the fetched default-branch tip would deploy on a tenant that accepts `RELEASE`; a failed ownership check, a shard or other record binding the address, or that guard leaves the rule, removes the binding, and logs `staging_retired` as left (`staging_retire_failed` stays for a refused delete or an unreadable answer); limitation: unmerged content on a both-strategies tenant is overwritten at the rule's next production deploy. |
| 1.7 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging) ([opentidehq/opentide#4434](https://github.com/opentidehq/opentide/issues/4434)): a `200` read must be that saved search (one `entry` item named the recorded name, with a `content` object); any other `200`, or one that does not read, is `staging_retire_failed` with the binding kept. |
| 1.8 | 2026-12-23 | Errata: the text now says what opentide does, and no behaviour changes ([RFC 0030](../../rfcs/0030-splunk-2.0-saved-searches.md#appendix-a-splunk-10-spec-and-code-divergences) Appendix A). The flat `splunk::2.x` keys and the bare identifiers are refused, not normalised; an unknown key inside `scheduling` is refused; `correlation_search` unset follows `enterprise_security`; `alert.managedBy` is sent empty; the block's `name` is not read; `advanced` is not deprecated; an out-of-range `frequency` converts silently; how an action is triggered; the severity Splunk Web shows. Retiring a closed change also reads the identity key of [2.0](splunk-2.0.md). `schema_id` unchanged. |
| 1.9 | 2026-12-23 | [Exclusions](#exclusions): inline, one `search NOT (…)` stage ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.10 | 2026-12-23 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4587](https://github.com/opentidehq/opentide/issues/4587)): a pull or merge request run's rename cleanup deletes no earlier name on a tenant that accepts `RELEASE` (`deployment_state_shard_kept`; a name this change recorded earlier moves to the record's `duplicates` for `staging_cleanup`), and on a `PREVIEW`-only tenant deletes only the old name the record binding names for this change alone. Any other name is left with the new warning `splunk_renamed_search_kept`; a binding another open change also holds is not renamed. Deployment 1.21 says the same. |
| 1.11 | 2026-12-23 | Erratum, [drift read-back](#drift-read-back) ([opentidehq/opentide#4594](https://github.com/opentidehq/opentide/issues/4594)): a deploy that verifies its own delete does not count a saved search it left on purpose and reported. Deployment 1.22 says the same. |
| 1.12 | 2026-12-24 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4646](https://github.com/opentidehq/opentide/issues/4646)): a pull or merge request run that wrote the saved search and then failed (a refused update, or a rename whose old search could not be deleted) records the name it wrote. A later run of the change deletes, on a `PREVIEW`-only tenant, an earlier name its record lists under `duplicates` as it does the one the record binds. Deployment state 1.47 says the same. |
| 1.13 | 2026-12-24 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4694](https://github.com/opentidehq/opentide/issues/4694)): on a `PREVIEW`-only tenant a change the record marks merged does not hold a later change's rename back. Before, a rule staged by a merged pull request was never staged under a new name. |
| 1.14 | 2026-12-24 | Erratum, [deploy](#deploy) ([opentidehq/opentide#4709](https://github.com/opentidehq/opentide/issues/4709)): a delete never removes a saved search under the rule's name that carries another rule's marker, nor an unmarked one on a tenant only the promoted status reaches. |
| 1.15 | 2026-12-24 | Errata. [Real-time searches](#real-time-searches) ([opentidehq/opentide#4701](https://github.com/opentidehq/opentide/issues/4701)): a `Real Time` block sends `is_scheduled = 1` and a cron, without which Splunk never starts the search, and its `lookback` is the real-time window (`rt-60m`), where the relative time sent before was refused by Splunk; `splunk_real_time_bounds` (warning) for a `Real Time` block with an ordinary time, which never runs. [Frequencies](#frequencies) ([opentidehq/opentide#4689](https://github.com/opentidehq/opentide/issues/4689)): `splunk_frequency` (error) for a frequency Splunk refuses, `splunk_frequency_uneven` (warning) for one that does not run every `frequency`. Measured on Splunk Enterprise 10.9.0.3. |
| 1.16 | 2026-12-24 | **Breaking.** [Deploy](#deploy) ([opentidehq/opentide#4653](https://github.com/opentidehq/opentide/issues/4653)): a saved search of the rule's name with no `opentide rule` line is a person's. A write fails with `splunk_saved_search_name_taken`, and a delete leaves it on every tenant; before, both took it for the rule's. The create sends the `description`. [Drift](#drift-read-back) reports the rule `missing` instead of comparing it with that saved search. |
