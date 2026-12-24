---
spec: platform-splunk
version: "2.5"
schema_id: platform::splunk::2.0
status: normative
supersedes: null
---

# Splunk (`platform::splunk::2.0`)

## Summary

`configurations.splunk` with `schema: platform::splunk::2.0` is a Splunk saved search, written field by field as Splunk Web shows it. Each field sets one saved-search setting or one alert-action parameter, and deploy sends the value as written. The detection text is SPL. Query validation is supported.

This is the second revision of the Splunk block. The first, [splunk-1.0](splunk-1.0.md), stays normative and supported, and a block with no `schema` is still 1.0 ([versioning](../versioning.md#platform-block-revisions)). The two differ in what decides the deployed saved search: in 1.0 tenant settings, the clock and other rule fields rewrite the block; in 2.0 the block alone decides.

Deploy finds a rule's saved search by the rule's UUID, which it stores on the saved search as `action.opentide.param.rule_id`. The design and its evidence are in [RFC 0030](../../rfcs/0030-splunk-2.0-saved-searches.md).

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

- A block MUST set `schema: platform::splunk::2.0` to be read under this spec.
- Each field MUST set exactly the settings the [block tables](#block) name. Two fields MUST NOT write one setting, and `advanced` MUST NOT repeat a setting a field owns.
- Deploy MUST send a value as Splunk's own text of it: text as written, booleans as `1` and `0`, lists joined with commas, structured parameters as compact JSON or Splunk's code. It MUST NOT convert a unit, add an offset, round, or change case. `query`, `name` and `description` lose leading and trailing blanks only.
- Deploy MUST send every [owned setting](#owned-settings) on every create and update. One the block leaves out is sent at Splunk's default, so a field removed from a rule is reset on the tenant.
- No tenant setting, clock, random draw or other rule field MAY change a value. The only values deploy computes are the [derived values](#derived-values). The one exception to both sentences is the [exclusion stage](#exclusions) of `search`.
- The tenant's `enterprise_security` MUST decide what validates, and whether the five correlation-search settings are part of the owned settings. It MUST NOT change a value the block writes.
- Per-tenant differences are [modifiers](../modifiers.md), which edit the block before it is compiled.
- An action, or an action parameter, that no layer of the [action catalog](#action-catalog) holds MUST be an error. Splunk stores both without one.
- Deploy MUST NOT overwrite or delete a saved search it cannot prove is the rule's ([Finding the saved search](#finding-the-saved-search)).
- `enterprise_security.type: finding` is reserved and MUST be refused ([Finding-based detections](#finding-based-detections)).
- Unknown keys MUST fail static validation.

## Definition

### Block

Setting names are the names Splunk's REST handler takes. It refuses the `savedsearches.conf` spellings `counttype`, `relation`, `quantity` and `enableSched`.

| Field | Type | Required | Default | Allowed values | Splunk setting | Description |
|-------|------|----------|---------|----------------|----------------|-------------|
| `schema` | string | yes | none | `platform::splunk::2.0` | none | Selects this revision. |
| `name` | string | optional | the rule `name` | not blank | the saved-search name | ` - Rule` is appended when the block has `enterprise_security` ([Derived values](#derived-values)). |
| `description` | string | optional | the rule `description` | any | `description` | Nothing is added to it. |
| `query` | string | yes | none | SPL, not blank | `search` | |
| `run_as` | string | optional | `owner` | `owner`, `user` | `dispatchAs` | Splunk Web: Run as. |
| `schedule` | object | optional | absent | | `is_scheduled` | Present: `1`. Excludes `realtime`. |
| `realtime` | object | optional | absent | | `is_scheduled`, `cron_schedule`, `dispatch.*` | Splunk Web's real-time alert type. Excludes `schedule`. |
| `trigger` | object | optional | absent | | `alert_*`, `alert.digest_mode`, `alert.suppress*` | When an alert fires. |
| `actions` | map | optional | none | [action names](#action-catalog) | `actions` | The keys, in order, comma-joined, without `triggered_alerts`. |
| `enterprise_security` | object | optional | absent | | `action.correlationsearch.enabled` | Present: `1`. Makes the saved search an Enterprise Security detection. |
| `advanced` | map | optional | none | | the key itself | Any other `savedsearches.conf` setting ([Advanced](#advanced)). |

#### `schedule`

| Field | Type | Required | Default | Allowed values | Splunk setting |
|-------|------|----------|---------|----------------|----------------|
| `cron` | string | yes | none | five cron fields | `cron_schedule` |
| `earliest` | string | optional | `""` (all time) | a [time modifier](#times) | `dispatch.earliest_time` |
| `latest` | string | optional | `""` (now) | a [time modifier](#times) | `dispatch.latest_time` |
| `index_earliest` | string | optional | `""` (any) | a [time modifier](#times) | `dispatch.index_earliest` |
| `index_latest` | string | optional | `""` (any) | a [time modifier](#times) | `dispatch.index_latest` |
| `window` | string or int | optional | `0` | `auto`, or 0 to 44640 minutes | `schedule_window` |
| `priority` | string | optional | `default` | `default`, `higher`, `highest` | `schedule_priority` |
| `skew` | string or int | optional | `0` | `0`, `<n>%` up to `100%`, `<n>` and one of `s`, `m`, `h`, `d` | `allow_skew` |
| `continuous` | boolean | optional | `false` | | `realtime_schedule` |

`skew` is Splunk's own setting, which moves the start of a scheduled run at random. It is not the 1.0 tenant key `allow_skew`, which stretches the lookback. `continuous: true` sends `realtime_schedule = 0` (missed runs are caught up); `false` sends `1` (they are skipped).

`index_earliest` and `index_latest` bound the time an event was indexed, beside the time it happened (`earliest`, `latest`): an event must be inside both. A rule that must not miss events that arrive late searches a wide event time and a narrow index time, such as `earliest: -24h@h` with `index_earliest: -65m@m` and `index_latest: -5m@m`. Seen live: such a search found an event stamped ten hours before it was indexed, and the same search on event time did not. Splunk Enterprise Security's editor calls this option "Index time"; that it writes these two settings is **unverified**.

#### `realtime`

| Field | Type | Required | Default | Allowed values | Description |
|-------|------|----------|---------|----------------|-------------|
| `window` | string | optional | absent: one alert per result | `<n>` and one of `s`, `m`, `h`, `d` | `dispatch.earliest_time = rt-<window>`, `dispatch.latest_time = rt-0<unit>` |

A block with `realtime` sends `is_scheduled = 1` and `cron_schedule = * * * * *`, as Splunk Web does. Without `window`, both times are `rt`. `realtime: {}` is a valid section.

#### `trigger`

| Field | Type | Required | Default | Allowed values | Splunk setting |
|-------|------|----------|---------|----------------|----------------|
| `when` | string | optional | `always` | `always`, `number of events`, `number of hosts`, `number of sources`, `custom` | `alert_type` |
| `comparator` | string | with a `number of` value | `""` | `greater than`, `less than`, `equal to`, `not equal to`, `drops by`, `rises by` | `alert_comparator` |
| `threshold` | int or string | with a `number of` value | `""` | a whole number; with `drops by` and `rises by` also a percentage, `50%` | `alert_threshold` |
| `condition` | string | with `custom` | `""` | an SPL search | `alert_condition` |
| `mode` | string | optional | `once` | `once` (`1`), `each_result` (`0`) | `alert.digest_mode` |
| `throttle` | object | optional | absent | | `alert.suppress`, present: `1` |
| `throttle.period` | string | yes, in `throttle` | none | `<n>` and one of `s`, `m`, `h`, `d` | `alert.suppress.period` |
| `throttle.fields` | list[string] | with `mode: each_result` | none | field names, or `["*"]` for every field | `alert.suppress.fields` |
| `throttle.group_name` | string | optional | `""` | | `alert.suppress.group_name` |

What Splunk does with them, seen live on 9.4.18 and 10.9.0.3:

- **`when: always` runs the actions on every run, results or not.** It is Splunk's default, so a scheduled block with actions MUST write `when` (`splunk_trigger_missing`), unless `mode: each_result` leaves nothing to run them on. Splunk calls such a search a report, not an alert.
- **`condition` decides whether an alert fires, not which results it holds.** With `mode: each_result` every result of the run gets its actions, those that do not meet the condition too. A filter belongs in `query`.
- **`number of hosts` and `number of sources` count events.** After a command that makes a table (`stats`, `tstats`) they are 0.
- **`throttle.fields` works in both modes.** With `once`, the actions get the results that are not throttled, and do not run when none is left. A field no result has throttles all of them together: only the first alert of the period goes out. An update of the saved search does not end a running throttle.
- **`throttle.group_name`** holds for the saved searches of one owner (Splunk's `savedsearches.conf.spec`).

#### `actions.triggered_alerts`

Splunk Web's "Add to Triggered Alerts". It is not an entry of `actions` on the wire.

| Field | Type | Required | Default | Allowed values | Splunk setting |
|-------|------|----------|---------|----------------|----------------|
| `triggered_alerts` | object | optional | absent | | `alert.track`, present: `1` |
| `triggered_alerts.severity` | string | optional | `medium` | `info`, `low`, `medium`, `high`, `critical` (`1` to `5`) | `alert.severity` |
| `triggered_alerts.expires` | string | optional | `24h` | `<n>` and one of `s`, `m`, `h`, `d` | `alert.expires` |

The severity names are Splunk Web's. They are not 1.0's mapping, which sends each severity one level higher. Splunk's `6` is not offered.

#### `enterprise_security`

| Field | Type | Required | Default | Allowed values | Splunk setting |
|-------|------|----------|---------|----------------|----------------|
| `label` | string | optional | `name` as written, without the suffix | not blank | `action.correlationsearch.label` |
| `type` | string | optional | `event` | `event` | `action.correlationsearch.detection_type = ebd` |
| `annotations` | map[string, list[string]] | optional | none | a framework name to its values: `mitre_attack`, `kill_chain_phases`, `cis20`, `nist`, `analytic_story`, or any other | `action.correlationsearch.annotations`, compact JSON |

ATT&CK techniques of the rule are not copied into `annotations`: a block that wants them writes them, and `splunk_annotations_differ` says when the two disagree.

### Times

`earliest` and `latest` take an empty text, `now`, a UTC epoch time, or a relative [time modifier](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/time-format-variables-and-modifiers/time-modifiers): an offset (`-65m`), a snap (`@d`), or both (`-1d@d+2h`). Real-time values (`rt`) belong to `realtime` and are refused here.

`latest` MUST be after `earliest`, and `index_latest` after `index_earliest`. Validation refuses the pairs it can tell without a clock: two equal texts, two epoch times, two offsets without a snap.

`cron` has five fields, each `*`, a number, a range, or a list of them, inside its field's range. A step follows `*` or a range, never a number (`5/10`), and is at most 60, 24, 30, 11 and 7 in the five fields. Splunk refuses month and day names (`JAN`, `SUN`), macros (`@hourly`) and `L`. A day that none of the months has (`0 0 31 4 *`) is refused by 10.9.0.3 and accepted by 9.4.18, where it never runs: it is an error on every tenant.

### Advanced

`advanced` holds any saved-search setting no field owns, under its REST name: `request.ui_dispatch_app`, `dispatch.ttl`. A value is one scalar.

- A key a field owns, `action.opentide.param.rule_id`, and every key under `action.` are `splunk_advanced_key_owned`: action settings go under `actions`.
- A key Splunk's handler does not take is `splunk_advanced_key_unknown`. An implementation MUST check keys against the settings `GET saved/searches/_new` returns on the reference versions of the [catalog](#action-catalog). That list is not reproduced in this repository; the fixture checker refuses only the conf spellings and unknown `alert.*` keys.
- **Not reset.** The owned settings do not include `advanced` keys, so a key removed from `advanced` stays on the saved search as it was. To reset one, deploy it once with Splunk's default as its value.

### Owned settings

What deploy sends when the block leaves a setting out. Splunk 9.4.18, 10.6.2.5 and 10.9.0.3 return the same defaults from `GET saved/searches/_new`; `alert.suppress` is null there, which is `0`. "empty" is the empty text. It is not a reset in general: Splunk refuses it for `alert.expires`, `schedule_window`, `schedule_priority` and `alert.suppress.period` with throttling on, and stores it literally for `alert.severity` and `alert.digest_mode`.

| Setting | Default |
|---------|---------|
| `is_scheduled` | `0` |
| `cron_schedule` | empty |
| `dispatch.earliest_time` | empty |
| `dispatch.latest_time` | empty |
| `dispatch.index_earliest` | empty |
| `dispatch.index_latest` | empty |
| `schedule_window` | `0` |
| `schedule_priority` | `default` |
| `allow_skew` | `0` |
| `realtime_schedule` | `1` |
| `dispatchAs` | `owner` |
| `alert_type` | `always` |
| `alert_comparator` | empty |
| `alert_threshold` | empty |
| `alert_condition` | empty |
| `alert.digest_mode` | `1` |
| `alert.expires` | `24h` |
| `alert.suppress` | `0` |
| `alert.suppress.period` | empty |
| `alert.suppress.fields` | empty |
| `alert.suppress.group_name` | empty |
| `alert.track` | `0` |
| `alert.severity` | `3` |
| `actions` | empty |

On a tenant with `enterprise_security = true`, a block with no `enterprise_security` section also sends `action.correlationsearch.enabled` `0`, `action.correlationsearch.label` empty, `action.correlationsearch.detection_type` empty, `action.correlationsearch.metadata` empty, `action.correlationsearch.annotations` empty, so that removing the section turns the detection off. Other tenants are not sent them.

### Derived values

Everything deploy computes. Nothing else is, but the [exclusion stage](#exclusions) of `search`.

| Value | From | Rule |
|-------|------|------|
| Saved-search name | `name`, else the rule `name` | Trimmed. With an `enterprise_security` section, ` - Rule` is appended unless the name already ends with it. The result is at most 99 characters on such a block. |
| `description` | `description`, else the rule `description` | Trimmed. |
| `action.opentide.param.rule_id` | `metadata.uuid`, in lower case | The identity key. |
| `action.correlationsearch.metadata` | `metadata.uuid` and `metadata.version`, with `enterprise_security` | Compact JSON `{"detection_id":"<uuid>","detection_version":"<version>"}`. |
| `action.correlationsearch.label` | `label`, else the name before the suffix | |
| `disabled` | the block status's strategy | `1` for `DISABLEMENT`, else `0`. |
| `is_scheduled`, `alert.suppress`, `alert.track`, `action.correlationsearch.enabled` | presence of `schedule` or `realtime`, `trigger.throttle`, `actions.triggered_alerts`, `enterprise_security` | `1` when present. |
| `actions` | the keys of `actions` | |
| `action.email.useNSSubject` | `actions.email` | `1`, as Splunk Web sends it ([Email](#email)). |

Enterprise Security documents that it supports only detections whose name ends in `- Rule`, and that a longer name than 99 characters cannot be edited. The suffix comes from the block's own section, so a rule has one name on every tenant.

### Action catalog

An action is usable when one of two layers holds it:

1. **Bundled**: the actions Splunk Enterprise 9.4.18, 10.6.2.5 and 10.9.0.3 ship, and Enterprise Security's `notable` and `risk`. The data is [catalog.json](../../fixtures/platforms/splunk-2.0/catalog.json), which an implementation MUST match.
2. **Workspace**: the [`[actions.<name>]`](#workspace-actions) tables of `platforms/splunk.toml`.

An action of the block is a map of its parameters. A dotted parameter may be nested: `include: {search: true}` is `include.search`. A parameter is sent as `action.<name>.param.<parameter>` for an action with `custom = true`, else as `action.<name>.<parameter>`. Deploy sends `actions` and never the switch `action.<name>`, which Splunk derives from it.

In the table, "empty" is the empty text, and a default is shown as it is sent. Each parameter has a scope:

- **search**: sent on every write, at its default when the block leaves it out. A required one that is absent is `splunk_action_param_missing`.
- **tenant**: a setting of the site (`mailserver`). Sent only when the block writes it, so the tenant's `alert_actions.conf` decides otherwise. One removed from a block stays on the saved search as it was.
- **fixed**: sent on every write at the value shown. A block cannot write it (`splunk_action_param_unknown`).

| Action | Parameter | Type | Default | Allowed | Scope |
|--------|-----------|------|---------|---------|-------|
| **`email`** | Send email, `custom = false` | | | | |
| `email` | `to` | string | required |  | search |
| `email` | `cc` | string | empty |  | search |
| `email` | `bcc` | string | empty |  | search |
| `email` | `priority` | int | `3` | `1`, `2`, `3`, `4`, `5` | search |
| `email` | `subject.alert` | string | `Splunk Alert: $name$` |  | search |
| `email` | `subject.report` | string | `Splunk Report: $name$` |  | search |
| `email` | `message.alert` | string | `The alert condition for '$name$' was triggered.` |  | search |
| `email` | `message.report` | string | `The scheduled report '$name$' has run.` |  | search |
| `email` | `useNSSubject` | bool | `1` |  | fixed |
| `email` | `content_type` | string | `html` | `html`, `plain` | search |
| `email` | `include.results_link` | bool | `1` |  | search |
| `email` | `include.search` | bool | `0` |  | search |
| `email` | `include.trigger` | bool | `0` |  | search |
| `email` | `include.trigger_time` | bool | `0` |  | search |
| `email` | `include.view_link` | bool | `1` |  | search |
| `email` | `inline` | bool | `0` |  | search |
| `email` | `sendcsv` | bool | `0` |  | search |
| `email` | `sendpdf` | bool | `0` |  | search |
| `email` | `sendpng` | bool | `0` |  | search |
| `email` | `sendresults` | bool | `0` |  | search |
| `email` | `allow_empty_attachment` | bool | `1` |  | search |
| `email` | `format` | string | `table` | `table`, `raw`, `csv` | search |
| `email` | `from` | string | `splunk` |  | tenant |
| `email` | `mailserver` | string | `localhost` |  | tenant |
| `email` | `use_ssl` | bool | `0` |  | tenant |
| `email` | `use_tls` | bool | `0` |  | tenant |
| `email` | `auth_username` | string | empty |  | tenant |
| `email` | `oauth_client_id` | string | empty |  | tenant, since 10.6 |
| `email` | `oauth_scope` | string | empty |  | tenant, since 10.6 |
| `email` | `oauth_url` | string | empty |  | tenant, since 10.6 |
| **`webhook`** | Webhook, `custom = true` | | | | |
| `webhook` | `url` | string | required |  | search |
| `webhook` | `user_agent` | string | `Splunk/$server.guid$` |  | tenant |
| **`logevent`** | Log Event, `custom = true` | | | | |
| `logevent` | `event` | string | required |  | search |
| `logevent` | `host` | string | empty |  | search |
| `logevent` | `source` | string | `alert:$name$` |  | search |
| `logevent` | `sourcetype` | string | `generic_single_line` |  | search |
| `logevent` | `index` | string | `main` |  | search |
| **`lookup`** | Output results to lookup, `custom = false` | | | | |
| `lookup` | `filename` | string | required |  | search |
| `lookup` | `append` | bool | `0` |  | search |
| **`summary_index`** | Log to summary index, `custom = false` | | | | |
| `summary_index` | `_name` | string | `summary` |  | search |
| `summary_index` | `_type` | string | `event` | `event`, `metric` | search |
| `summary_index` | `inline` | bool | `1` |  | search |
| `summary_index` | `_metric_dims` | list | empty |  | search |
| `summary_index` | `force_realtime_schedule` | bool | `0` |  | search |
| **`summary_metric_index`** | Log to metrics index, `custom = false` | | | | |
| `summary_metric_index` | `_name` | string | `summary` |  | search |
| `summary_metric_index` | `inline` | bool | `1` |  | search |
| **`populate_lookup`** | Populate a lookup table, `custom = false` | | | | |
| `populate_lookup` | `dest` | string | required |  | search |
| **`rss`** | Add to RSS, `custom = false` | | | | |
| **`outputtelemetry`** | Output results to telemetry endpoint, `custom = true` | | | | |
| `outputtelemetry` | `input` | string | required |  | search |
| `outputtelemetry` | `component` | string | required |  | search |
| `outputtelemetry` | `type` | string | `event` | `event`, `aggregate` | search |
| `outputtelemetry` | `anonymous` | bool | `1` |  | search |
| `outputtelemetry` | `license` | bool | `0` |  | search |
| `outputtelemetry` | `support` | bool | `1` |  | search |
| `outputtelemetry` | `optinrequired` | int | `1` |  | search |
| **`ssg_mobile_alert`** | Send to Splunk Mobile, `custom = true` | | | | |
| `ssg_mobile_alert` | `alert_description` | string | `$description$` |  | search |
| `ssg_mobile_alert` | `alert_severity` | int | `0` | `0`, `1`, `2`, `3`, `4`, `5` | search |
| `ssg_mobile_alert` | `recipient_users` | json | `{}` |  | search |
| `ssg_mobile_alert` | `notification_type` | string | `""` |  | search |
| `ssg_mobile_alert` | `alert_id` | string | `$id$` |  | search |
| `ssg_mobile_alert` | `alert_time` | string | `$trigger_time$` |  | search |
| `ssg_mobile_alert` | `app_name` | string | `$app$` |  | search |
| `ssg_mobile_alert` | `owner` | string | `$owner$` |  | search |
| `ssg_mobile_alert` | `results_link` | string | `$results_link$` |  | search |
| `ssg_mobile_alert` | `previous_subscribers` | json | `{}` |  | search |
| **`studio_snapshot`** | Dashboard Studio Snapshot, `custom = true`, since 10.6 | | | | |
| **`script`** | Run a script (deprecated), `custom = false` | | | | |
| `script` | `filename` | string | required |  | search |
| **`notable`** | Notable / finding, `custom = true`, Enterprise Security | | | | |
| `notable` | `rule_title` | string | empty |  | search |
| `notable` | `rule_description` | string | empty |  | search |
| `notable` | `_entities` | entities | `[{"risk_object_field":"N/A","risk_object_type":"N/A","risk_score":0}]` |  | search, Enterprise Security 8.1 |
| `notable` | `security_domain` | string | `threat` | `access`, `endpoint`, `network`, `threat`, `identity`, `audit` | search |
| `notable` | `severity` | string | `high` | `informational`, `low`, `medium`, `high`, `critical`, `unknown` | search |
| `notable` | `default_owner` | string | empty |  | search |
| `notable` | `default_status` | status | empty | `unassigned`, `new`, `in progress`, `pending`, `resolved`, `closed` | search |
| `notable` | `nes_fields` | list | empty |  | search |
| `notable` | `drilldown_searches` | drilldowns | empty |  | search, Enterprise Security 8.3 |
| `notable` | `drilldown_name` | string | empty |  | search |
| `notable` | `drilldown_search` | string | empty |  | search |
| `notable` | `drilldown_earliest_offset` | string | empty |  | search |
| `notable` | `drilldown_latest_offset` | string | empty |  | search |
| `notable` | `investigation_profiles` | profiles | empty |  | search |
| `notable` | `extract_artifacts` | artifacts | empty |  | search |
| `notable` | `next_steps` | text | empty |  | search |
| `notable` | `recommended_actions` | list | empty |  | search |
| **`risk`** | Risk analysis, `custom = true`, Enterprise Security | | | | |
| `risk` | `_risk_message` | string | empty |  | search |
| `risk` | `_risk` | risk | empty |  | search |
| `risk` | `_risk_score` | int | `0` |  | search |
| `risk` | `verbose` | bool | `0` |  | search |

Every bundled and workspace action also takes `maxresults` (int), `maxtime` (text), `ttl` (text) and `track_alert` (boolean), at `action.<name>.<key>`, in tenant scope.

The Splunk Enterprise rows are read from live tenants. The `notable` and `risk` rows are from Splunk's published content tool and Enterprise Security's documentation; no Enterprise Security was available, so what it does with each parameter is **unverified**.

#### Email

Splunk has two texts of a mail and picks one by itself. A scheduled search whose `when` is not `always`, or that is listed under `triggered_alerts`, is an alert and sends `subject.alert` and `message.alert`; so does a `realtime` one. Any other is a report and sends `subject.report` and `message.report`.

Splunk reads `subject.alert` and `subject.report` only when `action.email.useNSSubject` is `1`, and its default is `0`: without it every mail has the subject `Splunk Alert: $name$`, whatever the saved search holds. Splunk Web sends `1` for each new alert and report, and deploy does the same. All of this was seen in mails that 9.4.18 and 10.9.0.3 sent.

#### Tokens

splunkd fills the tokens of an action's parameters when the alert fires, and **replaces one it does not know by nothing**, without an error:

- `$result.<field>$` is a field of the first result the action gets: the one result with `mode: each_result`, the first of the table with `once`.
- `$<field>$` is not a field. In `webhook`, `logevent`, `email` or a workspace action, `$dest$` is an empty text.
- The other names that work are Splunk's own: `$name$`, `$description$`, `$search$`, `$app$`, `$owner$`, `$trigger_time$`, `$trigger_date$`, `$results_link$`, `$view_link$`, `$job.<property>$`, `$server.<property>$`, and the saved search's own settings under their `savedsearches.conf` names (`$cron_schedule$`, `$counttype$`; `$alert_type$` is empty).
- `$$` is a literal `$`. Text between two single ones is taken for a token: `costs $5 and 100$` arrives as `costs `.

`notable` and `risk` are different. Splunk's own content writes `$dest$` in their parameters, and Enterprise Security fills it from each result. It can only do so from the saved search, because the payload splunkd gives the action has the token emptied already (seen with a stand-in action). How Enterprise Security reads it is **unverified**.

#### Structured parameters

Written as YAML, sent in the form Splunk stores. Nobody writes JSON inside a string.

| Parameter | In the block | Sent |
|-----------|--------------|------|
| `notable.default_status` | `unassigned`, `new`, `in progress`, `pending`, `resolved`, `closed` | `0` to `5` |
| `notable.drilldown_searches` | a list of `name`, `search`, and optional `earliest_offset`, `latest_offset` | the JSON list |
| `notable.investigation_profiles` | a list of profile names | `{"profile://<name>":{}}` |
| `notable.extract_artifacts` | a map of `asset`, `identity`, `file`, `url` to field lists | the JSON map |
| `notable.next_steps` | text, with `[[action\|<name>]]` links | `{"version":1,"data":"<text>"}` |
| `notable._entities` | a list of one entity: `risk_object_field`, `risk_object_type`, `risk_score` 0 to 100 | the JSON list |
| `risk._risk` | a list of risk objects (`risk_object_field`, `risk_object_type` such as `system`, `user` or `other`, `risk_score` 0 to 100, optional `risk_message`) and threat objects (`threat_object_field`, `threat_object_type`) | the JSON list |

**Findings and intermediate findings.** Enterprise Security 8 makes a finding with `notable` and intermediate findings with `risk`. From 8.1 each entity goes to one of them: the entity of the finding is `notable._entities`, exactly one, and it adds its `risk_score` to that entity; every other entity is a risk object of `risk._risk`, with its own `risk_message` or, without one, the shared `_risk_message`. An entity written in both is scored twice. A block that leaves `_entities` out sends the placeholder Splunk's own content tool writes, a finding with no entity. The source is Splunk's published schema of its content ([`EventBasedDetection.schema.json`](https://github.com/splunk/security_content/blob/develop/schemas/EventBasedDetection.schema.json), read 2026-12-24); what Enterprise Security shows is **unverified**.

`drilldown_searches` is documented from Enterprise Security 8.3. A rule for an older one writes the single drill-down of `drilldown_name`, `drilldown_search`, `drilldown_earliest_offset` and `drilldown_latest_offset` itself: opentide does not know the Enterprise Security version and converts nothing.

#### Workspace actions

A Splunkbase add-on's action, an in-house one, or a parameter the catalog does not have, is declared in `.opentide/configurations/platforms/splunk.toml`:

```toml
[actions.soar_ticket]
label = "Open SOAR ticket"
custom = true
tenants = ["soc-es"]

[actions.soar_ticket.params]
queue    = { type = "string", default = "tier1" }
priority = { type = "string", allowed = ["low", "medium", "high"], required = true }
assignee = { type = "string" }
```

| Key | Type | Required | Default | Description |
|-----|------|----------|---------|-------------|
| `label` | string | optional | the name | What the editor shows. |
| `custom` | boolean | optional | `true` | Parameters live under `param.`. |
| `tenants` | list[string] | optional | every tenant | Where the action is installed. |
| `params.<name>.type` | string | yes | none | `string`, `int`, `bool` or `list`. |
| `params.<name>.default` | the type | optional | `""` | Sent when a block leaves the parameter out. |
| `params.<name>.allowed` | list | optional | any | |
| `params.<name>.required` | boolean | optional | `false` | |

- The table key is the action's name: letters, digits and `_`. `opentide`, `correlationsearch` and `triggered_alerts` are reserved.
- A table named after a bundled action takes only `params`, and only parameters the catalog does not have. Redefining one is `splunk_action_redefined`.
- Tables merge key by key across configuration layers, as any table does ([configuration](../configuration.md)).
- `opentide setup splunk --import-actions --tenant <name>` SHOULD write these tables from `GET alerts/alert_actions`: each action the catalog lacks, its label, `custom`, the tenant, and each `param.*` as `string` with the tenant's default. It writes the workspace file only.
- Generated workspace schemas MUST offer a declared action under `configurations.splunk.actions` as a closed object.

#### Versions

A catalog entry may carry `since`, the first Splunk version that has it. The tenant's version is what `GET /services/server/info` reports, read once per tenant and run; offline it is `setup.version`, and with neither every entry is taken as available. A parameter newer than the tenant is not sent, with the warning `splunk_param_unavailable`. An action newer than the tenant is the error `splunk_action_unavailable`.

### Finding-based detections

Enterprise Security 8 has event-based detections, which read events, and finding-based ones, which read findings and make finding groups. This spec deploys event-based detections only. `type: finding` is reserved for the other kind and is `splunk_detection_type_reserved`.

**Position, unverified.** No Enterprise Security 8 was available, and no Splunk source documents the settings. Two public configuration files that are not Splunk's hold `action.correlationsearch.detection_type = fbd`, and one of them also holds `action.correlationsearch.fbd.finding_group_lookback`, `.finding_group_overlap`, `.input_type`, `.max_append_time`, `.reopen_finding_groups`, `.search_on` and `.tokens`. A saved search sent with `detection_type` alone would therefore probably be an incomplete detection that nothing reports. A later version of this spec adds `finding` once those settings are read from a live tenant.

`action.notable.param.investigation_type`, which the same public files hold, is not in the catalog for the same reason. A workspace that knows its own tenant MAY declare a `notable` parameter under `[actions.notable.params]`; `action.correlationsearch.*` settings cannot be declared.

### Constraints

Errors. A block or configuration that breaks one is refused by `opentide validate`, and by deploy before any request. "V" rows are the live findings of [RFC 0030](../../rfcs/0030-splunk-2.0-saved-searches.md#research).

| Code | When | Evidence | Fixture |
|------|------|----------|---------|
| `splunk_action_unknown` | An `actions` key no catalog layer holds | V4: Splunk accepts it | [rule-splunk-2.0-action-unknown.yaml](../../fixtures/invalid/rule-splunk-2.0-action-unknown.yaml) |
| `splunk_action_param_unknown` | A parameter the action does not have | V5: Splunk stores it | [rule-splunk-2.0-param-unknown.yaml](../../fixtures/invalid/rule-splunk-2.0-param-unknown.yaml) |
| `splunk_action_param_missing` | A required parameter is absent or empty | V8 for `email.to` | [rule-splunk-2.0-param-missing.yaml](../../fixtures/invalid/rule-splunk-2.0-param-missing.yaml) |
| `splunk_action_param_invalid` | A parameter of the wrong type, shape, or outside its allowed values | catalog | [rule-splunk-2.0-param-invalid.yaml](../../fixtures/invalid/rule-splunk-2.0-param-invalid.yaml) |
| `splunk_action_unavailable` | A routed tenant is outside the action's `tenants`, or older than its `since` | V4 | [action-unavailable](../../fixtures/platforms/splunk-2.0/invalid/action-unavailable/splunk.toml), [action-too-new](../../fixtures/platforms/splunk-2.0/invalid/action-too-new/splunk.toml) |
| `splunk_action_config` | An `[actions.<name>]` table with a reserved or malformed name, an unknown key, an unknown tenant, or a parameter whose declaration does not hold together | opentide | [action-config](../../fixtures/platforms/splunk-2.0/invalid/action-config/splunk.toml) |
| `splunk_action_redefined` | An `[actions.<name>]` table changes something the catalog has | opentide | [action-redefined](../../fixtures/platforms/splunk-2.0/invalid/action-redefined/splunk.toml) |
| `splunk_enterprise_security_required` | `notable`, `risk` or `enterprise_security` on a tenant without `enterprise_security = true` | V4 | [es-required](../../fixtures/platforms/splunk-2.0/invalid/es-required/splunk.toml) |
| `splunk_detection_type_reserved` | `enterprise_security.type: finding` | [above](#finding-based-detections) | [rule-splunk-2.0-detection-type.yaml](../../fixtures/invalid/rule-splunk-2.0-detection-type.yaml) |
| `splunk_es_name_too_long` | An `enterprise_security` block whose name, suffix included, is over 99 characters | Splunk documentation | [rule-splunk-2.0-es-name-long.yaml](../../fixtures/invalid/rule-splunk-2.0-es-name-long.yaml) |
| `splunk_cron_invalid` | `schedule.cron` is not five valid fields, or names a day that never comes | V8, live 2026-12-24 | [rule-splunk-2.0-cron.yaml](../../fixtures/invalid/rule-splunk-2.0-cron.yaml) |
| `splunk_time_invalid` | `earliest`, `latest`, `index_earliest`, `index_latest`, `expires`, `throttle.period` or `realtime.window` does not read, or a [latest is not after its earliest](#times) | V8, live 2026-12-24 | [rule-splunk-2.0-time.yaml](../../fixtures/invalid/rule-splunk-2.0-time.yaml) |
| `splunk_schedule_conflict` | Both `schedule` and `realtime` | opentide | [rule-splunk-2.0-schedule-conflict.yaml](../../fixtures/invalid/rule-splunk-2.0-schedule-conflict.yaml) |
| `splunk_trigger_incomplete` | A `number of` trigger without `comparator` or `threshold`, or `custom` without `condition` | opentide | [rule-splunk-2.0-trigger.yaml](../../fixtures/invalid/rule-splunk-2.0-trigger.yaml) |
| `splunk_trigger_unused` | `comparator`, `threshold` or `condition` that `when` never reads | opentide | [rule-splunk-2.0-trigger-unused.yaml](../../fixtures/invalid/rule-splunk-2.0-trigger-unused.yaml) |
| `splunk_trigger_missing` | `schedule` and `actions` without `trigger.when`, unless `mode: each_result`: Splunk would run the actions on every run, results or not | live 2026-12-24 | [rule-splunk-2.0-trigger-missing.yaml](../../fixtures/invalid/rule-splunk-2.0-trigger-missing.yaml) |
| `splunk_throttle_fields_missing` | A `throttle` without `fields` with `mode: each_result` | live 2026-12-24: a `400` | [rule-splunk-2.0-throttle-fields.yaml](../../fixtures/invalid/rule-splunk-2.0-throttle-fields.yaml) |
| `splunk_continuous_forced` | `summary_index` with neither `schedule.continuous: true` nor `force_realtime_schedule: true`: Splunk stores `realtime_schedule = 0` whatever is sent | live 2026-12-24 | [rule-splunk-2.0-continuous-forced.yaml](../../fixtures/invalid/rule-splunk-2.0-continuous-forced.yaml) |
| `splunk_rss_name` | `rss` on a saved search whose name has anything but letters, digits, `.`, `_` and `-`: Splunk's script refuses to write the feed. No ` - Rule` name can have one | live 2026-12-24 | [rule-splunk-2.0-rss-name.yaml](../../fixtures/invalid/rule-splunk-2.0-rss-name.yaml) |
| `splunk_advanced_key_unknown` | An `advanced` key Splunk's handler does not take | V7 | [rule-splunk-2.0-advanced-unknown.yaml](../../fixtures/invalid/rule-splunk-2.0-advanced-unknown.yaml) |
| `splunk_advanced_key_owned` | An `advanced` key a field owns, or under `action.` | contract | [rule-splunk-2.0-advanced-owned.yaml](../../fixtures/invalid/rule-splunk-2.0-advanced-owned.yaml) |
| `splunk_name_collision` | Two rules, of either revision, deploy one saved-search name to one tenant | opentide | [collision](../../fixtures/platforms/splunk-2.0/invalid/collision/splunk.toml) |

A wrong type, a value outside its enum, or an unknown key is the model's own error ([rule-splunk-2.0-bad-enum.yaml](../../fixtures/invalid/rule-splunk-2.0-bad-enum.yaml), [rule-splunk-2.0-unknown-key.yaml](../../fixtures/invalid/rule-splunk-2.0-unknown-key.yaml)). The tenant checks run on the block each tenant receives, after its modifiers.

### Advisories

Reported without rejecting the rule. Severities are defaults.

| Code | Severity | When |
|------|----------|------|
| `splunk_all_time` | warning | `schedule` without `earliest`: every run searches all time |
| `splunk_coverage_gap` | warning | The searched window (the index time window, when the block has one) is shorter than the time between runs, so events between runs are never searched. Computed only for relative times and a cron with one period |
| `splunk_coverage_overlap` | info | The window is more than twice that time and there is no `throttle` |
| `splunk_latest_now` | info | `latest` is empty or `now`, so late events are missed |
| `splunk_window_unsnapped` | info | A relative time without `@` |
| `splunk_schedule_hotspot` | warning | More than ten rules start on one tenant in one minute |
| `splunk_throttle_field_not_output` | warning | A `throttle.fields` entry the query is known not to output: all results share one throttle, so only the first alert of the period goes out |
| `splunk_token_field_not_output` | warning | A `$result.<field>$` token of an action parameter names a field the query is known not to output |
| `splunk_trigger_always` | warning | `when: always` with `mode: once` and an action: it runs on every run, results or not |
| `splunk_condition_not_filter` | warning | `when: custom` with `mode: each_result`: results that do not meet `condition` get the actions too |
| `splunk_count_after_transform` | warning | `number of hosts` or `number of sources` after a command that makes a table: the count is 0 |
| `splunk_token_empty` | warning | A `$token$` Splunk does not know in a parameter of an action other than `notable` and `risk`, such as `$dest$` for `$result.dest$`: it becomes an empty text |
| `splunk_token_first_result` | info | A `$result.<field>$` token with `mode: once`: it shows the first result only |
| `splunk_email_text_unused` | warning | An alert text (`subject.alert`, `message.alert`) of a mail Splunk sends as a report, or a report text of one it sends as an alert |
| `splunk_entity_scored_twice` | warning | One field is the entity of `notable._entities` and a risk object of `risk._risk` |
| `splunk_app_not_shared` | warning | `opentide doctor --live`: a tenant with `enterprise_security = true` whose `app` does not share its saved searches with every app, so Enterprise Security may not list them |
| `splunk_search_orphaned` | warning | Deploy and drift: the account that owns the saved search no longer exists, so Splunk does not run it |
| `splunk_realtime` | info | `realtime` holds a search slot |
| `splunk_action_deprecated` | warning | `script` |
| `splunk_es_no_output` | warning | `enterprise_security` with neither `notable` nor `risk` |
| `splunk_annotations_differ` | info | `annotations.mitre_attack` differs from the rule's techniques |
| `splunk_tenant_setting_ignored` | warning | A 2.0 rule reaches a tenant that sets a 1.0-only setup key, or that a modifier without `conditions.schema` would have edited |
| `splunk_param_unavailable` | warning | A parameter newer than the tenant's Splunk was not sent |
| `splunk_tenant_default_differs` | warning | `opentide doctor --live`: the tenant's `saved/searches/_new` differs from an [owned setting](#owned-settings)'s default. Deploy still sends the default of this spec |
| `splunk_action_not_installed` | warning | `validate --live`: an action the block uses is not in the tenant's `alerts/alert_actions` |

### Tenant setup

```toml
[platform]
enabled = true

[[tenants]]
name = "soc-es"
description = "Production search head with Enterprise Security"
strategies = ["RELEASE"]
[tenants.setup]
ssl = true
url = "$SPLUNK_URL"
port = 8089
app = "SplunkEnterpriseSecuritySuite"
token = "$SPLUNK_TOKEN"
enterprise_security = true
version = "10.6"
```

| `tenants.setup` key | 1.0 | 2.0 |
|---------------------|-----|-----|
| `ssl`, `url`, `port`, `app`, `token` | read | read |
| `enterprise_security` | changes what is deployed | decides what validates, and whether the correlation-search settings are owned |
| `version` | not read | optional text, `<major>.<minor>`: the tenant's Splunk version, for checks without a tenant |
| `allow_skew`, `schedule_offset`, `frequency_scheduling`, `actions_enabled`, `default_actions` | change what is deployed | not read (`splunk_tenant_setting_ignored`) |
| `correlation_searches` | not read | not read |

One tenant takes rules of both revisions. The token is a Splunk authentication token, sent as `Authorization: Splunk <token>`. Its role needs write access to the app, `schedule_search`, `edit_search_schedule_priority` and `edit_search_schedule_window`, and read access to `saved/searches` across apps; Enterprise Security content also needs `edit_correlationsearches`. Each of the three schedule capabilities was needed on 9.4.18 and 10.9.0.3, by a block that leaves its `window` and `priority` out too, because deploy always sends them. Splunk answers a missing one with a `400` such as `Argument "schedule_priority" is not supported by this handler`; deploy SHOULD name the capability beside it. `edit_correlationsearches` is from documentation.

Splunk runs a saved search as the account that created it. When that account is removed, the saved search stays, is still listed as scheduled and is never run again. Use a service account for the token, and move the owner (`POST .../saved/searches/<name>/acl`) before removing one.

A saved search deploy creates is shared as its app shares saved searches. A search in an app that keeps them to itself is not found from another app. Splunk's own Enterprise Security content exports them to every app (`export = system`), and an app of your own needs the same.

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds. `exclusions` is a field of the [shared platform block](index.md#shared-platform-block), so it has no row in the [block tables](#block).

- **Mode:** inline.
- **Target:** SPL, the `search` setting: `query`, then one `| search NOT ((E1) OR (E2))`, before the macros of [splunk-1.0](splunk-1.0.md#search-macros) resolve on the tenant. The compiled text is that of 1.0.
- **The exception.** The stage depends on the tenant, the run's date and `exclusions.toml`, not on the block alone. It is the one exception to the requirement that nothing outside the block changes a value, and it changes `search` only: `trigger`, `actions` and every other setting are sent as written. With no applicable entry, `search` is `query` alone.
- **Operators:** all five. `cidr` takes IPv4 networks; an IPv6 one is `exclusion_operator_unsupported`. A value with `*` or a backtick is too: `search` reads `*` as a wildcard with no escape, and a backtick as a macro call.
- **Case:** `search` compares field values without case, and field names with it. It accepts a network as a value (`ip="192.0.2.0/24"`). Source: Splunk Search Reference 10.0, `search`, and Splunk Search Manual, "Use fields to search".
- **Missing fields:** `NOT field=value` keeps an event that lacks the field, as the same page says.
- **`raw`:** stages of `search`, `where` or `regex` (`| where NOT cidrmatch("2001:db8::/32", src_ip)`).
- **Fields:** a field of the search's result. After `stats`, only its columns are left.
- **Plan and dry run.** The request of each tenant shows its compiled `search`, and its row lists the entries ([applying at deploy](../exclusions.md#applying-at-deploy)).
- **Goldens:** [splunk.yaml](../../fixtures/exclusions/compiled/splunk.yaml).

### Request

One request per write. A create sends `name` and every setting; an update sends the same body without `name`.

| Call | Request |
|------|---------|
| create | `POST /servicesNS/nobody/<app>/saved/searches` |
| update, disable | `POST /servicesNS/nobody/<app>/saved/searches/<name>` |
| delete | `DELETE /servicesNS/nobody/<app>/saved/searches/<name>`, no body |

The body is `application/x-www-form-urlencoded`, and `<name>` is URL-encoded. The [goldens](#examples) are the exact bodies. Unlike 1.0's, an update is not split in two: the whole state in one request turns a switch off beside the members it clears, which Splunk accepts (verified on 9.4.18 and 10.6.2.5).

### Finding the saved search

Splunk keys a saved search by app and name, and REST has no rename. Deploy finds the rule's saved searches on a tenant before it writes:

1. **By UUID.** `GET /servicesNS/-/-/saved/searches?output_mode=json&count=0&search=action.opentide.param.rule_id%3D<uuid>`. The answer is filtered by the client: the entry's `action.opentide.param.rule_id` equals the lower-case uuid exactly, its app is the tenant's `setup.app`, it is not private (`acl.sharing` is not `user`), and its owner is `nobody` or the user the token signs in as, or its name is the one the block deploys. An entry of another app belongs to another tenant or person, and a private one or one of another owner under another name is a person's copy: neither is the rule's. One under the block's own name with the rule's key is the rule's whoever owns it: the token's account may have changed since. A copy made in Splunk Web keeps the key: one owned by the token's user or by `nobody` cannot be told from the rule's own, and is cleaned up like one. A copy to keep needs another owner.
2. **By 1.0's marker**, only when step 1 finds none: the app's saved searches whose description ends with the line `opentide rule <uuid>`, as [splunk-1.0](splunk-1.0.md#deploy) finds them. This adopts what a 1.0 block deployed. The update writes the identity key and a description without the line.
3. **By name**, when no search found is named as the block deploys: `GET /servicesNS/nobody/<app>/saved/searches/<name>`. Splunk's own not-found answer ([splunk-1.0](splunk-1.0.md#deploy)) means the name is free. A saved search of that name that steps 1 and 2 did not find is not the rule's: `splunk_identity_conflict` (error), and nothing is written.

A failed or unreadable answer to any of these is `splunk_rule_lookup_failed` (error): nothing is written, and it is never read as "none".

### Deploy

| Block status strategy | None found | Found under the block's name | Found only under another name |
|-----------------------|------------|------------------------------|-------------------------------|
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | create | update, or `unchanged` when the tenant holds every value | create under the block's name, then [clean up](#a-rename) |
| `DISABLEMENT` | create with `disabled = 1` | update with `disabled = 1` | the same, then clean up |
| `DELETION` | nothing (`skipped`, already gone) | delete | delete |
| `INERT` | nothing | nothing | nothing |

- **A failed write.** A `400` fails the rule on that tenant with Splunk's message. Retries are the connector's standard ones (`429`, `5xx`, no answer). A create that is retried after no answer may meet its own first attempt: a `409` is followed by a new lookup, not a second create.
- **Modifiers** edit the block first. **[Exclusions](#exclusions)** compile after them, into `search`.
- **Macros.** `query` is sent as written; its macro calls are resolved, checked and deployed first, as for 1.0 ([splunk-1.0](splunk-1.0.md#search-macros)).
- **Plan and dry run.** The dry run shows, per tenant, the one request the rule sends, after modifiers, with every owned setting. It calls no tenant, so it shows the create form. `--json` holds it as `payloads.splunk[].api_request`.
- **Verification.** Each write is read back with the [drift read-back](#drift-read-back) and the platform's 30 s window ([deployment](../deployment.md#deploy-verification)).
- **Retiring a deleted rule** (`--prune`): every saved search steps 1 and 2 find is deleted ([deployment](../deployment.md#retiring-deleted-rules)). A saved search that carries a UUID the workspace does not know is never retired for that alone: it may belong to another repository or an open pull request.

#### A rename

A new `name`, or an `enterprise_security` section added or removed, changes the saved-search name. Deploy creates the new one, then deletes each other saved search steps 1 and 2 found (`splunk_renamed_search_deleted`). A cleanup that fails fails the rule with `splunk_renamed_search_not_deleted`; the next deploy finds the old one by its UUID and deletes it, so several saved searches of one rule are a state deploy repairs, not an error.

- A name that an [inflight id record](../deployment-state.md#inflight-id-record) binds is an open change's staging copy: a run that persists state leaves it.
- A pull-request run follows [Pull-request staging](#pull-request-staging).
- Alerts already listed, and anything outside opentide that names the old saved search, are not moved.
- A change of `setup.app` leaves the old app's saved searches: they are outside the tenant opentide now knows, and are removed by hand.

#### Moving between revisions

A block moves from 1.0 to 2.0 by a new `schema` and the 2.0 fields. The first 2.0 deploy adopts the saved search (step 2 above). A block moved back to 1.0 is written by name: 1.0 does not read the identity key, so when the 1.0 name differs, the 2.0 saved search stays and is removed by hand.

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run ([deployment state](../deployment-state.md#pull-request-staging)). The address is the saved-search name, as for 1.0, and [the lookup](#finding-the-saved-search) finds a copy an earlier run made, whatever its name was, with no shard: a rerun, or a second open change, never creates a second one.

**The inflight id record.** A pull or merge request run that created or updated the rule records the saved-search name under `platforms.splunk.<tenant>` of `.opentide/inflight/deployment/<uuid>.json`, and its change under `changes.splunk.<tenant>`, under the rules of [splunk-1.0](splunk-1.0.md#pull-request-staging): always on a tenant only `PREVIEW` reaches; on a tenant that accepts `RELEASE`, only for a name production does not deploy there. The record's format does not change, and does not say which revision wrote it.

On a tenant that accepts `RELEASE`, a pull-request run MUST NOT delete a saved search: a `DELETION` sends nothing, and a rename's cleanup deletes none of the saved searches [the lookup](#finding-the-saved-search) found under other names, all reported as `deployment_state_shard_kept` ([opentidehq/opentide#4587](https://github.com/opentidehq/opentide/issues/4587)). On a tenant only `PREVIEW` reaches, the cleanup deletes only the name the record binding holds for this change and no other open one (one marked `merged` holds nothing back); any other is left with `splunk_renamed_search_kept`, and a binding another open change also holds is not renamed. Both follow [splunk-1.0](splunk-1.0.md#pull-request-staging), including the move of this change's earlier recorded name to the record's `duplicates`.

**Retiring a closed change.** `opentide deploy retire-staging` follows the steps of [splunk-1.0](splunk-1.0.md#pull-request-staging): the read by recorded name, the not-found answer, the shape a `200` must have, the `DELETE`, and the guard for tenants that accept `RELEASE`. Only the ownership check differs, because the closed change's block, and so its revision, is not on the default branch. For a recorded name of either revision, the saved search is proven opentide's when:

- its `action.opentide.param.rule_id` is present and not empty, and equals the record's `object_uuid` exactly; or
- it has none, and the last non-empty line of its `description`, trimmed, equals `opentide rule ` and that uuid.

Any other saved search is left, the binding is removed, and `staging_retired` is logged as left. An identity key that names another rule is never outweighed by a description line.

**Not verified.** No retire of a 2.0 saved search has run against a tenant. The delete call, the identity key's storage and its search have (V13, V15 to V17).

### Query validation

As for 1.0. Offline, the SPL engine checks `query` with its macros expanded, and also `trigger.condition` and each `drilldown_searches[].search`, where a `$token$` stands for a value. `opentide validate query --live` sends `query` to the tenant's parser. `opentide query` runs SPL.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** [The lookup](#finding-the-saved-search), then the settings of the saved search under the block's name. A rule expected absent is `lingering` when the lookup finds any. When a deploy verifies its own delete, a saved search that run left and reported (`deployment_state_shard_kept`, `splunk_renamed_search_kept`) is not counted ([deployment](../deployment.md#deploy-verification) 1.22).
- **Verdict.** Every setting the dry run sends equals the held one. Since every owned setting is sent, there is no table of omitted settings, and no `alert_actions` read.
- **Comparison.** As text, booleans as `1` and `0`, an absent setting as empty. `actions` is a set. Of `action.correlationsearch.metadata`, only the two keys deploy sends are compared, because Enterprise Security adds its own (documented, not seen live). A text setting sent as one of the words Splunk stores as a boolean (`yes`, `True`) equals its `1` or `0`, as in [splunk-1.0](splunk-1.0.md#drift-read-back).
- **Orphans.** The lookup asks for `add_orphan_field=yes`. An entry with `orphan` true is `splunk_search_orphaned`, whatever its settings.
- **Left to the tenant.** Settings opentide never sends, an `advanced` key or a tenant-scope parameter the block no longer writes, and the parameters of an action no longer in `actions`, which stay stored and do nothing.
- **Redaction.** `action.*` is redacted, as for 1.0.
- **Toward the repository.** Each row of the block tables read backwards is the reverse mapping. The derived values have none.

There are no parity fixtures for 2.0 yet, and the platform's `drift` capability is `no`.

### Backtest

The schedule is `schedule.cron` with the window `earliest` to `latest`, and `index_earliest` to `index_latest` where the block has them, both relative to the replayed run, or streaming for `realtime`. The alert model is `trigger`: `comparator` and `threshold` per run, `mode: once` one alert per run and `each_result` one per result, `throttle` per group. The semantics are 1.0's ([backtest](../backtest.md)).

## Relationships

- [splunk-1.0.md](splunk-1.0.md): the first revision, and the parts both share
- [splunk-macros-1.0.md](splunk-macros-1.0.md): the organisation's search macros
- [exclusions.md](../exclusions.md): what `search` leaves out, per tenant, until a date
- [platforms](index.md): shared fields, and which revision a block without `schema` uses
- [versioning.md](../versioning.md#platform-block-revisions): two live revisions of one block
- [configuration.md](../configuration.md): `platforms/splunk.toml`, `[actions.<name>]`
- [modifiers.md](../modifiers.md): `[[modifiers]]`, and `conditions.schema`
- [deployment.md](../deployment.md), [deployment-state.md](../deployment-state.md): strategies, verification, the inflight id record
- [validation.md](../validation.md): SPL query validation
- [RFC 0030](../../rfcs/0030-splunk-2.0-saved-searches.md): the design, its live evidence and its open questions

## Defaults & overrides

| Setting | Default |
|---------|---------|
| Block revision | 1.0 when `schema` is absent |
| Saved-search name, description | the rule's |
| Every other field | Splunk's own default ([Owned settings](#owned-settings)) |
| An action's parameter | the [catalog](#action-catalog)'s default |

## Examples

The smallest block, an unscheduled saved search:

```yaml
configurations:
  splunk:
    schema: platform::splunk::2.0
    enabled: true
    status: STAGING
    query: index=main sourcetype=WinEventLog EventCode=4688
```

| Fixture | Proves |
|---------|--------|
| [splunk-2.0-complete.yaml](../../fixtures/platforms/splunk-2.0-complete.yaml) | Every key, on the tenant `soc-es` |
| [splunk-2.0-minimal.yaml](../../fixtures/platforms/splunk-2.0-minimal.yaml) | The smallest block, on the tenant `core` |
| [tenant.toml](../../fixtures/platforms/splunk-2.0/tenant.toml) | Both tenants and the workspace action |
| [catalog.json](../../fixtures/platforms/splunk-2.0/catalog.json) | The action catalog and the owned settings' defaults |
| [complete.create](../../fixtures/platforms/splunk-2.0/rule-splunk-2.0-complete.create.api.json), [update](../../fixtures/platforms/splunk-2.0/rule-splunk-2.0-complete.update.api.json), [disable](../../fixtures/platforms/splunk-2.0/rule-splunk-2.0-complete.disable.api.json), [delete](../../fixtures/platforms/splunk-2.0/rule-splunk-2.0-complete.delete.api.json) | The requests of the complete block |
| [minimal.create](../../fixtures/platforms/splunk-2.0/rule-splunk-2.0-minimal.create.api.json), [update](../../fixtures/platforms/splunk-2.0/rule-splunk-2.0-minimal.update.api.json) | Every default sent |

`scripts/splunk_saved_search.py` derives the goldens from the fixtures, and `scripts/test_platform_splunk.py` fails in CI when one is stale.

## History

| Version | Date | Notes |
|---------|------|-------|
| 2.0 | 2026-12-23 | Initial spec of `platform::splunk::2.0` ([RFC 0030](../../rfcs/0030-splunk-2.0-saved-searches.md), [specifications#151](https://github.com/opentidehq/specifications/issues/151)), beside 1.0, which stays normative. Finding-based detections are reserved. |
| 2.1 | 2026-12-23 | [Exclusions](#exclusions): inline, one `search NOT (…)` stage after `query`, the one value the block alone does not decide ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). `schema_id` unchanged. |
| 2.2 | 2026-12-23 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4587](https://github.com/opentidehq/opentide/issues/4587)): a pull-request run's rename cleanup deletes nothing on a tenant that accepts `RELEASE`, and on a `PREVIEW`-only tenant only the name the record binding holds for this change alone, as in splunk-1.0 1.10. |
| 2.3 | 2026-12-23 | Erratum, [drift read-back](#drift-read-back) ([opentidehq/opentide#4594](https://github.com/opentidehq/opentide/issues/4594)): a deploy that verifies its own delete does not count a saved search it left on purpose and reported, as in splunk-1.0 1.11. |
| 2.4 | 2026-12-24 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4694](https://github.com/opentidehq/opentide/issues/4694)): on a `PREVIEW`-only tenant a change the record marks merged does not hold a later change's rename back, as in splunk-1.0 1.13. Before, a rule staged by a merged pull request was never staged under a new name. |
| 2.5 | 2026-12-24 | Errata from running 2.0 rules on Splunk 9.4.18 and 10.9.0.3 ([opentidehq/opentide#4540](https://github.com/opentidehq/opentide/issues/4540)). **Changed:** a mail's subject takes effect (`useNSSubject`), and its report texts are parameters; a scheduled block with actions writes `trigger.when`; a per-result throttle has fields; cron names, impossible days and reversed times are refused; `drops by` and `rises by` take a percentage; the rule's own saved search is found whoever owns it. **New:** `schedule.index_earliest` and `index_latest`, `notable._entities`, `risk_message` per risk object and a score of 0 (Splunk's published content schema), [tokens](#tokens), four codes and nine advisories. No release implements 2.0, so `schema_id` is unchanged. |
