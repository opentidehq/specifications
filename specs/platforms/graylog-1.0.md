---
spec: platform-graylog
version: "1.12"
schema_id: platform::graylog::1.0
status: normative
supersedes: null
---

# Graylog (`platform::graylog::1.0`)

## Summary

`configurations.graylog` is one Graylog **event definition** of the Filter & Aggregation type (`aggregation-v1`). It holds a search query in Graylog's search syntax. It may add an aggregation (group-by fields and a condition over series), streams, a schedule, event fields, notifications, and response text. Event definitions are in every Graylog edition, Graylog Open included.

Deploy creates, updates, schedules, unschedules, and deletes the definition through Graylog's REST API on Graylog **6.3, 7.0, 7.1, and 7.2**. The create body and a few optional fields differ between those versions, so deploy reads the server version first and builds every request for it ([Versions](#versions)).

Graylog assigns every definition a 24-hex id at create time. That id is kept in deployment state ([deployment-state.md](../deployment-state.md)), never on the rule. Every update sends the whole definition.

Graylog checks queries with `POST /api/search/validate`, so Graylog is in the `--live` allowlist. Offline, the analysis engine checks the query as Lucene in its Graylog dialect, chosen by the platform as Carbon Black Cloud's is.

Shared fields are defined in [platforms](index.md#shared-platform-block). The design, the research behind it, and why Sigma is not part of it are in [RFC 0017](../../rfcs/0017-graylog-platform.md).

## Requirements

Static validation (`opentide validate`) and registry load:

- `status` MUST be present, as on `elastic`, `sysdig`, and `bitdefender`.
- `query` MUST be a non-blank string (`graylog_query_blank`).
- A block MUST satisfy every [constraint](#constraints), reported with its code.
- Unknown keys MUST fail, at the block root and inside `schedule`, `aggregation`, and every `event_fields` value that is a map.
- Legacy external-id keys (`rule_id`, `rule_id_bundle`, `rule_id::<tenant>`) MUST fail with `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).
- A [list field](#list-fields) MUST accept one string or a list of strings, and MUST treat a string as a one-item list.

Deploy:

- Graylog is state-backed. Deploy MUST follow the [deploy decisions](../deployment-state.md#deploy-decisions) of deployment state and store the event definition id under `platforms.graylog.<tenant>`, lower-case, matching `^[0-9a-f]{24}$`.
- Deploy MUST read the server version (`GET /api/`, the API root, which Graylog answers without a permission) once per tenant per run, before any write, and MUST build every request body for that version ([Versions](#versions)). A body MUST NOT carry a property the version does not define: Graylog 6.3 accepts an unknown property on create and silently drops it.
- Deploy MUST NOT send `id` on create. Graylog echoes a client id and stores nothing.
- Deploy MUST find a definition only by its [opentide marker](#pull-request-staging), and only for a rule with no binding. It MUST NOT find one by title, by title similarity, or by any other tag or text.
- Deploy MUST NOT create a definition unless the returned id can be kept (`deployment_state_ignored`, `deployment_state_unpersisted`).
- Before every create and every update other than a `DISABLEMENT`, deploy MUST send the query to `POST /api/search/validate` and MUST NOT save a definition whose query Graylog reports as `ERROR`. Graylog stores an unparseable query without complaint. A `DISABLEMENT` skips the check: an unscheduled definition never runs its query, and a rule MUST stay disableable after Graylog starts refusing it.
- Every `PUT` MUST carry `?schedule=true` or `?schedule=false`. Without it, Graylog re-enables a disabled definition.
- Every request body MUST carry `_scope: DEFAULT`, and MUST NOT carry `state`, `storage`, `scheduler`, `updated_at`, `matched_at`, or `_entity_source`.
- Every `POST`, `PUT`, and `DELETE` MUST send the `X-Requested-By` header.
- Deploy MUST NOT call `POST /api/events/definitions/{id}/execute`, which creates real events and notifications.
- Deploy MUST NOT write to the rule file.

Query validation:

- `opentide validate query --platform graylog --live` MUST send each query to `POST /api/search/validate` on each tenant ([Query validation](#query-validation)). Without `--live`, `validate query` checks the query offline with the Graylog dialect.

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | A Graylog search query, in the [Graylog dialect](#query-dialect) |
| `priority` | string | optional | [derived](#priority) | `Informational`, `Low`, `Medium`, `High`, or `Critical` |
| `alert` | boolean | optional | `true` | `false` makes fired events plain events, not alerts |
| `tags` | string or list[string] | optional | `[]` | Extra Graylog tags (Graylog 7.2+). Deploy adds the [derived tags](#tags). |
| `streams` | string or list[string] | optional | tenant `streams` | Aliases from the tenant's `stream_ids` table |
| `stream_categories` | string or list[string] | optional | `[]` | Graylog stream categories, as written |
| `schedule` | [GraylogSchedule](#schedule-graylogschedule) | optional | `{every: 5m}` | When the definition runs and the time range it searches |
| `event_limit` | integer | optional | `100` | Filters only: the most events one run creates, 1–1,000 |
| `aggregation` | [GraylogAggregation](#aggregation-graylogaggregation) | optional | null | Turns the filter into an aggregation |
| `event_fields` | map | optional | `{}` | Event field name → a [value](#event-field-values) |
| `event_key` | string or list[string] | optional | `[]` | Event fields that make up the event key |
| `notifications` | string or list[string] | optional | `[]` | Aliases from the tenant's `notification_ids` table |
| `grace_period` | duration | optional | `0s` | No second notification for the same event key within this time |
| `backlog` | integer | optional | `0` | Messages attached to a notification, 0 or more |
| `summary` | string | optional | null | Event summary template (Graylog 7.1+) |
| `remediation` | string | optional | null | Remediation steps shown with the event |

The shared `name` is the definition title. Empty means the opentide rule `name`.

#### List fields

`tags`, `streams`, `stream_categories`, `event_key`, `notifications`, and `aggregation.group_by` take one string or a list of strings. A string is a one-item list. Every item is a non-blank string, and no item repeats. Templates and documentation write the list form.

### `schedule` (GraylogSchedule)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `every` | duration | `5m` | How often the definition runs (`execute_every_ms`). Exclusive with `cron`. |
| `window` | duration | `every` | The time range each run searches (`search_within_ms`) |
| `cron` | string | null | A Quartz cron expression of 6 or 7 fields (`0 */5 * * * ?`). Exclusive with `every`. |
| `timezone` | string | `UTC` | The IANA time zone `cron` runs in |

Durations follow the [Elastic duration grammar](elastic-1.0.md#durations) and are greater than zero. With `cron`, `window` is required.

### `aggregation` (GraylogAggregation)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `group_by` | string or list[string] | optional | Message fields the events are grouped by |
| `condition` | string | yes | A boolean expression over series, in the [condition grammar](#condition-grammar) |

The block never lists series. Deploy derives them from the functions the condition calls, so a series cannot be declared and unused, or used and undeclared.

#### Condition grammar

```text
condition  = or
or         = and *( "OR" and )
and        = not *( "AND" not )
not        = "NOT" not / primary
primary    = "(" condition ")" / comparison
comparison = series op number
series     = function "(" [ field [ "," number ] ] ")"
function   = "avg" / "card" / "count" / "latest" / "max" / "min" / "percentage"
           / "percentile" / "stddev" / "sum" / "sumofsquares" / "variance"
op         = ">=" / ">" / "<=" / "<" / "=="
number     = ["-"] 1*DIGIT ["." 1*DIGIT]
field      = 1*( ALPHA / DIGIT / "_" / "." / "@" / "-" )
```

Operators are upper case. Whitespace between tokens is free. Parentheses and `NOT` nest at most 32 deep: a condition that nests deeper is `graylog_aggregation`, so no checker recurses without bound. Arguments:

- `count` takes no field or one field.
- `percentile` takes a field and a percentile `p`, `0 < p ≤ 100`.
- Every other function takes exactly one field.

These are Graylog's 12 aggregation functions, the same on every supported version.

**Compilation.** Each distinct call becomes one series, in the order of first appearance:

- id `<function>-<field>` (`count-` for `count()`, `percentile-bytes-95` for `percentile(bytes, 95)`);
- `type` the function;
- `field` when the call has one;
- `percentile` for `percentile`.

The expression becomes Graylog's condition tree:

| Grammar | Node |
|---------|------|
| `a OR b` | `{"expr": "\|\|", "left": a, "right": b}`, left-associative |
| `a AND b` | `{"expr": "&&", "left": a, "right": b}`, left-associative |
| `NOT a` | `{"expr": "!", "left": a}` |
| `( a )` | `a` (parentheses only group) |
| `s op n` | `{"expr": op, "left": {"expr": "number-ref", "ref": <series id>}, "right": {"expr": "number", "value": n}}` |

`n` is sent as a JSON number, an integer when it has no fraction. Graylog returns a `count` series without a field as `"field": null`; it stores the request otherwise as sent (checked on 6.3.5 and 7.2.2 with the request goldens).

### Event field values

| Written | Meaning | Graylog provider |
|---------|---------|------------------|
| a bare field name (matches `[A-Za-z0-9_.@-]+`) | copy that field of the message that fired the event | `{"type": "template-v1", "template": "${source.<field>}", "require_values": false}` |
| a string containing `${` | a Graylog template, sent as written | `{"type": "template-v1", "template": <string>, "require_values": false}` |
| `{template: <string>}` | a template or constant text, sent as written | as above |
| `{lookup: {table: <name>, key_field: <field>}}` | a lookup-table value keyed by a message field | `{"type": "lookup-v1", "table_name": <name>, "key_field": <field>}` |

Each event field is sent as `{"data_type": "string", "providers": [<provider>]}`. In Graylog's template syntax, `${source.X}` reads field X of the message that fired the event. There, `source` names the message, not the message's `source` field. A string that is neither a field name nor contains `${` is `graylog_event_field`. Constant text is written `{template: "…"}`.

### Constraints

Static validation MUST reject a block that breaks any of these, and report the code:

| Code | Constraint |
|------|------------|
| `graylog_query_blank` | `query` is a non-blank string. |
| `graylog_list_shape` | Each [list field](#list-fields) is a string or a list of non-blank strings, with no item repeated. |
| `graylog_schedule` | Exactly one of `schedule.every` and `schedule.cron`, unless both are omitted. Every duration follows the grammar and is greater than zero. `cron` has 6 or 7 fields and parses as a Quartz expression. `timezone` is an IANA zone name. `window` is set when `cron` is. |
| `graylog_event_limit` | `event_limit` is an integer from 1 to 1,000, and is not set together with `aggregation`. |
| `graylog_aggregation` | `aggregation.condition` parses under the [condition grammar](#condition-grammar), nests at most 32 deep, and every call has the arguments its function takes. |
| `graylog_event_field` | Each `event_fields` name matches `[A-Za-z0-9_.@-]+`, and each value is one of the [value forms](#event-field-values). |
| `graylog_event_key` | Each `event_key` item is an `event_fields` name. |
| `graylog_priority` | `priority` is `Informational`, `Low`, `Medium`, `High`, or `Critical`. |
| `graylog_field_name` | Each `aggregation.group_by` item matches `[A-Za-z0-9_.@-]+`. A field in the condition that does not is `graylog_aggregation`: the grammar's `field` rule. |

The query itself is checked by the analysis engine ([Query dialect](#query-dialect)), with its own codes.

Every implementation reports each code at the same `field_path`, so opentide and the editor name the same finding. Paths are under `configurations.graylog`:

| Code | `field_path` |
|------|--------------|
| `graylog_query_blank` | `query` |
| `graylog_list_shape` | the list field (`streams`, `aggregation.group_by`, …) |
| `graylog_schedule` | `schedule`, or the offending `schedule.<key>` |
| `graylog_event_limit` | `event_limit` |
| `graylog_aggregation` | `aggregation.condition`, or `aggregation` when it has no `condition` |
| `graylog_event_field` | `event_fields.<name>` |
| `graylog_event_key` | `event_key` |
| `graylog_priority` | `priority` |
| `graylog_field_name` | `aggregation.group_by` |
| advisories | `schedule` for `graylog_overlapping_window`; the block for `graylog_all_streams` and `graylog_title_duplicate` |
| [query diagnostics](#query-diagnostics) | `query`, with the range of the offending text |

### Advisories

Advisories are [warnings](../validation.md#platform-advisories): validation reports them under their code and never rejects the rule.

| Code | When | Why |
|------|------|-----|
| `graylog_overlapping_window` | `window` is longer than `every` on a filter (no `aggregation`). | Each message alerts once per overlapping run. |
| `graylog_all_streams` | The block and the tenant set no `streams` and no `stream_categories`. | The definition searches every stream the token's user can read. |
| `graylog_title_duplicate` | Workspace check: two enabled `graylog` blocks resolve to one title. | Graylog allows it, and its alert list cannot tell the two apart. |

### Query dialect

The query is Graylog's search syntax. Graylog passes it to OpenSearch or Elasticsearch `query_string` unchanged, with `allow_leading_wildcard` set from the server's `allow_leading_wildcard_searches` (default `false`). The default operator is OR, and an unqualified term searches every field. Field names match `[A-Za-z0-9_.@-]+`, and `_exists_:<field>` tests a field's presence. Regex bodies follow Lucene's regex syntax: anchored, with alternation `(a|b)`, numeric intervals `<16-31>`, `\d`, `\w`, and `\s`.

The analysis engine checks the query as Lucene (`LanguageId` `lucene`) in a Graylog dialect, chosen by the platform as Carbon Black Cloud's dialect is.

#### Query diagnostics

The engine's Lucene codes apply unchanged. For example, `lucene_parse_error` (error) for a query that does not parse, and `lucene_lowercase_operator` (warning) for `and`, `or`, or `not` written in lower case, which Graylog searches as words. The Graylog dialect adds:

| Code | Severity | When | Why |
|------|----------|------|-----|
| `graylog_leading_wildcard` | error | A term starts with `*` or `?`, and a targeted tenant does not set `allow_leading_wildcard`. Offline, with no tenant, it is an error. | Graylog refuses the query ("'*' or '?' not allowed as first character"). A regex with a leading `.*` is the portable form. |
| `graylog_regex_unsupported` | error | A regex has a `(?…)` group (an inline flag such as `(?i)`, a non-capturing `(?:…)` or named group, lookahead or lookbehind), `\b`, `\B`, or a backreference. | Lucene's regex engine has none of them. Graylog refuses `\b` and `\B`, and matches nothing for the others without saying so. |
| `graylog_regex_operator` | warning | A regex holds an unescaped `#`, `&`, `@`, `<`, `>`, or `~`, other than a numeric interval `<n-m>`. | Lucene reads them as regex operators, and Graylog's validator still says OK. |
| `graylog_regex_quote` | warning | A regex holds a pair of unescaped `"`. | Lucene reads the quoted part as a literal string and drops the quote characters. An unpaired `"` does not parse: that is `lucene_regexp` (error). |
| `graylog_open_range` | error | A range has `*` as a bound (`[1 TO *]`, `{* TO 5}`). | Graylog's validator refuses it, so deploy cannot save the definition. Write `field:>=1` or `field:<5`. |
| `graylog_double_backslash` | warning | The query holds four backslashes in a row. | `\\` is one literal backslash in a Graylog query, so `\\\\` matches two. |
| `graylog_analyzed_field` | warning | A regex, wildcard, or range applies to `message` or `full_message`. | Those fields are tokenised: a regex or wildcard matches single tokens, never the whole value. |

**Case.** `message` and `full_message` are analysed (tokenised and lower-cased), and `source` is a lower-cased keyword. Every other string field is an exact, case-sensitive keyword, and the search syntax has no case-insensitive flag. The documented pattern for case-insensitive rules has two parts:

- a tenant pipeline, which opentide does not manage, writes lower-cased copies of the fields rules match on;
- rules match those copies with lower-case regex and alternation.

```text
rule "lowercase CommandLine"
when
  has_field("CommandLine")
then
  set_field("command_line_lc", lowercase(to_string($message.CommandLine)));
end
```

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline.
- **Target:** Graylog search syntax, around `query`: `(<query>) AND NOT ((E1) OR (E2))`.
- **Operators:** `is`, `contains`, `starts_with`, `ends_with`. A string field is a keyword compared with case and the syntax has no flag ([Query dialect](#query-dialect)), so a value compiles to a regular expression with both cases of each letter (`source:/[sS][vV][cC]_.*/`). Refused with `exclusion_operator_unsupported`: `cidr`; the analysed fields `message` and `full_message`; an expression longer than 1,000 characters, the default limit of the search back end ([regexp query](https://www.elastic.co/docs/reference/query-languages/query-dsl/query-dsl-regexp-query)); a letter whose other case is not one letter.
- **`cidr`:** Graylog reads a network (`source_ip:"10.20.0.0/24"`) only on a field that a custom mapping of the index set types as `ip`. On the default mapping an address is a keyword: the same term matches no message, with no error, so an exclusion written that way would exclude nothing. The block does not say how a field is mapped, so opentide refuses the operator. Measured on 6.3.5, 7.0.16, 7.1.13 and 7.2.2.
- **Ranges of addresses:** on the default mapping a range compares text. `source_ip:[10.20.0.0 TO 10.20.0.255]` matches `10.20.0.200` and not `10.20.0.5`. Write a regular expression, or, on a field mapped as `ip`, the network. Measured on the same versions.
- **Missing fields:** a message without the field does not match the term, so `NOT` keeps it.
- **`raw`:** an expression that is removed (`source_ip:/10\.20\.0\.[0-9]+/`).
- **Goldens:** [graylog.yaml](../../fixtures/exclusions/compiled/graylog.yaml).

### Versions

Deploy reads `version` from `GET /api/` (for example `6.3.5+eaa4b5d`) and compares `major.minor.patch`. The API root answers `{"cluster_id", "node_id", "version", "tagline"}` and needs no permission; `GET /api/system`, which also carries `version`, needs `system:read` and MUST NOT be used for it ([opentide#4044](https://github.com/opentidehq/opentide/pull/4044)):

| Server version | Create body | `event_summary_template` | `tags`, `tactics_techniques` | Priority `Informational` |
|----------------|-------------|--------------------------|------------------------------|--------------------------|
| below 6.3 | — the tenant fails with `graylog_version_unsupported` | | | |
| 6.3.x | the definition, with `share_request` beside its fields | not sent | not sent; [ATT&CK fallback](#attck) | sent as 1 |
| 7.0.x | `{"entity": <definition>, "share_request": null}` | not sent | not sent; ATT&CK fallback | sent as 1 |
| 7.1.x | as 7.0 | sent | not sent; ATT&CK fallback | sent as 0 |
| 7.2.x and later | as 7.0 | sent | sent | sent as 0 |

`PUT` takes the bare definition, with its `id`, on every version. Deploy never sends the event-field option `exclude_empty_fields` (7.2+ only, and refused before 7.2).

A field the version cannot take is left out, with `graylog_field_unsupported_version` (warning) when the block set it: `summary` before 7.1, block `tags` before 7.2. `Informational` sent as 1 is `graylog_priority_collapsed` (warning).

A server below 6.3.12, 7.0.16, or 7.1.12 is affected by the access-token revocation flaw [GHSA-j769-9gv9-65gr](https://github.com/Graylog2/graylog2-server/security/advisories/GHSA-j769-9gv9-65gr). Deploy reports `graylog_version_vulnerable` (warning) once per tenant per run.

### Title and description

| Graylog field | Derivation |
|---------------|------------|
| `title` | The shared `name`, else the opentide rule `name` |
| `description` | The opentide `description`, whitespace runs collapsed to one space, trimmed. Before 7.2, when the rule has ATT&CK ids, `\n\nATT&CK: ` and the ids joined by `, ` follow ([ATT&CK](#attck)). Before 7.2, `\n\nopentide: ` and the rule's lowercase `metadata.uuid` always follow last, the [marker](#pull-request-staging) of a version that has no tags. |

### Priority

`priority` is the block `priority`, else `response.alert_severity`:

| Severity | `priority` |
|----------|------------|
| `Critical` | 4 |
| `High` | 3 |
| `Medium` | 2 |
| `Low` | 1 |
| `Informational` | 0 (1 before 7.1) |
| missing | 2 |

### Tags

On Graylog 7.2 and later, deploy sends the union, in this order and without duplicates:

1. the marker `opentide.<metadata.uuid>`;
2. the block `tags`;
3. `opentide`;
4. the tenant `tags`.

Each tag is lower-cased. Any character outside `[a-z0-9_.-]` is replaced by `-`, and the tag is cut at 128 characters. A tag that is empty after that is dropped. At most 64 tags are sent, in that order. The marker is first so that the cut at 64 can never drop it. The `opentide.<uuid>` tag is the [marker](#pull-request-staging) deploy finds a rule's definition by when the rule has no binding, and it is for analysts and audits.

### ATT&CK

The ids are:

1. the rule's ATT&CK techniques: its `techniques` plus those inherited through `detection_model`, Enterprise only, sorted by id (the set [elastic-1.0](elastic-1.0.md#attck) uses);
2. then the tactic id of each technique's stages, in the order of the [Elastic tactic table](elastic-1.0.md#attck), without duplicates.

At most 64 are sent. On 7.2 and later they are `tactics_techniques`. Before 7.2, Graylog has no such field. The same list instead goes into the description line, and into an event field `attack_techniques`, a `template-v1` provider whose template is the ids joined by `,`, so every fired event carries them. A block that defines its own `attack_techniques` event field keeps it, and deploy adds none.

### Tenant setup

```toml
[platform]
enabled = true
name = "Graylog"
description = "Graylog event definitions (Filter & Aggregation)."

[[tenants]]
name = "graylog-prod"
description = "Production Graylog"
strategies = ["RELEASE"]
[tenants.setup]
ssl = true
url = "https://graylog.example.com"
token = "$GRAYLOG_TOKEN"
allow_leading_wildcard = false
streams = ["sysmon"]
tags = ["managed-by-opentide"]

[tenants.setup.stream_ids]
sysmon = "65f0c0ffee0123456789abcd"

[tenants.setup.notification_ids]
soc-slack = "65f0c0ffee0123456789abcf"
```

| `tenants.setup` field | Type | Required | Default | Meaning |
|-----------------------|------|----------|---------|---------|
| `url` | string | yes | — | The Graylog web interface's base URL. Calls go to `<url>/api/...`. |
| `token` | string | yes | — | A Graylog access token. MUST be a `$ENV` reference. Sent as HTTP Basic, the token as user name and `token` as password. |
| `allow_leading_wildcard` | bool | no | `false` | Mirrors the server's `allow_leading_wildcard_searches` |
| `streams` | string or list[string] | no | `[]` | Default stream aliases for blocks that set no `streams` |
| `stream_ids` | table | no | `{}` | Alias → stream id, 24 hex |
| `notification_ids` | table | no | `{}` | Alias → notification id, 24 hex |
| `tags` | string or list[string] | no | `[]` | Tags added to every definition on this tenant (7.2+) |
| `ssl` | bool | yes | — | Shared tenant setup (TLS verification) |

A tenant with an unknown setup key, a literal `token`, or an id that is not 24 hex fails configuration load. The token's user needs `eventdefinitions:create`, `eventdefinitions:read`, `eventdefinitions:edit`, and `eventdefinitions:delete`, and `streams:read` on every stream a definition names. `eventdefinitions:read` MUST be held on every definition, not only on those the user made or was given. Nothing else is needed: neither the version read nor the pre-write reads below ask for `system:read`, and a token without it deploys. `eventnotifications:read` is optional: with it deploy refuses a notification id Graylog does not hold, and without it deploy warns `graylog_notification_unchecked` for each rule that names a notification and goes on.

**Tenant check.** `opentide doctor --live` reads an event definition that no tenant has, `GET /api/events/definitions/000000000000000000000000`, and passes only on Graylog's own `404` (`Event definition <000000000000000000000000> doesn't exist`), which shows a token that reads every definition ([the permission read](#pull-request-staging)). `401` (a wrong token) and `403` (a token that may not read every definition) fail the check (`authentication_failed`); any other answer, a `2xx` or another `404` included, is `tenant_refused`. It does not use the API root: Graylog does not authenticate a request to it, so the root answers a wrong token as well. It does not use the definitions listing: that answers `200` to a token that may read none. A token used only for queries or backtests fails the check too. Deploy lists the paginated definitions only for the [lookup of a rule with no binding](#pull-request-staging).

### Deploy

Every request goes to `<url>/api/...` with `Accept: application/json`, `X-Requested-By: opentide`, and HTTP Basic `<token>:token`. Bodies are JSON (`Content-Type: application/json`).

**The definition.** A request body holds, for the detected version:

| Property | Value |
|----------|-------|
| `_scope` | `"DEFAULT"` |
| `title`, `description`, `priority` | [Title and description](#title-and-description), [Priority](#priority) |
| `alert` | `alert` |
| `remediation_steps` | `remediation`, only when set |
| `event_summary_template` | `summary`, only when set, 7.1+ |
| `tags`, `tactics_techniques` | [Tags](#tags), [ATT&CK](#attck), 7.2+ |
| `config.type` | `"aggregation-v1"` |
| `config.query` | `query`, verbatim |
| `config.query_parameters`, `config.filters` | `[]` |
| `config.streams` | the stream ids the block's (else the tenant's) `streams` aliases resolve to, in that order |
| `config.stream_categories` | `stream_categories` |
| `config.group_by`, `config.series`, `config.conditions` | from `aggregation` ([Compilation](#condition-grammar)); for a filter `[]`, `[]`, and `{"expression": null}` |
| `config.search_within_ms`, `config.execute_every_ms` | `schedule.window` and `schedule.every` in milliseconds |
| `config.use_cron_scheduling` | `true` with `cron`, else `false` |
| `config.cron_expression`, `config.cron_timezone` | `schedule.cron` and `schedule.timezone`, only with `cron`. With `cron`, `execute_every_ms` is sent equal to `search_within_ms`. |
| `config.event_limit` | `event_limit`, filters only |
| `field_spec` | `event_fields` by the [value forms](#event-field-values), plus `attack_techniques` before 7.2 |
| `key_spec` | `event_key` |
| `notification_settings` | `{"grace_period_ms": <grace_period in ms>, "backlog_size": <backlog>}` |
| `notifications` | `[{"notification_id": <id>}]` for each `notifications` alias |

**Before every create and every update but a `DISABLEMENT`**, deploy sends the query:

```http
POST /api/search/validate
{"query": <query>, "streams": [<ids>], "stream_categories": [...], "timerange": {"type": "relative", "range": <window in seconds>}}
```

- `status: ERROR` fails the rule with `graylog_query_invalid` and Graylog's explanations, and nothing is saved. The validator refuses some queries OpenSearch would run: an open range (`graylog_open_range` offline), and `*` or `*:*`. For every message in the streams, write `_exists_:source`.
- Explanations of type `UNKNOWN_FIELD` are `graylog_unknown_field` (warning). `INVALID_VALUE_TYPE` explanations are `graylog_value_type` (warning). Every other `WARNING` or `INFO` explanation is `graylog_query_warning` (warning).

**Before every create and every update but a `DISABLEMENT`**, deploy also reads each distinct notification id of the definition, `GET /api/events/notifications/<id>` ([opentide#4048](https://github.com/opentidehq/opentide/pull/4048)). Graylog's create and update validate the body but never check that a notification exists, so this read is the only check:

- Graylog's own `404` whose message is `Notification <id> doesn't exist` fails the rule with `graylog_definition_invalid`, naming `notifications`, and nothing is written.
- Any other answer lets the deploy go on, and Graylog decides: `200`, a `403` (the read needs `eventnotifications:read`, which the [least-privilege set](#tenant-setup) does not hold), a `404` that is not that message (a route or a proxy), a `5xx`. The check is optional, so that a token without `eventnotifications:read` still deploys, but it is never skipped silently: when a notification cannot be read (any answer but `2xx` and Graylog's own `404`), deploy warns `graylog_notification_unchecked`, which names each such id and the HTTP status, names `eventnotifications:read` for a `403`, and says that Graylog will not check the id either (an unknown notification id is accepted by Graylog). The warning is raised once for each rule that names such a notification, so a run of many rules with a token without the permission warns once per rule. The rule is deployed, and a notification that is missing still fails it.
- A `DISABLEMENT` reads no notification: a rule stays disableable after its notification was deleted.

**Before every update and every `DISABLEMENT`** (both are a `PUT`), deploy reads the definition, `GET /api/events/definitions/{id}`, and checks its `_scope` ([opentide#4051](https://github.com/opentidehq/opentide/pull/4051)):

- A `_scope` other than `DEFAULT` is refused with `graylog_definition_immutable`, and nothing is sent. A definition with no `_scope` is the default's. Graylog 6.3 would accept the update, and 7.x refuses it, so the read keeps the two the same.
- Graylog's own `404` `Event definition <id> doesn't exist` is a definition Graylog no longer holds: deploy looks it up by its marker, then adopts the one found or creates it again, as for a `PUT` that answers 404 (`graylog_definition_recreated`; under `DISABLEMENT`, nothing is created, as below). Any other failed read fails the rule, with nothing written.

| Block status strategy | Binding in deployment state | Graylog calls |
|-----------------------|-----------------------------|---------------|
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | The [lookup by marker](#pull-request-staging): none found, `POST /api/events/definitions?schedule=true` with the create body for the version, and the returned `id` is recorded at once; one found, the definition is adopted and handled as the row below. |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | `GET /api/events/definitions/{id}` (the scope read), then `PUT /api/events/definitions/{id}?schedule=true` with the whole definition and its `id` |
| `DISABLEMENT` | present | `GET /api/events/definitions/{id}` (the scope read), then `PUT /api/events/definitions/{id}?schedule=false`, as above |
| `DELETION` | present | `GET /api/events/definitions/{id}` first: Graylog answers 204 to the `DELETE` of an id it does not have, so only the read tells a definition gone from one deleted. Held (2xx): `DELETE /api/events/definitions/{id}`, and any 2xx removes the binding. A `404` whose JSON `message` is `Event definition <id> doesn't exist` (compared without regard to case): no `DELETE`, the binding is removed, and the rule is `skipped`, already gone ([deployment](../deployment.md)). Any other failed read (another `404`, such as a route's that quotes the id; those words under another status; a `403`; a `5xx`) fails the rule, sends no `DELETE`, and keeps the binding. |
| `DISABLEMENT`, `DELETION` | none | The [lookup by marker](#pull-request-staging): one found, handled as the rows above, the id recorded; none found, `external_id_missing` (warning) and no write |

Deploy never reads `state` from a create response: it may say `DISABLED` while the definition is scheduled.

| Situation | Behaviour |
|-----------|-----------|
| A `PUT` answers 404 | Look the definition up by its [marker](#pull-request-staging), in every run. Create it again when none is found, or adopt the one found, and replace the binding, with `graylog_definition_recreated` (warning). Under `DISABLEMENT`, create nothing, remove the binding, and warn `graylog_definition_missing`. |
| A `_scope` other than `DEFAULT` on the read before an update or a `DISABLEMENT` | `graylog_definition_immutable`, before anything is sent |
| "Immutable entity cannot be modified", "Entity scope cannot be modified." (Graylog 7.x answers it as HTTP 500) or "Non-deletable entity cannot be deleted" | `graylog_definition_immutable`. Deploy never changes a scope. |
| A `DELETE` refused because another definition depends on this one | `graylog_definition_in_use`, naming the dependants |
| 400 with `{"errors": {<field>: [<message>]}}` | `graylog_definition_invalid`, with the messages |
| `Notification <id> doesn't exist` on the read before a create or an update | `graylog_definition_invalid`, naming `notifications`: nothing is saved |
| A notification read before a create or an update answers `403`, a `404` that is not that message, or a `5xx` | `graylog_notification_unchecked` (warning), naming the id and the status: the deploy goes on, and Graylog does not check the id |
| 401 | `graylog_tenant_unauthorized`: the tenant stops |
| 403 | `graylog_forbidden`: the rule fails, most often for want of `streams:read` |
| The lookup by marker finds exactly one definition | `graylog_rule_adopted` (log record at WARNING). No `deployment_warning` is raised. |
| The lookup finds several | `graylog_rule_duplicated` (error): the rule fails, every id is named, nothing is written |
| The lookup fails | `graylog_rule_lookup_failed` (error): the rule fails, nothing is written, and no create follows |
| A stream or notification alias the tenant does not define | `graylog_alias_unknown`, before any call for that rule |
| A create gets no answer (timeout, connection reset) | `graylog_create_unconfirmed`. Not retried in the run: titles are not unique, so a retry may create a second definition. The failure names the title and the marker, and says that a rerun adopts the definition if Graylog kept it ([Pull-request staging](#pull-request-staging)). |
| `GET /api/` reports a version below 6.3, or no version | `graylog_version_unsupported`: the tenant stops |
| Any request other than a create gets no answer | `graylog_tenant_unreachable`: the tenant stops |
| A create answers 2xx without an `id` | `graylog_create_unconfirmed`, as above |
| Any other non-2xx answer | `graylog_request_failed`, with the status and Graylog's message: the rule fails |

### Pull-request staging

A rule with no binding for the tenant is looked up on the tenant by its **marker** before anything is written, in every run: local, production, and pull or merge request ([deployment-state.md](../deployment-state.md#deploy-decisions)). The lookup is made only when there is no binding in the deployment shard, or, in a run that cannot persist state, in the inflight id record. A pull or merge request run therefore never creates a second copy of a definition it created earlier.

**The marker.** The rule's lowercase canonical `metadata.uuid`, in the field the version has:

| Server version | Field | Value | Request body |
|----------------|-------|-------|--------------|
| 7.2.x and later | the tag | `opentide.<metadata.uuid>`, the [tag deploy already sends](#tags), first in the list | unchanged |
| 6.3.x, 7.0.x, 7.1.x | the last paragraph of `description` | `opentide: <metadata.uuid>` after `\n\n` | the create bodies of these versions change, and every later update of a definition on them sends it |

Graylog before 7.2 has no tags (Graylog drops them, V2 of [RFC 0017](../../rfcs/0017-graylog-platform.md)), so the description is the only field a version below 7.2 holds that deploy controls. The request goldens of those versions (6.3, 7.0, 7.1) carry the line, and the goldens of 7.2 do not change. A definition that a version below 7.2 holds without the line (created before this version of the spec) is found only through its binding. An update of it adds the line.

**Either marker on 7.2 and later.** A definition written on 6.3 to 7.1 holds the description line, and it keeps that line when Graylog is upgraded to 7.2. Deploy on 7.2 and later therefore accepts either marker for a rule: the tag `opentide.<uuid>`, or the last paragraph of the description, `opentide: <uuid>`. An update on 7.2 and later sends the tag, and leaves the description as the opentide `description` field says (the line is not written again), so the first update of an upgraded definition gives it the tag. One definition that holds both is one candidate. When the tag is on one definition and the description line is on another, they are two candidates, and the lookup is `graylog_rule_duplicated`: neither is preferred.

**The listing.**

| Item | Value |
|------|-------|
| Method and path | `GET /api/events/definitions/paginated` |
| Filter | none, on every version. `query=tags:opentide` (V18 of [RFC 0017](../../rfcs/0017-graylog-platform.md)) would hide a definition that holds only the description marker, which is every definition written before an upgrade to 7.2. The listing is one cached read per run, so the filter would save pages, not requests, and the unfiltered listing is the simplest rule that cannot miss a candidate |
| Answer | the page's definitions are the list `elements`, and the tenant's number of definitions is `pagination.total`. The `total` at the top of the answer MUST NOT be read: Graylog 6.3.5 answers `0` there whatever the tenant holds (7.2.2 repeats `pagination.total`). `event_definitions` is the list of another call, `GET /api/events/definitions` |
| Paging | `page` from 1, `per_page=100`. Deploy stops on Graylog's own paging metadata: when the distinct definitions read so far (by `id`) reach the largest `pagination.total` a page gave; an entry without an `id` counts as read and is never a candidate. A definition created or deleted between two pages moves the others across pages, so a definition read twice, or a total that fell, does not stand in for one never read. A short page is not the end: a page that leaves the count read below that total while holding fewer than `per_page` definitions, or none, is a shortfall, `graylog_rule_lookup_failed` |
| Cap | 50 pages (5,000 definitions). When the 50th page is read and the count read is still below that total, the lookup is `graylog_rule_lookup_failed`: deploy never reads a partial list as a complete one, or as "none found" |
| Requests per tenant | one permission read (below), then one listing per run: made lazily, on the first rule that needs a lookup on that tenant, and cached for the run (every marker on the tenant is read from it). That is the number of pages of the whole tenant: one for a tenant of up to 100 definitions. A run in which every rule has a binding makes none |
| Match | made by the client, exact, and with the case deploy writes (the lowercase uuid; no case folding). 7.2 and later: a whole entry of the definition's `tags` equals `opentide.<uuid>` after trimming, or the last non-empty paragraph of its `description`, trimmed, equals `opentide: <uuid>`. Before 7.2: the description line only. A title, a tag that merely contains the marker, a line that is not the last, or a marker that differs in any character, the case of the uuid included, is not a match ([deployment-state.md](../deployment-state.md#adoption)) |
| Exclusion | a candidate whose id is already bound to another rule uuid in a deployment shard or an inflight record, on this platform and tenant, or listed in any record's `displaced` or `duplicates`, is not a candidate |

**The permission read.** The listing answers `200` and leaves out, of `elements` and of `pagination.total` alike, every definition the token's user may not read, so a marked definition could be missing from it without a sign. Before the listing, deploy MUST read `GET /api/events/definitions/000000000000000000000000`, an id no definition has. Graylog checks the permission before it looks the id up, so only its own `404` (`Event definition <000000000000000000000000> doesn't exist`) shows that the user holds `eventdefinitions:read` on every definition. Any other answer, a `403`, another `404`, or a `2xx`, is `graylog_rule_lookup_failed`: nothing is listed and nothing is written. A `401` stops the tenant (`graylog_tenant_unauthorized`).

| Token's user | Listing | `pagination.total` | The permission read |
|---|---|---|---|
| reads no definition, whether or not it may create | `200`, empty | `0` | `403` |
| reads only some | `200`, those | their number | `403` |
| reads all | `200`, all | the tenant's number | `404`, Graylog's own |

A page is read with the same retries as every other read. A definition created or deleted during the run is not in the cached listing.

**Outcomes**, per rule and tenant:

| Lookup | Result | Code | Level |
|--------|--------|------|-------|
| none found | create as above, record the id | none | none |
| exactly one | adopt: the definition's `id` is the binding, recorded as a create's. The scope read follows, then the update, disable, or delete the strategy asks ([Deploy](#deploy)); a `_scope` other than `DEFAULT` is `graylog_definition_immutable` | `graylog_rule_adopted` (platform, tenant, id, rule uuid) | log record at WARNING: it does not raise `DEPLOYMENT_WARNING_RAISED` and does not change the exit code |
| several (on 7.2 and later, the tag and the description marker count together) | the rule fails, every id is named, nothing is written | `graylog_rule_duplicated` | error |
| the lookup fails: a permission read that does not answer Graylog's own `404`, a non-2xx answer to the listing after the retries (a `401` stops the tenant instead, `graylog_tenant_unauthorized`), an answer that is not a page of definitions (no `elements` list, or no number in `pagination.total`), fewer distinct definitions read than the largest `pagination.total` when a page comes back short or empty, or the 50-page cap reached with more to read | the rule fails, nothing is written, and the deploy never falls through to a create | `graylog_rule_lookup_failed` | error |
| none found, `DISABLEMENT` or `DELETION` | no write | `external_id_missing` | warning |

Dry run never calls Graylog. The plan shows `create or adopt` for a rule with no binding (`--json` action `adopt`), and the deploy outcome resolves it to `created` or `adopted`.

**An unconfirmed create.** `graylog_create_unconfirmed` is kept as it is: the failed rule is not retried in the run, and the cached listing cannot settle it, since it was read before the create and a second read could not tell a definition that Graylog is still writing from one it never kept. The listing settles it on the next run: the rerun finds the definition by its marker and adopts it, or finds none and creates. The failure says so and no longer asks the operator to delete the definition or record its id by hand.

**The inflight id record.** A pull or merge request run records the id it created or adopted in `.opentide/inflight/deployment/<uuid>.json` under `platforms.graylog.<tenant>`, the 24-hex string of the deployment shard, with the change that holds it in `changes` ([deployment-state.md](../deployment-state.md#deploy-decisions)). `opentide deploy retire-staging` removes the closed change (closed unmerged, or merged into a non-default base) from every list that names it ([deployment-state.md](../deployment-state.md#deploy-decisions)); it never writes a shard. A binding whose list is then empty (no open or merged change holds it) is deleted on the tenant after the ownership check and the release guard below, and then removed. The ownership check comes first: no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and the definition, read with `GET /api/events/definitions/{id}`, carries this rule's marker (the `opentide.<uuid>` tag on 7.2 and later, or the last description paragraph `opentide: <uuid>`); a definition the read does not find counts as deleted. Then, on a 2xx read that passes the check, `DELETE /api/events/definitions/{id}`. The release guard: on a tenant that accepts `RELEASE`, retire never deletes a rule that the fetched default-branch tip holds and that targets this platform and tenant (read from the tip, never the pull request's merge ref), because production owns it. A rule beside another id the shard binds is not protected ([deployment state](../deployment-state.md#the-release-tenant-guard), [opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)). A binding that fails the ownership check or the release guard is removed from this record, the rule is left on the tenant, and `staging_retired` is logged as left; this is not `staging_retire_failed`, which is only for a delete the vendor refused or an answer that cannot be read. Unmerged content left on a tenant that accepts both strategies is overwritten at that rule's next production deploy, as on any such tenant today. A binding that still lists a merged change is kept. The scheduled run is a sweep over every record: it also retires a PREVIEW-only tenant's binding that no open or merged change holds or whose rule the tip no longer targets at that platform or tenant, and it covers a stacked pull request merged into another base, which the GitHub `closed` trigger does not fire for. A `404` with Graylog's `Event definition <id> doesn't exist` message counts as done and sends no `DELETE`. Any other failed read keeps the record entry (`staging_retire_failed`). `staging_cleanup` also deletes the definitions of the record's `displaced` and `duplicates` entries for this tenant, whatever any change's state, by the same read, ownership check, and delete; for a `displaced` entry the shard proved ownership, so the marker requirement is skipped. The release guard applies to the rule a `changes` list holds, not to `displaced` or `duplicates` entries, which production no longer deploys.

**A definition that is not found, in every run.** A binding whose definition answers Graylog's own `404` `Event definition <id> doesn't exist` is treated as no binding, in a pull or merge request run and in every other: the rule is looked up by its marker, then adopted (the stale id replaced) or created, as `graylog_definition_recreated` says. In a run that persists state, the shard's id is replaced.

**Verified on 6.3.5 and 7.2.2** ([opentide#4447](https://github.com/opentidehq/opentide/pull/4447)): the answer's members as the listing table reads them, that each definition is listed with its `description` and, on 7.2.2, its `tags`, that a description's last paragraph is kept as sent on 6.3.5, and that a deploy whose state was lost adopts its rules, each by its own version's marker (the description line on 6.3.5, the tag on 7.2.2). Recorded on the same two versions ([opentide#4494](https://github.com/opentidehq/opentide/pull/4494)), and seen on 6.3.0, 7.0.16, 7.1.13, and 7.2.3: what the three tokens of the permission read's table are answered.

**Verified on 6.3.5, 7.0.16, 7.1.13 and 7.2.2** (containers, 2026-12-25): the whole lookup, 7.0 and 7.1 included, where a deploy whose state was lost adopts its rules by the description line. `per_page` has no maximum of its own: every value up to 2147483647 is accepted, and `0` answers every definition on one page; opentide keeps 100. The listing's `query` could filter by one marker: `query=tags:opentide.<uuid>` on 7.2.2, `query=description:<uuid>` on all four. Below 7.2 a `query` on `tags` finds nothing. No filter is used, for the reason the table gives. The 50-page cap is opentide's, not Graylog's.

### Query validation

| Check | Graylog |
|-------|---------|
| `opentide validate` (offline) | yes: the constraints, the condition grammar, and the Graylog dialect |
| `opentide validate query` (offline) | the block's `query`, and `.lucene` query files under `--platform graylog` |
| `opentide validate query --live` | yes: `POST /api/search/validate` per tenant, with the block's streams and a relative range of `window` (a query file: no streams, 300 seconds). `ERROR` explanations are errors; `WARNING` and `INFO` explanations are warnings, with Graylog's line and column. |
| `opentide query` | yes: `POST /api/search/messages`, read-only, language `lucene` in the Graylog dialect. On 6.3 and 7.0, Graylog splits a requested field name on `.`. The runner then requests no dotted field and reads the whole message instead. |

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET /api/events/definitions/{definitionId}`, 24 hex digits, from deployment state. Source: Graylog `EventDefinitionsResource.get`.
- **Answer.** The bare `EventDefinitionDto`: `id`, `title`, `description`, `priority`, `alert`, `config`, `field_spec`, `key_spec`, `notification_settings`, `notifications`, and `tags` and `tactics_techniques` (7.2 and later); and the state Graylog writes (`state` ENABLED or DISABLED, which is the schedule, `storage`, `scheduler`, `updated_at`, `matched_at`, `_entity_source`).
- **Not found.** A `404` whose JSON `message` is `Event definition <id> doesn't exist` for the id (compared without regard to case) is `missing`, the signal a `DELETION` reads too. Any other `404`, one that quotes the id in other words included, is `not_reached`. `403` is `not_reached`: the permission is checked before the lookup.
- **Disablement.** Under `DISABLEMENT`, a rule that is absent or held disabled is in sync.
- **Versions.** A tenant below 7.2 reads `drifted`.
- **Defaults Graylog writes.** An aggregation is answered with `config.event_limit: 0`, and each provider of `field_spec` (template or lookup) with `exclude_empty_fields: true`. For an aggregation a deploy sends no `event_limit` (a filter sends the block's), and no deploy sends `exclude_empty_fields`. Each is in sync only when the deploy does not send it and the tenant holds that default (`event_limit` `0` or `0.0`; `exclude_empty_fields` `true`); any other value (`event_limit: 7`, `exclude_empty_fields: false`) is a difference ([opentide#3838](https://github.com/opentidehq/opentide/pull/3838)). A definition made through the API answers `scheduler: null` and no `_entity_source`, and a filter's `config.type` is `aggregation-v1` too.
- **Sets and series defaults.** Graylog keeps `config.streams` and `config.stream_categories` as sets and answers them sorted, so drift compares each as a set, whatever order the deploy sent ([opentide#4040](https://github.com/opentidehq/opentide/pull/4040)). Only those two lists of `config` are sets: any other list, `tags` included, is compared in order. A series carries the members Graylog writes by default, and a held member the deploy left out is in sync only for the two functions that write one: `avg` writes `whole_number: false` and `percentage` writes `strategy: COUNT`. Every other function (`count`, `card`, `sum`, `min`, `max`, `stddev`, `variance`, `sumofsquares`, `latest`, `percentile`) is answered as sent and writes no member. A deploy that sends the member with another value (`whole_number: true`), a held member with another value (`strategy: SUM`), or either member on another function is a difference.
- **The `404` text** is answered as written above by 6.3.5, 7.0.16, 7.1.13 and 7.2.2.

The fixtures named `recorded_*`, and the cases built from them, are recorded from Graylog 7.2.2 (OpenSearch 2.19.1, MongoDB 7); the rest are synthetic. The read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md): shared fields, capability matrix, external ids
- [deployment-state.md](../deployment-state.md): the event definition id, the lookup by marker, and the inflight id record
- [deployment.md](../deployment.md): status strategies
- [rule-1.0.md](../objects/rule-1.0.md): `response.alert_severity`, `techniques`, `detection_model`, `description`
- [elastic-1.0.md](elastic-1.0.md): durations, the ATT&CK technique set and tactic table
- [validation.md](../validation.md): static validation, advisories, query validation
- [RFC 0017](../../rfcs/0017-graylog-platform.md): design, research, version matrix, and alternatives

## Defaults & overrides

| Field | Default |
|-------|---------|
| Title | Shared `name`, else the opentide rule `name` |
| `priority` | [Priority](#priority), else Medium (2) |
| `alert` | `true` |
| `streams` | Tenant `streams`, else none (every readable stream) |
| `schedule` | `every: 5m`, `window` equal to `every` |
| `event_limit` | `100` (filters) |
| `grace_period`, `backlog` | `0s`, `0` |
| `allow_leading_wildcard` | `false` |

## Examples

A filter:

```yaml
configurations:
  graylog:
    enabled: true
    schema: platform::graylog::1.0
    status: STAGING
    streams: sysmon
    query: EventID:1 AND image_lc:/.*\\mshta\.exe/
```

An aggregation, with event fields, a key, and a notification:

```yaml
configurations:
  graylog:
    enabled: true
    schema: platform::graylog::1.0
    status: PRODUCTION
    streams: sysmon
    schedule: {every: 5m, window: 15m}
    aggregation:
      group_by: source
      condition: count() >= 3 OR card(parent_image_lc) >= 2
    event_fields:
      host: source
      user: User
    event_key: host
    grace_period: 30m
    notifications: soc-slack
    summary: Obfuscated PowerShell from ${source.ParentImage} on ${source.source}
    remediation: Isolate the host and collect the process tree.
    query: >-
      EventID:1
      AND parent_image_lc:/.*\\(winword|excel|powerpnt|outlook)\.exe/
      AND image_lc:/.*\\(powershell|pwsh)\.exe/
      AND command_line_lc:/.*( -enc | -encodedcommand |frombase64string|iex\().*/
      AND NOT command_line_lc:/.*\\program files\\contoso\\admintools\\.*/
```

Fixtures:

- block: [fixtures/platforms/graylog.yaml](../../fixtures/platforms/graylog.yaml);
- rules: [fixtures/valid/rule-graylog-aggregation-1.0.yaml](../../fixtures/valid/rule-graylog-aggregation-1.0.yaml) and [fixtures/valid/rule-graylog-filter-1.1.yaml](../../fixtures/valid/rule-graylog-filter-1.1.yaml);
- the tenant they deploy to: [fixtures/platforms/graylog/tenant.toml](../../fixtures/platforms/graylog/tenant.toml);
- the requests deploy sends, as `{method, path, body}`, per server version, under [fixtures/platforms/graylog/](../../fixtures/platforms/graylog/).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-11-11 | Initial field contract ([RFC 0017](../../rfcs/0017-graylog-platform.md)): one `aggregation-v1` event definition per block. Query, aggregation condition grammar, event-field value forms, and string-or-list fields. Graylog 6.3, 7.0, 7.1, and 7.2, each request built for the detected version. The event definition id in deployment state; `--live` through `/api/search/validate`. |
| 1.1 | 2026-11-11 | Clarifications from the engine's oracle run against Graylog 7.2.2 and 6.3.5: Graylog refuses `\b` and `\B` (`graylog_regex_unsupported`); `graylog_regex_quote` is a paired quote, an unpaired one being `lucene_regexp`; new `graylog_open_range` (error) for an open range bound, which Graylog's validator refuses; the failure table names `graylog_tenant_unreachable`, `graylog_request_failed`, and a create answered without an `id`; conditions nest at most 32 deep; `@` is a regex operator (`graylog_regex_operator`); `graylog_regex_unsupported` names every `(?…)` group; a `DISABLEMENT` skips the pre-save query check; `_exists_:source` for every message, since the validator refuses `*` and `*:*`. Schema id unchanged. |
| 1.2 | 2026-12-13 | Drift read-back: the endpoint, the `EventDefinitionDto` answer, the not-found signal, `403` as `not_reached`, the disablement expectation, and tenants below 7.2 reading `drifted` ([drift](../drift.md) 1.4). Unverified: the empty members a real Graylog answers, the `404` text. Fixtures synthetic. Schema id unchanged. |
| 1.3 | 2026-12-15 | From a live Graylog 7.2.2 run of `opentide drift`: an aggregation's `config.event_limit: 0` and a `field_spec` provider's `exclude_empty_fields: true` are Graylog's defaults, in sync only when not sent and held at that value; the answer of a definition made through the API; recorded fixtures. Schema id unchanged. |
| 1.4 | 2026-12-16 | `DELETION` reads the definition first (`GET`), as Graylog answers 204 to the `DELETE` of an id it does not have: its own `404` `Event definition <id> doesn't exist` sends no `DELETE`, removes the binding and is `skipped`, already gone; any other failed read fails the rule and keeps the binding ([opentide#3849](https://github.com/opentidehq/opentide/issues/3849)). The not-found signal, of drift and deploy, is that exact message under a `404`, no longer any message that contains the id. Unverified: the `404` text, from the source and not a recording. Schema id unchanged. |
| 1.5 | 2026-12-18 | From the nightly platform tier against real Graylog 6.3 and 7.2 (opentide#4016 to #4021): the version is read from `GET /api/`, not `GET /api/system`, so the documented least privilege deploys, and `doctor --live` probes with one event-definition read ([opentide#4044](https://github.com/opentidehq/opentide/pull/4044)); deploy reads each notification before a create or an update and refuses one Graylog does not hold as `graylog_definition_invalid` ([#4048](https://github.com/opentidehq/opentide/pull/4048)); deploy reads the definition's `_scope` before an update or a `DISABLEMENT` and refuses a non-default scope as `graylog_definition_immutable`, the 7.x HTTP 500 mapping to the same code ([#4051](https://github.com/opentidehq/opentide/pull/4051)); drift compares `config.streams` and `config.stream_categories` as sets and treats `avg`'s `whole_number: false` and `percentage`'s `strategy: COUNT` as defaults ([#4040](https://github.com/opentidehq/opentide/pull/4040)). Corrections to what Graylog does, as the product now does it: no new key, no new block shape, request goldens unchanged (the added requests are reads). Schema id unchanged. |
| 1.6 | 2026-12-18 | Deploy no longer skips the notification check silently ([opentide#4019](https://github.com/opentidehq/opentide/issues/4019)): a notification it cannot read (`403` for want of `eventnotifications:read`, a route's `404`, a `5xx`) is the warning `graylog_notification_unchecked`, once per rule, naming each id and the HTTP status, and the deploy goes on, as before. The check stays optional so that the least-privilege token deploys. No key, block shape or request golden changes. Schema id unchanged. |
| 1.7 | 2026-12-21 | Pull-request staging ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): a rule with no binding is looked up by its marker before a create, in every run: the `opentide.<uuid>` tag on 7.2 and later, a new last description paragraph `opentide: <uuid>` before 7.2 (the 6.3, 7.0, and 7.1 create goldens change, four files; the 7.2 goldens do not). One cached listing of `GET /api/events/definitions/paginated` per tenant per run, exact client-side re-check. New codes `graylog_rule_adopted`, `graylog_rule_duplicated`, `graylog_rule_lookup_failed`. `graylog_create_unconfirmed` is kept and settled by the next run's lookup. Review round: the marker tag is first in the 7.2 tags (so the 64-tag cut cannot drop it; the three 7.2 goldens change); 7.2 and later accept the tag or the description line; the listing is unfiltered, matches are exact with the written case, and a candidate bound to another rule is excluded; paging ends on `total`, a shortfall is `graylog_rule_lookup_failed`; retire never writes a shard; a binding whose definition is not found is looked up in every run. The inflight id record and `opentide deploy retire-staging` delete. Replaces "deploy never lists, never rediscovers". Second and third review rounds: `retire-staging` never writes a shard and deletes a binding whose list empties (no open or merged change holds it) after an ownership check (no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and the rule read back carries this rule's marker; not found counts as deleted) and, on a tenant that accepts `RELEASE`, a release guard (it never deletes a rule the fetched default-branch tip holds that targets this platform and tenant); a binding that fails either check is removed and the rule left, logged `staging_retired` as left, and `staging_retire_failed` is only for a refused delete or an unreadable answer; a binding that still lists a merged change is kept; `staging_cleanup` deletes `displaced` and `duplicates` entries the same way (for `displaced` the marker requirement is skipped, the shard having proved ownership); lookups exclude ids listed in any record's `displaced` or `duplicates`. Schema id unchanged. |
| 1.8 | 2026-12-23 | Erratum, the lookup's listing ([opentide#4417](https://github.com/opentidehq/opentide/issues/4417)): the definitions are read from `elements` and the count from `pagination.total`, never the top-level `total` (`0` on 6.3.5); the listing is whole when the distinct definitions reach the largest total a page gave; an answer without `count` is no longer a failed lookup, since the definitions themselves are counted. A `401` to the listing stops the tenant, as before. What is verified on 6.3.5 and 7.2.2 is said, and what a token of fewer permissions is answered is under "Not verified". Schema id unchanged. |
| 1.9 | 2026-12-23 | A token that may not read every definition ([opentide#4472](https://github.com/opentidehq/opentide/issues/4472)): Graylog leaves the definitions it may not read out of the listing and its total, so a rule could be created twice. Before the listing, deploy reads an id no definition has, and only Graylog's own `404` lets the lookup go on; any other answer is `graylog_rule_lookup_failed`. `doctor --live` makes the same read in place of the listing. `eventdefinitions:read` must be held on every definition. Schema id unchanged. |
| 1.10 | 2026-12-23 | [Exclusions](#exclusions): inline, a negated group with case-insensitive regular expressions ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.11 | 2026-12-24 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)): the release guard does not protect a closed change's rule beside another id the shard binds (production's was deleted on the tenant by hand, and the pull request's run created it again): it is deleted, not left. |
| 1.12 | 2026-12-25 | What was unverified, measured on 6.3.5, 7.0.16, 7.1.13 and 7.2.2: a network matches only a field mapped as `ip`, so [`cidr`](#exclusions) stays refused; the lookup by marker on 7.0 and 7.1, the listing's page size and filters ([pull-request staging](#pull-request-staging)); the `404` text of [drift](#drift-read-back). Erratum: the example of a `raw` exclusion was a range of addresses, which compares text on the default mapping and misses most of the network; it is a regular expression. No requirement changes. |
