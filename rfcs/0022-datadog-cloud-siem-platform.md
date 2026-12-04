# RFC 0022: Datadog Cloud SIEM and the Datadog search syntax

- **RFC:** 0022
- **Title:** Datadog Cloud SIEM and the Datadog search syntax
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-11-26, in opentidehq/opentide as `docs/internal/rfc-datadog-cloud-siem.md` ([opentide#1898](https://github.com/opentidehq/opentide/pull/1898))
- **Accepted:** 2026-12-04, with the normative text below: [specs/platforms/datadog-1.0.md](../specs/platforms/datadog-1.0.md) 1.0 and [specs/languages/datadog-1.0.md](../specs/languages/datadog-1.0.md) 1.0
- **Issue:** [opentidehq/specifications#115](https://github.com/opentidehq/specifications/issues/115)
- **Related:** [RFC 0018](0018-exabeam-platform.md) (a state-backed SIEM with its own language, whose shape this follows), [RFC 0017](0017-graylog-platform.md) (a condition parsed in the platform model), [RFC 0010](0010-deployment-external-ids.md) (deployment state)
- **Implementation:** opentidehq/opentide: the language [#1902](https://github.com/opentidehq/opentide/pull/1902), the platform [#1991](https://github.com/opentidehq/opentide/pull/1991) (issue [#1920](https://github.com/opentidehq/opentide/issues/1920)), shipped in opentide 1.2.0; tracking [#1910](https://github.com/opentidehq/opentide/issues/1910); tenant probes [#1918](https://github.com/opentidehq/opentide/issues/1918); editor companion [#1922](https://github.com/opentidehq/opentide/issues/1922)

<Callout type="warn">
This RFC is filed after its implementation. opentide's RFC planned "phase 0: this RFC numbered in opentidehq/specifications; the datadog-1.0 language and platform specs with fixtures" before the engine and the platform. Phase 0 was tracked only by its tenant-probe half ([opentide#1918](https://github.com/opentidehq/opentide/issues/1918)), so opentide 1.2.0 shipped `datadog` with no spec here. The specs below record what 1.2.0 does, checked against it: its validation reports the invalid fixtures' codes at the same paths, and its `deploy --dry-run --json` printed the create goldens. Where opentide's RFC and its code differ, the code was followed and the difference is listed in [Detailed design](#13-differences-from-opentides-rfc).
</Callout>

## Summary

Add the fourteenth detection platform, `datadog` (display name **Datadog Cloud SIEM**, schema `platform::datadog::1.0`), and a language spec, the **Datadog search syntax** (language id `datadog`, `.datadog` files).

A `configurations.datadog` block is one Cloud SIEM **detection rule** of type `log_detection`: queries in the search syntax, a detection method (`threshold`, `new_value`, `anomaly`, or `impossible_travel`), cases with a condition, a severity and notifications, and what happens to the signal. Deploy goes through the v2 Security Monitoring API (`/api/v2/security_monitoring/rules`), validates every write with Datadog's own validation endpoint, and updates only on drift. It does not use the bulk export, the rule test, or the conversion endpoints, nor Terraform.

Datadog assigns each rule an id, kept in [deployment state](../specs/deployment-state.md) as text.

The language spec defines the search syntax once, for rule queries (profile `rule`) and hunts and `.datadog` files (profile `search`), with stable `datadog_*` diagnostics. `--live` sends a block's whole compiled rule to the validation endpoint, which creates nothing, and a search to Logs Search. `opentide query` runs hunts through Logs Search.

The change is additive: a new block, a new deployment-state platform, a new hunt `system`, and no change to any existing block.

## Motivation

Datadog Cloud SIEM is a common SIEM for teams that already send their logs to Datadog. Its rules are JSON documents behind a REST API, and Datadog itself recommends detection as code: it promotes Terraform (`datadog_security_monitoring_rule`) and its own validate, test, and convert endpoints ("Detection as code for Cloud SIEM", 2025-06-11). There is no vendor-neutral way to write those rules beside the same detection for Sentinel, Splunk, or Elastic, which is what opentide exists to provide.

The language is not well served either. Datadog documents the search syntax in prose and publishes no grammar. The nearest grammar, VRL's for Observability Pipelines, is a related dialect: it has no `CIDR()` and no `*:term`, and accepts `_exists_:`. Silent traps change what a rule matches without an error: a lower-case `and` becomes a search term, curly quotes are ignored, `*` inside quotes is not a wildcard, and `a OR b c` means `a OR (b AND c)`. Datadog's own published queries contain each of them ([Research](#research)).

Choices, and why:

| Choice | Reason |
|--------|--------|
| Identifier `datadog`, display name **Datadog Cloud SIEM** | The product's name. Other Datadog security products (Workload Protection, App and API Protection) are other rule types, out of scope |
| Language id `datadog`, not `ddsearch` | What users search for, and Exabeam's precedent. DDSQL stays out of scope (SQL is unsupported in opentide), and SECL belongs to another product |
| A new language, not a fourth Lucene dialect | AND binds tighter than OR, which changes the tree; `@`, `CIDR()`, `**`, and the escapes differ. A dialect would branch the shared walk at almost every node |
| API v2 Security Monitoring, `log_detection` only | The only rule API. `signal_correlation` is refused for new rules (Terraform's test: "API no longer allows creating signal_correlation rules (403)", 2026-11-25); sequence rules wait for 1.x |
| The block grouped by meaning (`detection`, `signal`), not mirroring the API's `options` | Datadog's own editor splits the same way ("detection method", "set rule cases", "other parameters"), and a reader sees all of a method in one place |
| One key per measure (`count_distinct: "@usr.email"`) | The API spreads a measure over `aggregation`, `distinctFields`, and `metrics`, whose valid combinations depend on each other |
| Identity: the vendor id in deployment state | Datadog assigns the id and accepts no client id |
| Validate before every write | Datadog offers a validation endpoint that checks the whole rule and creates nothing |

## Research

Done on 2026-11-26 against Datadog's documentation, its public OpenAPI v2 specification (datadog-api-client-python, `.generator/schemas/v2/openapi.yaml`), the Terraform provider's code and tests (checkout of 2026-11-25), and 3,229 log-search queries Datadog publishes. The specs were then checked against opentide 1.2.0 on 2026-12-04.

### Transport and authentication

| Item | Value |
|------|-------|
| Endpoint | `https://api.<site>/api/v2/…`; sites `datadoghq.com`, `us3.datadoghq.com`, `us5.datadoghq.com`, `datadoghq.eu`, `ap1.datadoghq.com`, `ap2.datadoghq.com`, `uk1.datadoghq.com`, `ddog-gov.com`, `us2.ddog-gov.com` |
| Authentication | Two headers on every request: `DD-API-KEY` (the organisation's API key) and `DD-APPLICATION-KEY` (a user's or service account's application key). No token exchange |
| Least privilege | Application-key scopes `security_monitoring_rules_read`, `security_monitoring_rules_write` (validation needs write), `logs_read_data` (Logs Search) |
| Errors | `{"errors": ["…"]}` with `400`, `403`, `404`, `429`. A `PUT` whose `version` is stale answers `401` (the OpenAPI spec's "concurrent modification") |
| Rate limits | Per organisation, reported in `X-RateLimit-Limit`, `-Period`, `-Remaining`, `-Reset` (seconds until the window resets). The limits of these endpoints are not published |

### Vendor methods used

| Call | Use |
|------|-----|
| `POST /api/v2/security_monitoring/rules/validation` | Checks a rule body; `204` valid, `400` with `errors[]`. Creates nothing |
| `POST /api/v2/security_monitoring/rules` | Create; answers the rule with its `id` and `version` |
| `GET /api/v2/security_monitoring/rules/{id}` | Read; `isDefault`, `isDeleted`, `version` |
| `PUT /api/v2/security_monitoring/rules/{id}` | Update; takes the rule without `type`, with the `version` read |
| `DELETE /api/v2/security_monitoring/rules/{id}` | Delete; `204` |
| `POST /api/v2/logs/events/search` | `--live` for searches, and `opentide query`; cursor paging, at most 5,000 events a page |

Enums the block maps: `detectionMethod` (`threshold`, `new_value`, `anomaly_detection`, `impossible_travel`), `aggregation` (`count`, `cardinality`, `sum`, `max`, `new_value`, `geo_data`), `dataSource` (`logs`, `audit`, `events`, `security_signals`), case `status` (`info`, `low`, `medium`, `high`, `critical`), `evaluationWindow`, `keepAlive`, and `maxSignalDuration` (0 to 86400 seconds, from a fixed list), `newValueOptions.learningMethod` (`duration`).

### The language against Datadog's own queries

The corpus holds every literal log-search query Datadog publishes, each with its source and licence: the documentation and integrations repositories (BSD-3-Clause, 2,800 queries), the Terraform provider (MPL-2.0, 95), the API clients and two Datadog repositories (Apache-2.0, 95), and the blog and Security Labs (239, measured, not vendored). A token-level prototype ran beside VRL's grammar compiled as an accept-or-reject oracle:

| Corpus | Queries | Agreement with VRL | Prototype errors |
|--------|--:|--:|--:|
| The Log Search Syntax page's examples | 28 | 27 | 0 |
| The Datadog-published corpus | 3,229 | 3,215 (99.6%) | 5 |
| The recorded default rules (measured only) | 153 | 153 | 0 |

Each of the 14 disagreements is a query Datadog publishes and VRL refuses (`CIDR()` with IPv6, `*:term`, a leading `+`, an unescaped `:`, pipelines-only forms). The five prototype errors are not rule queries (a deliberately invalid API test, two pipelines-only forms, a RUM filter, defanged indicators). It also found three mistakes in Datadog's own content, all depending on AND binding tighter than OR:

| Where | Query | What it does instead |
|-------|-------|----------------------|
| A Microsoft 365 default rule | `@SourceFileName:(*.exe OR … OR *.rar *.7z *.cab OR …)` | `*.rar *.7z *.cab` asks for a name ending in all three at once |
| A Datadog blog post | `service:azure-service-bus status:error OR warning` | "(this service and error) or any log with the word warning" |
| A Security Labs guide | `- @login_type:(k OR n or E)` | The lower-case `or` is a term |

### What the docs leave open

Each is an [unresolved question](#unresolved-questions): the precedence of AND and OR on Cloud SIEM, and whether `&&`, `||`, and `!` are operators; whether conditions take parentheses or `==`; the rule id format; the limits on queries, cases, and query length; the effect of several accepted but undocumented forms; whether changing only notifications or tags restarts a learning period; and which signal attribute names the rule that raised it. No trial tenant has been available ([opentide#1918](https://github.com/opentidehq/opentide/issues/1918)), so nothing here is `[live]`.

## Detailed design

The normative text is [datadog-1.0](../specs/platforms/datadog-1.0.md) and [the language spec](../specs/languages/datadog-1.0.md). This section restates them with examples and reasons; where they differ, the spec wins.

### 1. Affected specs

| Path | Change |
|------|--------|
| `specs/platforms/datadog-1.0.md` | New, 1.0 |
| `specs/languages/datadog-1.0.md` | New, 1.0 |
| `specs/platforms/index.md` | 1.12 → 1.13: the fourteenth platform, the `--live` allowlist, the static-validation bar, external ids |
| `specs/objects/rule-1.0.md`, `rule-1.1.md` | `configurations.datadog`; `system: datadog` hunts. Additive, schema ids unchanged |
| `specs/deployment-state.md`, `schemas/deployment.state.1.0.schema.json` | 1.11 → 1.12: `platforms.datadog.<tenant>`, `verbatimTenants`. Schema id unchanged |
| `specs/validation.md` | 1.17 → 1.18: the advisories, the language diagnostics, the `--live` row |
| Vocabularies | None change. Tags use the existing ATT&CK vocabulary |

### 2. Complete block

Every key of the block, shared keys included. It equals the `configurations` of [rule-datadog-threshold-1.0.yaml](../fixtures/valid/rule-datadog-threshold-1.0.yaml) (a test). A query sets at most one measure and `detection` takes only its method's settings, so the measures and the other methods' settings are shown in [the other methods](#the-other-methods) and their fixtures.

```yaml
configurations:
  datadog:
    schema: platform::datadog::1.0       # the block's schema id
    enabled: true                        # shared: the block is active
    name: Okta brute force followed by a successful login   # Datadog `name`; default: the rule's name
    status: PRODUCTION                   # required; PRODUCTION maps to RELEASE in the bundled deployment.toml
    tenants: [datadog-eu]                # shared: the tenants this block targets
    flags: []                            # shared: free-form flags
    contributors: [Detection Engineering]  # shared: people credited
    queries:                             # `queries`, one or more
      - name: failed                     # `queries[].name`: what conditions call it; default a, b, …
        query: |                         # `queries[].query`: the Datadog search syntax, profile rule
          source:okta @evt.name:user.session.start @evt.outcome:FAILURE
        from: logs                       # `dataSource`: logs, audit, events, signals (security_signals)
        group_by: ["@usr.email"]         # `groupByFields`
        keep_missing_groups: false       # `hasOptionalGroupByFields`, sent only when true
      - name: success
        query: |
          source:okta @evt.name:user.session.start @evt.outcome:SUCCESS
        group_by: ["@usr.email"]
    detection:
      method: threshold                  # `options.detectionMethod`; threshold, new_value, anomaly, impossible_travel
      window: 5m                         # `options.evaluationWindow`, 300 seconds
    cases:
      - name: brute force then success   # `cases[].name`
        condition: failed > 10 && success > 0   # `cases[].condition`
        severity: high                   # `cases[].status`; default from response.alert_severity
        notify: [soc]                    # `cases[].notifications`: tenant aliases or raw @handles
    signal:
      group_by: ["@usr.email"]           # `groupSignalsBy`: one signal per user
      keep_alive: 1h                     # `options.keepAlive`, 3600 seconds
      max_duration: 1d                   # `options.maxSignalDuration`, 86400 seconds
      downgrade_non_production: true     # `options.decreaseCriticalityBasedOnEnv`
      group_in_notification_title: true  # `hasExtendedTitle`
    message: |                           # `message`: Markdown with Datadog template variables
      {{@usr.email}} failed to log in {{events_matched_per_query.failed}} times, then succeeded.
    tags: ["team:identity"]              # `tags`, before the derived ones
```

No key is in preview or beta: every property and call used is generally available.

### 3. Minimal block

The smallest block that deploys, [platforms/datadog.yaml](../fixtures/platforms/datadog.yaml):

```yaml
configurations:
  datadog:
    schema: platform::datadog::1.0
    status: PRODUCTION
    queries:
      - query: source:cloudtrail @evt.name:ConsoleLogin @evt.outcome:Failure
    cases:
      - condition: a > 5
```

It sends a threshold rule over a five-minute window, one query named `a` counting events, one case whose severity comes from `response.alert_severity` (`Medium` → `medium`), a signal kept open `1h` and at most `1d`, the derived message, and the derived tags.

### 4. Block fields

| Key | Type | Required | Default | Allowed values | Datadog property | Notes |
|-----|------|----------|---------|----------------|------------------|-------|
| `schema` | string | no | — | `platform::datadog::1.0` | — | Shared |
| `status` | string | yes | — | a status of `deployment.toml` | — | Selects the strategy |
| `enabled`, `name`, `tenants`, `flags`, `contributors` | as every block | no | — | — | `name` → `name` | Shared |
| `queries` | list | yes | — | 1 or more | `queries` | |
| `queries[].query` | string | yes | — | search syntax, profile `rule` | `query` | Trimmed |
| `queries[].name` | string | no | `a`, `b`, … (`q26`, … after `z`) | `[a-z][a-z0-9_]*`, unique | `name` | Not on a `new_value` query |
| `queries[].from` | string | no | `logs` | `logs`, `audit`, `events`, `signals` | `dataSource` | `signals` is `security_signals` |
| `queries[].group_by` | list | no | `[]` | field paths | `groupByFields` | |
| `queries[].keep_missing_groups` | bool | no | `false` | | `hasOptionalGroupByFields` | Sent only when `true` |
| `queries[].count_distinct` | string | no | — | one field | `aggregation: cardinality`, `distinctFields` | One measure per query |
| `queries[].sum`, `max` | string | no | — | one numeric field | `aggregation: sum` or `max`, `metrics` | |
| `queries[].new_value` | list | with `new_value` | — | 1 to 5 fields | `aggregation: new_value`, `metrics` | |
| `detection.method` | string | no | `threshold` | four methods | `options.detectionMethod` | `anomaly` is `anomaly_detection` |
| `detection.window` | duration | no | `5m` | `0`, `1m` … `1d` | `options.evaluationWindow` (seconds) | |
| `detection.learning` | duration | no | per method | per method | `newValueOptions.learningDuration` (days), `anomalyDetectionOptions.learningDuration` (hours), `impossibleTravelOptions.baselineUserLocationsDuration` (days) | `new_value` default `1d` |
| `detection.forget_after` | duration | with `new_value` | — | `1d` to `30d` | `newValueOptions.forgetAfter` (days) | |
| `detection.bucket` | duration | no | Datadog's | `5m` … `3h` | `anomalyDetectionOptions.bucketDuration` (seconds) | `anomaly` only |
| `detection.tolerance` | integer | no | Datadog's | 1 to 5 | `anomalyDetectionOptions.detectionTolerance` | `anomaly` only |
| `detection.detect_ip_transitions` | bool | no | `false` | | `impossibleTravelOptions.detectIpTransition` | Sent only when `true` |
| `cases` | list | yes | — | 1 or more | `cases` | Tested in order |
| `cases[].name` | string | no | `""` | | `name` | |
| `cases[].condition` | string | with `threshold`, `anomaly` | — | the condition grammar | `condition` | |
| `cases[].severity` | string | no | derived | `info` … `critical` | `status` | |
| `cases[].notify` | list | no | `[]` | aliases, `@handles` | `notifications` | Empty under `PREVIEW` |
| `signal.group_by` | list | no | none | fields some query groups by | `groupSignalsBy` | |
| `signal.keep_alive` | duration | no | `1h` | window values, at least the window | `options.keepAlive` (seconds) | |
| `signal.max_duration` | duration | no | `1d` | window values, at least the window | `options.maxSignalDuration` (seconds) | |
| `signal.downgrade_non_production` | bool | no | `false` | | `options.decreaseCriticalityBasedOnEnv` | `env` starting with `staging`, `test`, `dev` |
| `signal.group_in_notification_title` | bool | no | `false` | | `hasExtendedTitle` | |
| `message` | string | no | derived | Markdown | `message` | |
| `tags` | list | no | `[]` | lower-case Datadog tags | `tags` | Before the derived ones |

Each method's settings:

| Method | Takes | Cases |
|--------|-------|-------|
| `threshold` | nothing else | `condition` required |
| `new_value` | `learning` (`0d`–`30d`, default `1d`), `forget_after` (required) | no `condition`; every query has `new_value` and no `name` |
| `anomaly` | `learning` (`1h`, `6h`, `12h`, `1d`, `2d`, `7d`, `14d`), `bucket`, `tolerance` | `condition` required, percentiles in (0, 1) with `>` or `>=` |
| `impossible_travel` | `learning` (`1d`–`30d`, turns on the location baseline), `detect_ip_transitions` | no `condition`; no measure |

#### The other methods

```yaml
# new_value (rule-datadog-new-value-1.0.yaml): a login from a country unseen for this user in 30 days.
    queries:
      - query: source:okta @evt.name:user.session.start @evt.outcome:SUCCESS
        group_by: ["@usr.email"]
        new_value: ["@network.client.geoip.country.name"]
    detection: {method: new_value, learning: 7d, forget_after: 30d}
    cases: [{severity: medium}]

# anomaly (rule-datadog-anomaly-1.0.yaml): more denied calls than 99.5% of past periods.
    queries:
      - {name: denied, query: "source:cloudtrail @error.kind:AccessDenied", group_by: ["@userIdentity.arn"]}
    detection: {method: anomaly, window: 15m, bucket: 15m, learning: 7d, tolerance: 3}
    cases: [{condition: denied > 0.995}]

# impossible_travel (rule-datadog-impossible-travel-1.0.yaml)
    detection: {method: impossible_travel, learning: 7d, detect_ip_transitions: true}

# count_distinct (rule-datadog-count-distinct-1.0.yaml): one address, many users.
    queries:
      - {name: failures, query: "source:okta @evt.outcome:FAILURE", group_by: ["@network.client.ip"], count_distinct: "@usr.email"}
    detection: {window: 10m}
    cases: [{condition: failures > 20, notify: [soc]}]
```

### 5. Validation

Every code the block can raise. Each invalid fixture's second line names its code; the checker in `scripts/object_fixtures.py` and opentide 1.2.0 both report exactly that code, at the same path.

| Code | Source | Trigger | Message gist | Failing example | Fixture |
|------|--------|---------|--------------|-----------------|---------|
| `datadog_method_unsupported` | opentide (scope) | `detection.method` outside the four | "not a detection method of platform::datadog::1.0" | `method: sequence` | [rule-datadog-method-sequence.yaml](../fixtures/invalid/rule-datadog-method-sequence.yaml) |
| `datadog_duration` | Datadog (fixed lists) | a duration its key does not accept | "window is 0, 1m, …, not 7m" | `window: 7m`; `learning: 3h` with `new_value` | [rule-datadog-window.yaml](../fixtures/invalid/rule-datadog-window.yaml) |
| `datadog_window_order` | Datadog | the window longer than keep alive or maximum duration | "a signal would close before its window ends" | `window: 1h`, `keep_alive: 30m` | [rule-datadog-window-order.yaml](../fixtures/invalid/rule-datadog-window-order.yaml) |
| `datadog_query_name` | Datadog, Terraform | a bad name, a duplicate, a name on a `new_value` query | "not a query name: [a-z][a-z0-9_]*" | `name: Failed-Logins` | [rule-datadog-query-name.yaml](../fixtures/invalid/rule-datadog-query-name.yaml) |
| `datadog_measure` | Datadog (`aggregation`) | two measures; `new_value` without its method or the reverse; over five fields; a measure on impossible travel | "a query sets at most one measure" | `count_distinct` and `sum` | [rule-datadog-two-measures.yaml](../fixtures/invalid/rule-datadog-two-measures.yaml) |
| `datadog_detection_option` | Datadog, Terraform | a setting the method does not take; `new_value` without `forget_after`; `tolerance` outside 1–5 | "method: threshold does not take bucket" | `bucket: 5m` on threshold | [rule-datadog-bucket-threshold.yaml](../fixtures/invalid/rule-datadog-bucket-threshold.yaml) |
| `datadog_signal_group_by` | Datadog | a signal field no query groups by | "in no query's group_by" | `signal.group_by: ["@usr.id"]` | [rule-datadog-signal-group-by.yaml](../fixtures/invalid/rule-datadog-signal-group-by.yaml) |
| `datadog_condition` | Datadog docs | a missing condition, a parse error, an unknown query, a number first, `<` or a number outside (0, 1) under anomaly | "the condition does not parse" | `3 < failed` | [rule-datadog-condition-order.yaml](../fixtures/invalid/rule-datadog-condition-order.yaml) |
| `datadog_severity` | Datadog | a severity outside the five | "not a Datadog severity" | `severity: urgent` | [rule-datadog-severity.yaml](../fixtures/invalid/rule-datadog-severity.yaml) |
| `datadog_tag` | Datadog (tag rules) | a tag Datadog refuses or rewrites | "has upper case, which Datadog lowers" | `tags: ["Team:Identity"]` | [rule-datadog-tag-case.yaml](../fixtures/invalid/rule-datadog-tag-case.yaml) |
| `datadog_condition_mixed` (warning) | opentide | `&&` and `\|\|` in one condition | "precedence Datadog does not document" | `a > 1 \|\| b > 1 && c > 1` | unit test |
| `datadog_message_template` (warning) | opentide | a conditional or helper template tag Datadog does not list | | `{{#is_match "x" "y"}}` | — |
| `datadog_notification_alias` (deploy) | opentide | an alias the tenant does not define | "not defined on tenant" | `notify: [secops]` | — |
| `unknown_field`, `missing_field`, `external_id_in_rule` | generic | an unknown key, a missing `status`, `queries` or `cases`, a legacy id | | `cases: [{status: high}]` | — |
| language codes ([datadog-1.0](../specs/languages/datadog-1.0.md#diagnostics)) | opentide | a query the language refuses or warns about | | `@usr.id:[1 TO` | `fixtures/languages/datadog/invalid/` |

### 6. Derived fields

| Field | Derived from |
|-------|--------------|
| `name` | The block's `name`, else the rule's |
| Case `status` | `severity`, else `response.alert_severity` (`Informational` → `info`, `Low`, `Medium`, `High`, `Critical` lower-cased), else `info` |
| `message` | The block's, else `## Goal` (the description), `## Strategy` (the queries, method, window, and cases in words), and `## Triage and response` (the procedure), with `{{` and `}}` escaped |
| Tags | The block's, then `source:` for each plain source term, the ATT&CK tactics in matrix order and techniques (parents of sub-techniques) as `tactic:ta0006-credential-access` and `technique:t1110-brute-force`, `security:attack`, `opentide_uuid:<uuid>`, the tenant's, and `opentide_strategy:preview` under `PREVIEW` |
| Durations | Seconds for windows and buckets, hours for anomaly learning, days elsewhere |
| `isEnabled` | `false` only under `DISABLEMENT` |
| `type` | Always `log_detection` |

### 7. Request

YAML to wire:

| Block | Wire |
|-------|------|
| `name` or rule `name` | `name` |
| (always) | `type: log_detection` |
| strategy | `isEnabled` |
| `queries[]` | `queries[]`: `name`, `query`, `dataSource`, `aggregation`, `groupByFields`, `distinctFields`, `metrics`, `hasOptionalGroupByFields` |
| `cases[]` | `cases[]`: `name`, `status`, `condition`, `notifications` |
| `detection`, `signal` | `options`: `detectionMethod`, `evaluationWindow`, `keepAlive`, `maxSignalDuration`, `decreaseCriticalityBasedOnEnv`, and `newValueOptions`, `anomalyDetectionOptions`, or `impossibleTravelOptions` |
| `signal.group_by` | `groupSignalsBy` |
| `signal.group_in_notification_title` | `hasExtendedTitle` |
| `message` | `message` |
| `tags`, derived, tenant | `tags` |

Every request goes to `https://api.<site>` with `DD-API-KEY`, `DD-APPLICATION-KEY`, and `Content-Type: application/json`. The first deploy of the complete block sends `POST /api/v2/security_monitoring/rules/validation` with the same body ([golden](../fixtures/platforms/datadog/rule-datadog-threshold-1.0.validate.api.json)), then the create, equal to [its golden](../fixtures/platforms/datadog/rule-datadog-threshold-1.0.create.api.json):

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

An update sends, after a `GET` that answered `version: 3` and differed from this body, the body without `type`, with Datadog's defaults written in and the `version` ([golden](../fixtures/platforms/datadog/rule-datadog-threshold-1.0.update.api.json)):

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
    "version": 3
  }
}
```

A `DISABLEMENT` sends, after a `GET` that found the rule enabled ([golden](../fixtures/platforms/datadog/rule-datadog-threshold-1.0.disable.api.json)):

```json
{
  "method": "PUT",
  "path": "/api/v2/security_monitoring/rules/q7x-2mf-k9d",
  "body": {
    "isEnabled": false,
    "version": 3
  }
}
```

A `DELETION` sends `GET /api/v2/security_monitoring/rules/q7x-2mf-k9d`, then `DELETE` on the same path, with no body.

### 8. Tenant setup

The fixture tenant, [platforms/datadog/tenant.toml](../fixtures/platforms/datadog/tenant.toml):

```toml
[platform]
enabled = true
name = "Datadog Cloud SIEM"
description = "Datadog Cloud SIEM detection rules."

[[tenants]]
name = "datadog-eu"
description = "Datadog Cloud SIEM, EU1 site"
strategies = ["RELEASE"]
[tenants.setup]
site = "datadoghq.eu"
api_key = "$DD_API_KEY"
app_key = "$DD_APP_KEY"
tags = ["managed-by:opentide"]
[tenants.setup.notifications]
soc = "@slack-soc-alerts"
```

| `tenants.setup` key | Required | Meaning |
|---------------------|----------|---------|
| `site` | yes, unless `api_url` | One of the nine sites; calls go to `https://api.<site>` |
| `api_url` | no | An HTTPS base URL replacing the site's |
| `api_key` | yes | `$ENV` reference, sent as `DD-API-KEY` |
| `app_key` | yes | `$ENV` reference, sent as `DD-APPLICATION-KEY` |
| `tags` | no | Added to every rule on the tenant |
| `notifications` | no | Alias to handle, for `cases[].notify` |

Permissions: an application key with `security_monitoring_rules_read`, `security_monitoring_rules_write`, and, for searches, `logs_read_data`; a service account's scoped key is recommended. There is no sign-in flow: the two keys are sent on every request. `opentide setup --datadog` writes the tenant, and `opentide doctor --live` reads the rule list to check the keys. A `site` outside the list with no `api_url` is `datadog_site`.

### 9. Deploy lifecycle

The block's `status` maps to a strategy through `deployment.toml`.

| Strategy | No stored id | Stored id |
|----------|--------------|-----------|
| `INERT` | nothing | nothing |
| `PREVIEW` | validation, create enabled, no notifications, tag `opentide_strategy:preview`; refused in a CI run other than a `RELEASE` run on a push (`deployment_state_unpersisted`) | `GET`; on drift, validation and `PUT` with the preview body |
| `RELEASE`, `UNIVERSAL` | validation, create with notifications; the id is recorded | `GET`; on drift, validation and `PUT`; else `rule_unchanged` |
| `DISABLEMENT` | `external_id_missing` (warning) | `GET`; `PUT {isEnabled: false, version}` unless already disabled; not validated |
| `DELETION` | `external_id_missing` (warning) | `GET`, `DELETE`, the binding removed |

Per vendor answer:

| Answer | Outcome |
|--------|---------|
| `GET` `404`, or `isDeleted: true` | Recreated (`datadog_rule_recreated`), or under `DISABLEMENT` and `DELETION` the binding removed (`datadog_rule_missing`) |
| `GET` `isDefault: true` | `datadog_rule_default`; nothing changes |
| `400` from validation or a write | `datadog_rule_invalid` with `errors[]` |
| `401` on a `PUT` | `datadog_concurrent_modification`: the rule changed after the `GET` |
| `403`, other `401` | `datadog_tenant_unauthorized`: the tenant stops |
| No answer or `5xx` on a create | `datadog_create_unconfirmed`, never resent |
| `429` | Waited out for `X-RateLimit-Reset` seconds (10 when absent), at most three times, even on a create; a reset over 120 seconds is not waited for; then `datadog_rate_limited` |
| `502`, `503`, `504`, or no connection on a `GET` or `DELETE` | The shared retry policy |

```mermaid
sequenceDiagram
  participant D as opentide deploy
  participant API as Datadog API
  alt no stored id
    D->>API: POST /rules/validation (body)
    API-->>D: 204
    D->>API: POST /rules (body)
    API-->>D: 200 {id, version}
    Note over D: record id in .opentide/states/deployment/
  else stored id
    D->>API: GET /rules/{id}
    API-->>D: 200 {version, …}
    alt owned properties differ
      D->>API: POST /rules/validation (body)
      D->>API: PUT /rules/{id} (body, version)
    else unchanged
      Note over D: rule_unchanged
    end
  end
```

The plan, the dry run, and `--json`: `opentide deploy --dry-run` prints the plan per tenant (`create`, `update`, `disable`, `delete`) and compiles each rule, sending nothing; with `--json`, `payloads.datadog[].bodies.<tenant>` holds each request as `{method, path, body}`, which is how the create goldens were produced. A dry run does not know whether a stored rule has drifted, so it shows the update as planned. `--prune` with `--strategy RELEASE` deletes the rules deployment state records and no file holds, as on every state-backed platform.

### 10. Query validation

| Check | What it does |
|-------|--------------|
| `opentide validate` (offline) | The constraints, and every query under the language's `rule` profile |
| `opentide validate query` (offline) | A rule's queries (`rule`), a hunt or a `.datadog` file (`search`) |
| `opentide validate query --live` | A block's compiled rule to `POST /rules/validation`; a search to Logs Search over the last minute, one event ([golden](../fixtures/platforms/datadog/rule-datadog-threshold-1.0.search.api.json)) |
| `opentide query` | A hunt through Logs Search, cursor-paged, at most 10,000 events |

The live search for the complete fixture's first query, at 2026-11-26T12:00:00Z:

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

### 11. Fixtures

| Fixture | Proves | Tests |
|---------|--------|-------|
| `fixtures/platforms/datadog.yaml` | The minimal block validates | `test_platform_datadog`, `validate.py` |
| `fixtures/valid/rule-datadog-threshold-1.0.yaml` | The complete block; equal to section 2 | `test_rfc_shows_the_complete_block_and_the_goldens`, `test_complete_fixture_sets_every_key` |
| `fixtures/valid/rule-datadog-{count-distinct,new-value,anomaly,impossible-travel}-1.0.yaml` | Each measure and method; `PREVIEW` | `test_goldens_follow_the_spec` |
| `fixtures/platforms/datadog/tenant.toml` | The tenant every golden uses; opentide 1.2.0 accepts it | `test_goldens_follow_the_spec` |
| `fixtures/platforms/datadog/*.create.api.json` | The create bodies; equal to opentide 1.2.0's dry run and to the spec's derivation | `test_goldens_follow_the_spec` |
| `…threshold-1.0.{validate,update,disable,search}.api.json` | The other calls | `test_goldens_follow_the_spec`, `test_spec_examples_match_the_fixtures` |
| `fixtures/invalid/rule-datadog-*.yaml` | One per constraint code, nothing else | `test_invalid_fixtures_report_their_code`, `test_object_fixtures` |
| `fixtures/deployment/valid/…010.json` | A `datadog` binding is a valid shard | `test_deployment_state_fixtures` |
| `fixtures/languages/datadog/` | The language: 8 valid, 17 invalid, one per code and profile | `test_language_datadog` |

### 12. Upgrade

Additive: nothing to do. No existing block or rule changes. A team adopting rules it already has in Datadog writes the block and adds the existing id to the rule's shard, `.opentide/states/deployment/<uuid>.json`, before its first deploy, so the deploy updates the rule instead of creating a second one. There is no importer yet. A rule also managed by Terraform is changed back and forth on every run: remove it from Terraform's state (`terraform state rm`) first. Within `datadog-1.x` every addition is optional; a change of meaning is a new major version, registered beside 1.0 with a migration.

### 13. Differences from opentide's RFC

opentide's RFC (2026-11-26) was the design; 1.2.0 is what shipped, and these specs follow 1.2.0:

| opentide RFC | Shipped, and specified here |
|--------------|-----------------------------|
| `DISABLEMENT`: `PUT` "with `isEnabled: false` and the `version`" | The same, sent alone, unvalidated, and not sent when the rule is already disabled |
| The update compares owned properties | Also writes Datadog's defaults into the update body (`hasOptionalGroupByFields: false`, `groupSignalsBy: []`, `detectIpTransition: false`), so a value set in the console is cleared |
| Failure codes | Adds `datadog_request_failed` for any other answer |
| No query named past `z` | `q26`, `q27`, … |
| An unknown tenant `[platform]` key | 1.2.0 refuses `identifier`, `subschema`, and `flags` under `[platform]`, so the fixture tenant has none |

### 14. Implementation

| Repository | Work | State |
|------------|------|-------|
| opentidehq/opentide | Engine language `opentide-datadog` | [#1902](https://github.com/opentidehq/opentide/pull/1902), merged |
| opentidehq/opentide | Platform: model, constraints, compiler, connector, setup, query, docs | [#1991](https://github.com/opentidehq/opentide/pull/1991), merged; opentide 1.2.0 |
| opentidehq/opentide | Tenant probes for the unresolved questions | [#1918](https://github.com/opentidehq/opentide/issues/1918), open |
| opentidehq/opentide | Check that every platform in the registry has a spec here | follow-up of this RFC |
| opentidehq/vscode-extension | The language in the editor | [opentide#1922](https://github.com/opentidehq/opentide/issues/1922), open |
| opentidehq/skills | A Datadog platform skill, `coverage.json` | with #1991 |
| opentidehq/specifications | This RFC and the specs | [#115](https://github.com/opentidehq/specifications/issues/115) |

## Drawbacks

- The spec follows an implementation that shipped first, so review of the design happened in opentide, not here.
- Precedence, condition syntax, and several accepted forms are unverified on a tenant: the warnings that depend on them could be wrong.
- Validation needs a write-scoped key, and a key that can validate can also delete.
- `PREVIEW` cannot keep a rule quiet: Datadog has no mode that runs a rule without creating signals, and notification rules may still route its signals.

Vendor-surface risks:

| Risk | Mitigation |
|------|------------|
| Datadog changes methods and properties, and has withdrawn `signal_correlation` | The block refuses anything outside its scope; the goldens pin the bodies |
| Rate limits are undocumented | `X-RateLimit-Reset` is honoured, at most three retries, and writes to one tenant are never parallel |
| Promotion may restart a learning period on `new_value` and `impossible_travel` | Open question 10; if confirmed, those methods get no `PREVIEW` deploy |
| Default rules look like ordinary rules | `isDefault` is checked before every write |

## Alternatives

| Alternative | Why not |
|-------------|---------|
| A fourth Lucene dialect for the search syntax | The precedence changes the tree; `@`, `CIDR()`, `**`, and the escapes differ |
| A block that mirrors the API, as Terraform does | Keeps the mixed `options` object and the interdependent aggregation properties, which constraints would have to police |
| Deploy through Terraform | A second tool and state file, and no per-rule strategies or diagnostics |
| VRL as the engine | A log-processing runtime with a large dependency tree, the pipelines' dialect, and no lossless tree; it stays an oracle |
| `signal_correlation` in 1.0 | Datadog refuses new ones |
| Converting community rule sets (Sigma's Datadog backend) | The conversions inherit the converters' bugs; Datadog's published queries are enough to hold the model to |
| A client id (the uuid) as the rule id | Datadog assigns ids and accepts none |

## Unresolved questions

Each is settled by a probe on a trial tenant ([opentide#1918](https://github.com/opentidehq/opentide/issues/1918)), unless noted. The position the specs take meanwhile is given.

1. **Precedence and operators.** Does Cloud SIEM bind AND tighter than OR, and are `&&`, `||`, and `!` operators? *Meanwhile:* AND binds tighter; mixing is the warning `datadog_mixed_boolean`; the symbols are `datadog_symbol_operator`.
2. **The condition grammar.** Parentheses, `==`, and how `&&` and `||` bind in a condition. *Meanwhile:* none of them; mixing is `datadog_condition_mixed`.
3. **The rule id format**, and whether `def-000-` always marks a default rule. *Meanwhile:* the id is text with no pattern; `isDefault` decides.
4. **Limits**: queries and cases per rule, query length, rate limits. *Meanwhile:* no upper bound is checked.
5. **Accepted but undocumented forms** (`*:term`, `_exists_`, open ranges, an unescaped `:`, duration units). *Meanwhile:* each has the language spec's position and warning.
6. **`impossible_travel`**: Datadog's spec says `baselineUserLocations` or `detectIpTransition` must be true, but its own example sets neither. *Meanwhile:* both are optional, as the example.
7. **`new_value` learning methods** other than a duration. *Meanwhile:* only `learningMethod: duration`.
8. **Anomaly defaults** for `bucket`, `learning`, and `tolerance`. *Meanwhile:* left to Datadog when unset.
9. **Learning restarts** on a change of notifications or tags. *Meanwhile:* not handled.
10. **Signals as a data source**: which attribute names the rule that raised a signal. *Meanwhile:* `from: signals` searches with no shortcut.
11. **A separate validation key.** A product decision, not a probe. *Meanwhile:* one key, scoped as above.

## Test plan

With a Datadog trial organisation (any site):

1. Create a service account and an application key with the three scopes; export `DD_API_KEY` and `DD_APP_KEY`.
2. `opentide setup repo --platform datadog`, then copy [tenant.toml](../fixtures/platforms/datadog/tenant.toml) with the organisation's site, and the five valid fixtures into `objects/rules/`.
3. `opentide doctor --live`: the keys are accepted.
4. `opentide validate query --platform datadog --live` on each fixture: every block is valid; on the invalid language fixtures, Datadog's answer is compared with the spec's code.
5. `opentide deploy --dry-run --json`: the bodies equal the goldens; then `opentide deploy`: five rules are created and their ids recorded.
6. Deploy again: every rule is `rule_unchanged`, with no `PUT`. Change a rule in the console and deploy: one `PUT`, and the next deploy is unchanged.
7. Set one rule's status to a `DISABLEMENT` status, then a `DELETION` status: the rule is disabled, then deleted and its id removed.
8. Settle each unresolved question with `POST /api/v2/security_monitoring/rules/test` and sample events that tell the readings apart, and record the answers in [opentide#1918](https://github.com/opentidehq/opentide/issues/1918). A changed answer is a spec minor version.

## References

- Datadog API reference, Security Monitoring: https://docs.datadoghq.com/api/latest/security-monitoring/ (2026-11-26)
- OpenAPI v2: https://github.com/DataDog/datadog-api-client-python/blob/master/.generator/schemas/v2/openapi.yaml (2026-11-26)
- Terraform provider, the `signal_correlation` skip: https://github.com/DataDog/terraform-provider-datadog/blob/master/datadog/tests/resource_datadog_security_monitoring_rule_test.go (2026-11-25)
- Log search syntax: https://docs.datadoghq.com/logs/explorer/search_syntax/
- Creating rules and conditions: https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/create_rule/
- Notification variables: https://docs.datadoghq.com/security/notifications/variables/
- Sites: https://docs.datadoghq.com/getting_started/site/
- API and application keys: https://docs.datadoghq.com/account_management/api-app-keys/
- Rate limits: https://docs.datadoghq.com/api/latest/rate-limits/
- Logs search: https://docs.datadoghq.com/api/latest/logs/
- Detection as code for Cloud SIEM (2025-06-11): https://www.datadoghq.com/blog/detection-as-code-cloud-siem/
- VRL's Datadog search grammar: https://github.com/vectordotdev/vrl/tree/main/src/datadog/search
- opentide's RFC: `docs/internal/rfc-datadog-cloud-siem.md` in opentidehq/opentide ([#1898](https://github.com/opentidehq/opentide/pull/1898))
- Prior RFCs: [0010](0010-deployment-external-ids.md), [0017](0017-graylog-platform.md), [0018](0018-exabeam-platform.md)
- Issue: [opentidehq/specifications#115](https://github.com/opentidehq/specifications/issues/115)
