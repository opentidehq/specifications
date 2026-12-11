# RFC 0031: Datadog 1.2: third-party, sequence, and scheduled rules, and rule references

- **RFC:** 0031
- **Title:** Datadog 1.2: third-party, sequence, and scheduled rules, calculated fields, and references to other rules' signals
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-11
- **Accepted:** 2026-12-11. The normative text is [specs/platforms/datadog-1.0.md](../specs/platforms/datadog-1.0.md) 1.2.
- **Issue:** [opentide#3414](https://github.com/opentidehq/opentide/issues/3414)
- **Implementation:** opentidehq/opentide, branch `claude/datadog-block-types` (closes #3414).
- **Supersedes in part:** [RFC 0027](0027-datadog-live-tenant-corrections.md), its unresolved question 1.

## Summary

Datadog 1.1 ([RFC 0027](0027-datadog-live-tenant-corrections.md)) left five rule forms outside the block: third-party rules, sequence rules, signal correlation rules, scheduled rules, and calculated fields. Of Datadog's 1,081 default rules (December 2026), 65 use one of them: 57 third-party, 5 sequence, 1 signal correlation, 1 scheduled with calculated fields, and 1 `hardcoded` (Log4Shell).

This RFC adds what Datadog lets an organisation create, measured on a live organisation on `datadoghq.eu` with the validation endpoint and real creates:

- `method: third_party`: root queries, a signal title, a default severity and notification, and cases on a query;
- `method: sequence`: two to ten ordered steps, each a condition over the queries, the next within a set time of the one before;
- `schedule` and `calculated_fields`: a rule run on an RFC 5545 recurrence instead of in real time, with fields computed per event;
- `queries[].rules` on a `from: signals` query: other opentide rules named by UUID, compiled to their Datadog ids from deployment state. This is how a rule correlates other rules' signals, since Datadog refuses to create `signal_correlation` rules.

`hardcoded` and `signal_correlation` are refused with `datadog_method_unsupported`, since Datadog creates neither.

## Motivation

A team that runs Datadog's third-party rules (GuardDuty, CrowdStrike, Okta ThreatInsight findings turned into signals) or a sequence rule cannot keep it as code: the 1.1 block refuses `third_party` and `sequence` with `datadog_method_unsupported`, and has no key for a schedule. Teams that correlate rules' signals have to write a Datadog rule id, which differs per tenant and exists only after a deploy, into the query.

## Research

Probes on 9 to 11 December 2026, on a trial organisation (`datadoghq.eu`, Cloud SIEM active). `POST /api/v2/security_monitoring/rules/validation` answers `204` for a rule it accepts and `400` with the reason and its `target` otherwise. Rules created to see what Datadog stores were deleted after.

### Third-party rules

| Probe | Answer |
|-------|--------|
| `detectionMethod: third_party`, `thirdPartyRuleOptions` {`signalTitleTemplate`, `defaultStatus`, `defaultNotifications`, `rootQueries` [{`query`, `groupByFields`}]}, top-level `thirdPartyCases` [{`name`, `status`, `notifications`, `query`}] | `204` |
| The same without `queries`, without `cases`, or without either | `204`. The created rule stores `queries` (one per third-party case: name `""`, the case's query, `aggregation: none`, `dataSource: logs`, empty `groupByFields` and `distinctFields`) and `cases` (`name`, `status`, `notifications`, no condition), derived from `thirdPartyCases` |
| A `PUT` of a stored third-party rule with `thirdPartyCases` and the derived `queries` and `cases`, or with either one (11 December, live deploy) | `400` `Cannot define both thirdPartyCases and queries or cases. Please only use thirdPartyCases for third party rules.`, at `thirdPartyCases` |
| The same `PUT` without `queries` and `cases`; a create without them | `200`; Datadog derives and stores both again |
| No `rootQueries` | `400` `Invalid third party options. There must be at least one root query` |
| No `defaultStatus`, or one outside the five statuses | `400` |
| No `signalTitleTemplate` | `204` |
| A case with a `condition` | `400` |
| A case with an empty or invalid query; an invalid root query | `400`, `Query filter is invalid`, at the case or `options.thirdPartyOptions.rootQueries[0].query` |
| `evaluationWindow` `0`, `300`, `1800` | `204` (Datadog's rules use `0`, `1800`, and `300`) |
| Unnamed or duplicate third-party case names | `204` |
| `groupSignalsBy` on a field of a root query only | `400` (it is checked against `queries`, which carry no group-by) |
| A schedule on a third-party rule | `204` |

### Sequence rules

| Probe | Answer |
|-------|--------|
| `detectionMethod: sequence_detection`, `evaluationWindow: 0`, `sequenceDetectionOptions` {`steps` [{`name`, `condition`, `evaluationWindow`}], `stepTransitions` [{`parent`, `child`, `evaluationWindow`}]} | `204`; stored as sent, in the order sent |
| One step; no transitions | `400` `Must be at least 2 steps`, `Step transitions cannot be empty` |
| 10 steps (10 queries); 11 | `204`; `400` `Too many queries (10 max allowed)` |
| A transition naming an unknown step | `400` `Step transition parent must be a valid step name` |
| A step parent of two transitions, a step child of two, two roots, a cycle, a step no transition reaches | `400`: only a chain is accepted |
| A step or transition window of `100000` s | `400` `... must be less than 24 hours`; a transition without a window: `400` |
| Duplicate step names | `400` |
| A step condition naming an unknown query, or a decimal | `400`; `THEN` and `&&` are accepted |
| A query no step's condition names | `400` `Query is not referenced in any step` |
| A case condition naming a query instead of a step | `400` `Case condition references an unknown step` |
| A case condition over two steps with `&&` | `204` |
| A case without a condition | `500` |

### Scheduled rules and calculated fields

| Probe | Answer |
|-------|--------|
| `schedulingOptions` {`rrule`: `FREQ=MINUTELY;INTERVAL=1` to `5`, `FREQ=HOURLY;INTERVAL=1`, `FREQ=DAILY;BYHOUR=3;BYMINUTE=0`, `FREQ=WEEKLY;BYDAY=MO`, `timezone`: `UTC` or `Europe/Brussels`} | `204`; `SECONDLY`, `MONTHLY`, `YEARLY`, and `COUNT` too |
| No `timezone`, or an empty one | `400` `The timezone is required for scheduled rules` |
| `timezone: Mars/Base` | `400` `The timezone is invalid for scheduled rules` |
| A bogus rrule; lower case; an `RRULE:` or `DTSTART` prefix | `400` `The RRULE schedule is invalid for scheduled rules` |
| `start: 2027-01-04T00:00:00` | `204`; with a `Z` or a date alone, `400` |
| `start` with `FREQ=MINUTELY;INTERVAL=5` | `400` `Consecutive queries must be at least thirty minutes apart` |
| `evaluationWindow` `1d` under a schedule; `2d` | `400` on `keepAlive` (shorter than the window); `400`, not an allowed duration |
| `new_value` under a schedule without the `new_value` aggregation | `400`, as without a schedule |
| `calculatedFields` [{`name`, `expression`}] without `schedulingOptions` | `400` `Calculated fields are only allowed for Cloud SIEM scheduled rules` |
| The same with a schedule; with an unknown function | `204`; `400` `Invalid calculated field expression: ... Unknown function name nosuchfn` |
| A query on `#name`, `groupByFields` `["#dom"]` | `204` |
| An empty expression | `400`; names `my-dom`, `@dom`, and a duplicate are accepted |
| A `PUT` without `schedulingOptions` on a scheduled rule | `200`, the schedule kept; with `schedulingOptions: null` and `calculatedFields: []`, both cleared |

### Signal correlation, hardcoded, and signal references

| Probe | Answer |
|-------|--------|
| `type: signal_correlation`, queries [{`ruleId`, `aggregation: event_count`, `name`, `correlatedByFields`}] | validation `204`, but `POST /api/v2/security_monitoring/rules` answers `403` `Cannot create signal correlation rules. Create a threshold rule with security signals as a data source instead.` |
| `detectionMethod: hardcoded` | `400` `Cannot create rule with type log_detection & detection method hardcoded`, at `type` |
| A Logs-signals search on `@workflow.rule.id:<id>` | that rule's signals only; `(<id> OR <unknown>)` the same; an unknown id none |
| A `log_detection` rule with a `security_signals` query `@workflow.rule.id:(<id1> OR <id2>) @severity:high` | `204` |

## Detailed design

The schema id does not change: the block stays `platform::datadog::1.0`. Every key is new and optional, so every 1.1 block validates and compiles as before, but for an update body that now clears a schedule (see [request](#7-request)).

### 1. Affected specs

| Spec | Version | Change |
|------|---------|--------|
| [specs/platforms/datadog-1.0.md](../specs/platforms/datadog-1.0.md) | 1.1 to 1.2 | Methods `third_party` and `sequence`; `schedule`, `calculated_fields`, `queries[].rules`, `cases[].query`; five constraint codes; the compiled body, rule references, the update body's defaults, the drift compare |
| [specs/validation.md](../specs/validation.md) | 1.23 to 1.24 | The fixture checker's new codes and fixtures |

### 2. Complete block

A third-party block, [rule-datadog-third-party-1.2.yaml](../fixtures/valid/rule-datadog-third-party-1.2.yaml):

```yaml
configurations:
  datadog:
    schema: platform::datadog::1.0
    status: PRODUCTION
    queries:
      - query: source:guardduty @detail.resource.resourceType:Instance
        group_by: ["@detail.resource.instanceDetails.instanceId"]
    detection:
      method: third_party
      window: 30m
      signal_title: "GuardDuty finding - {{@title}}"
      default_severity: low
      default_notify: [soc]
    cases:
      - name: critical finding
        query: "@detail.severity:[9.0 TO 10.0]"
        severity: critical
        notify: [soc]
      - name: high finding
        query: "@detail.severity:[7.0 TO 8.9]"
        severity: high
    signal:
      keep_alive: 30m
    tags: ["security:threat-intel"]
```

A sequence block, [rule-datadog-sequence-1.2.yaml](../fixtures/valid/rule-datadog-sequence-1.2.yaml):

```yaml
configurations:
  datadog:
    schema: platform::datadog::1.0
    status: PRODUCTION
    queries:
      - name: failed_logins
        query: source:okta @evt.name:user.session.start @evt.outcome:FAILURE
        group_by: ["@usr.email"]
      - name: logins
        query: source:okta @evt.name:user.session.start @evt.outcome:SUCCESS
        group_by: ["@usr.email"]
    detection:
      method: sequence
      steps:
        - name: brute_force
          condition: failed_logins > 10
          window: 1h
        - name: login
          condition: logins > 0
          window: 1h
          within: 2h
    cases:
      - condition: login > 0
    signal:
      group_by: ["@usr.email"]
```

A scheduled block with a calculated field, [rule-datadog-scheduled-1.2.yaml](../fixtures/valid/rule-datadog-scheduled-1.2.yaml):

```yaml
configurations:
  datadog:
    schema: platform::datadog::1.0
    status: PRODUCTION
    queries:
      - name: hostnames
        query: "source:route53 #domain:*.*"
        group_by: ["@network.client.ip", "#domain"]
        count_distinct: "@dns.question.name"
    detection:
      window: 1h
    cases:
      - condition: hostnames > 500
    schedule:
      rrule: FREQ=HOURLY;INTERVAL=1
      timezone: Europe/Brussels
      start: "2027-01-04T00:00:00"
    calculated_fields:
      - name: domain
        expression: lower(@dns.question.name)
```

A block on other rules' signals, [rule-datadog-signal-correlation-1.2.yaml](../fixtures/valid/rule-datadog-signal-correlation-1.2.yaml):

```yaml
configurations:
  datadog:
    schema: platform::datadog::1.0
    status: PRODUCTION
    queries:
      - name: brute_force
        from: signals
        rules: [00000000-0000-4000-8003-000000000110]
        query: "*"
        group_by: ["@usr.email"]
      - name: takeover
        from: signals
        rules: [00000000-0000-4000-8003-000000000141]
        query: "@status:(high OR critical)"
        group_by: ["@usr.email"]
    detection:
      window: 1h
    cases:
      - condition: brute_force > 0 THEN takeover > 0
    signal:
      group_by: ["@usr.email"]
```

### 3. Minimal block

Unchanged from 1.0. The smallest third-party block:

```yaml
configurations:
  datadog:
    schema: platform::datadog::1.0
    status: PRODUCTION
    queries:
      - query: source:guardduty
    detection:
      method: third_party
    cases:
      - query: "@detail.severity:>=7"
```

### 4. Block fields

New fields only; the others are as in 1.1.

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `detection.method` | string | optional | `threshold` | Adds `third_party` (`detectionMethod: third_party`) and `sequence` (`sequence_detection`, named as `anomaly` is for `anomaly_detection`). |
| `detection.signal_title` | string | optional | Datadog's | `third_party` only: `signalTitleTemplate`. |
| `detection.default_severity` | string | optional | derived | `third_party` only: `defaultStatus`, from `response.alert_severity`, else `info`. Required by Datadog, so always sent. |
| `detection.default_notify` | list[string] | optional | `[]` | `third_party` only: `defaultNotifications`, aliases resolved as a case's `notify`. |
| `detection.steps` | list[DatadogStep] | with `sequence` | — | Two to ten steps: `name`, `condition` over queries, `window`, and `within` on every step but the first. |
| `cases[].query` | string | with `third_party` | — | `third_party` only: the case's query. |
| `queries[].rules` | list[string] | optional | — | `from: signals` only: opentide rule UUIDs. |
| `schedule` | DatadogSchedule | optional | — | `rrule`, `timezone`, and an optional `start`. |
| `calculated_fields` | list[DatadogCalculatedField] | optional | — | `name` and `expression`; with `schedule` only. |

Decisions:

- **Third-party queries are the block's `queries`.** A root query is a search with a group-by, which a query already is; `rootQueries` gets the block's `queries` (`query` and `group_by` only). The third-party settings are flat `detection` keys, as each method's settings are.
- **Sequence transitions are the steps' order.** Datadog accepts only a chain, so a list of steps, each with the time it must follow the one before (`within`), says every transition and cannot be wrong. Datadog's transitions on its own five sequence rules are all chains.
- **A rule type is not added.** `signal_correlation` cannot be created; a `log_detection` rule on `from: signals` with `rules` does what it did, and Datadog's message points to that form.
- **References by UUID.** A Datadog id differs per tenant and exists only after a deploy, so the file names the opentide rule and deploy finds the id.

### 5. Validation

Five block codes are new; three change:

| Code | 1.2 |
|------|-----|
| `datadog_method_unsupported` | `third_party` and `sequence` are methods; `hardcoded` is refused with its own message, as is any other value. |
| `datadog_detection_option` | `sequence` sets `steps` and no `window`; the third-party keys only under `third_party`. |
| `datadog_condition` | No case condition under `third_party`; one on every case under `sequence`, naming steps with whole numbers. |
| `datadog_third_party` | New: under `third_party`, a query sets only `query` and `group_by`, every case a non-blank `query`; elsewhere no case has a `query`. |
| `datadog_sequence` | New: two to ten steps, names unique and `[a-z][a-z0-9_]*`, conditions over the queries with whole numbers, every query in a step, `within` on every step but the first. |
| `datadog_schedule` | New: the rrule's form (upper-case `KEY=VALUE` parts, one `FREQ`, known keys once, positive `INTERVAL` and `COUNT`, 30 minutes apart with `start`), an IANA time zone, `start` as `YYYY-MM-DDThh:mm:ss`. |
| `datadog_calculated_field` | New: only with `schedule`; names unique, a letter then letters, digits, `_`, `.`, `-`; expressions not blank. |
| `datadog_rule_reference` | New: `rules` only with `from: signals`, not empty, UUIDs, each once. In the workspace: each names a rule of the workspace with a `datadog` block, other than the rule itself. At deploy and `--live`: each named rule has an id on the tenant. |
| `datadog_severity` | Also `detection.default_severity`. |
| `datadog_case_name` | Not under `third_party`. |

The engine's warning `datadog_calculated_field_in_rule` (`#name` in a rule query) is not reported for a `#name` the block's `calculated_fields` defines. A case's `query` is checked as a rule query.

### 6. Derived fields

Name, severity, and tags are as in 1.1; a third-party rule's `defaultStatus` is derived as a case's severity. The message's strategy lines:

- `- Root query searches logs: ...` for a third-party query, and `- <case>: query ...` for each case;
- `- Step <name>: <condition> over <window>[, within <within> of <previous>].` for each sequence step;
- `- Runs on the schedule <rrule> (<timezone>).` for a scheduled rule.

### 7. Request

The third-party fixture's first deploy sends no `queries` and no `cases`: Datadog derives both from `thirdPartyCases`, and refuses an update that sends either (section 2). The drift compare leaves the two derived properties out ([golden](../fixtures/platforms/datadog/rule-datadog-third-party-1.2.create.api.json)):

```json
{
  "method": "POST",
  "path": "/api/v2/security_monitoring/rules",
  "body": {
    "name": "Amazon GuardDuty findings on EC2 instances",
    "type": "log_detection",
    "isEnabled": true,
    "thirdPartyCases": [
      {
        "name": "critical finding",
        "status": "critical",
        "query": "@detail.severity:[9.0 TO 10.0]",
        "notifications": [
          "@slack-soc-alerts"
        ]
      },
      {
        "name": "high finding",
        "status": "high",
        "query": "@detail.severity:[7.0 TO 8.9]",
        "notifications": []
      }
    ],
    "options": {
      "detectionMethod": "third_party",
      "evaluationWindow": 1800,
      "keepAlive": 1800,
      "maxSignalDuration": 86400,
      "decreaseCriticalityBasedOnEnv": false,
      "thirdPartyRuleOptions": {
        "signalTitleTemplate": "GuardDuty finding - {{@title}}",
        "defaultStatus": "low",
        "defaultNotifications": [
          "@slack-soc-alerts"
        ],
        "rootQueries": [
          {
            "query": "source:guardduty @detail.resource.resourceType:Instance",
            "groupByFields": [
              "@detail.resource.instanceDetails.instanceId"
            ]
          }
        ]
      }
    },
    "hasExtendedTitle": false,
    "message": "## Goal\nEvery Amazon GuardDuty finding on an EC2 instance becomes a signal, its\nseverity taken from GuardDuty's own score.\n\n## Strategy\n- Root query searches logs: `source:guardduty @detail.resource.resourceType:Instance`\n- Detection method: third_party, over a 30m window.\n- critical finding: query `@detail.severity:[9.0 TO 10.0]`\n- high finding: query `@detail.severity:[7.0 TO 8.9]`",
    "tags": [
      "security:threat-intel",
      "source:guardduty",
      "opentide_uuid:00000000-0000-4000-8003-000000000140",
      "managed-by:opentide"
    ]
  }
}
```

A sequence rule sends `evaluationWindow: 0` and the transitions its steps' order says ([golden](../fixtures/platforms/datadog/rule-datadog-sequence-1.2.create.api.json)):

```json
{
  "detectionMethod": "sequence_detection",
  "evaluationWindow": 0,
  "keepAlive": 3600,
  "maxSignalDuration": 86400,
  "decreaseCriticalityBasedOnEnv": false,
  "sequenceDetectionOptions": {
    "steps": [
      {
        "name": "brute_force",
        "condition": "failed_logins > 10",
        "evaluationWindow": 3600
      },
      {
        "name": "login",
        "condition": "logins > 0",
        "evaluationWindow": 3600
      }
    ],
    "stepTransitions": [
      {
        "parent": "brute_force",
        "child": "login",
        "evaluationWindow": 7200
      }
    ]
  }
}
```

A scheduled rule adds `schedulingOptions` and `calculatedFields` after `options`. A `from: signals` query with `rules` sends `@workflow.rule.id:(<id> OR ...) (<query>)`, or the clause alone for `*`. An update of a rule without a schedule sends `schedulingOptions: null` and `calculatedFields: []`: a `PUT` that leaves them out keeps a schedule the rule had.

### 8. Tenant setup

Unchanged.

```toml
[[tenants]]
name = "datadog-eu"
strategies = ["RELEASE"]
[tenants.setup]
site = "datadoghq.eu"
api_key = "$DD_API_KEY"
app_key = "$DD_APP_KEY"
tags = ["managed-by:opentide"]
```

### 9. Deploy lifecycle

| Status strategy | 1.2 |
|-----------------|-----|
| `INERT` | Unchanged: no call. |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | Unchanged calls for every new form: validation, then a create whose id is recorded in deployment state, or a `GET` and, on drift, a `PUT`. A third-party, sequence, or scheduled rule is updated in place, never created again. Rules named by another's `rules` are sent first; a named rule with no id on the tenant fails the rule that names it with `datadog_rule_reference` before any request. The drift compare covers `thirdPartyCases`, `schedulingOptions`, and `calculatedFields`, and leaves out a third-party rule's derived `queries` and `cases`. |
| `DISABLEMENT`, `DELETION` | Unchanged calls. |
| Unconfirmed create | A create with no answer, or a `5xx`, is looked for by its `opentide_uuid` tag among the organisation's custom rules: one match records that id (`datadog_create_confirmed`), none sends the create once more, several fail the rule (`datadog_rule_duplicated`) and record nothing. The id goes into deployment state through the same write as any create's. |
| Concurrency | At most four rules of a tenant are on the wire at once; results, logs, and deployment-state writes follow the plan's order, and a rule sent with one that stops the tenant still has its state written. |

The plan and the dry run show the same bodies (`deploy --dry-run --json` prints them); a dry run shows each referenced id as `<rule:<uuid>>`.

### 10. Query validation

| Check | 1.2 |
|-------|-----|
| `opentide validate` | Also each case `query` (profile `rule`); `#name` of a calculated field is no warning. |
| `opentide validate query --live` | Compiles the rule as deploy does, `rules` resolved from the tenant's deployment state. |
| `opentide query` | Unchanged. |

### 11. Fixtures

- Valid, each with a create golden: [rule-datadog-third-party-1.2.yaml](../fixtures/valid/rule-datadog-third-party-1.2.yaml) (and an update golden), [rule-datadog-sequence-1.2.yaml](../fixtures/valid/rule-datadog-sequence-1.2.yaml), [rule-datadog-scheduled-1.2.yaml](../fixtures/valid/rule-datadog-scheduled-1.2.yaml), [rule-datadog-signal-correlation-1.2.yaml](../fixtures/valid/rule-datadog-signal-correlation-1.2.yaml).
- Invalid, one per new code: `rule-datadog-third-party-case-query.yaml`, `rule-datadog-sequence-one-step.yaml`, `rule-datadog-schedule-timezone.yaml`, `rule-datadog-calculated-field-unscheduled.yaml`, `rule-datadog-rules-not-signals.yaml`; the `datadog_method_unsupported` fixture is now `rule-datadog-method-hardcoded.yaml`.
- Changed: the threshold update golden adds `schedulingOptions: null` and `calculatedFields: []`.

### 12. Upgrade

Every 1.1 block validates and compiles to the same create body. The first redeploy of a rule after the upgrade may report a change only if the rule has a schedule on the tenant that the block does not hold: opentide now clears it. A query that matched a rule's signals by a Datadog id written into it keeps working; `rules` is the way to name an opentide rule.

## Drawbacks

- Sequence rules are chains only. If Datadog later accepts branching transitions, `within` cannot say them and the block needs an explicit transition list.
- References depend on deployment state: a rule deployed to a tenant by hand, or by another workspace, has no id for `rules` to read.
- The probes are of one organisation on one site. Datadog's limits (ten queries, 24 hours) may change; the block checks only the forms Datadog refused, and leaves expressions and counts to the validation endpoint.

## Alternatives

- **An explicit `transitions` list.** Rejected: only a chain is accepted, so the list could only repeat the steps' order, or be wrong.
- **A `signal_correlation` rule type.** Rejected: Datadog validates it but refuses to create it (`403`).
- **Datadog rule ids in `rules`.** Rejected: an id differs per tenant and changes when a rule is created again; a Datadog default rule's id is written in the query as it is.
- **Third-party root queries under `detection`.** Rejected: they are searches with a group-by, as the block's queries are, and the editor's query checks apply to them as written.

## Unresolved questions

1. Whether a reference cycle (two rules on each other's signals) should be refused offline; today the rules keep their usual order and the second fails if the first has no id yet.
2. Whether Datadog's calculated-field expression syntax should be checked offline; the validation endpoint checks it today.

## Test plan

- `python -m unittest discover -s scripts -p 'test_*.py'` in this repository: the five new constraints on every fixture, every golden derived from the spec's rules, and this RFC's checklist.
- In opentide: unit tests per code, the compiler against these goldens, the connector's drift compare (a redeploy of each new form is unchanged), deploy tests that a third-party, a sequence, and a scheduled rule each record their id on create and are updated, not created again, on redeploy, and reference resolution (order in one run, no id, dry run, `--live`); `cargo xtask spec-fields` holds the model's descriptions to the spec.
- Live, on the trial organisation: one rule of each form through `validate --live`, a deploy, a redeploy that changes nothing, and a deletion; Datadog's default rules converted to Tide objects and validated.

## References

- [RFC 0022](0022-datadog-cloud-siem-platform.md) and [RFC 0027](0027-datadog-live-tenant-corrections.md): the 1.0 design and its corrections.
- [opentidehq/opentide#3414](https://github.com/opentidehq/opentide/issues/3414): the missing rule forms.
- Datadog, [Security Monitoring API](https://docs.datadoghq.com/api/latest/security-monitoring/), [RFC 5545](https://www.rfc-editor.org/rfc/rfc5545) section 3.3.10 (recurrence rules).
