# RFC 0027: Datadog 1.0 corrections from a live organisation

- **RFC:** 0027
- **Title:** Datadog 1.0 corrections: what a live Cloud SIEM organisation accepts, refuses, stores, and never matches
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-10
- **Accepted:** 2026-12-10. The normative text is:
  - [specs/platforms/datadog-1.0.md](../specs/platforms/datadog-1.0.md) 1.1;
  - [specs/languages/datadog-1.0.md](../specs/languages/datadog-1.0.md) 1.1.
- **Issue:** [#127](https://github.com/opentidehq/specifications/issues/127)
- **Implementation:** opentidehq/opentide [#1918](https://github.com/opentidehq/opentide/issues/1918) (the tenant probes) and [#3408](https://github.com/opentidehq/opentide/issues/3408) to [#3418](https://github.com/opentidehq/opentide/issues/3418), on branch `claude/datadog-live-data-tests-s6423h`.
- **Supersedes in part:** [RFC 0022](0022-datadog-cloud-siem-platform.md), its open questions 2, 3 (in part), 5, and 6, and the decisions this RFC lists.

## Summary

Datadog 1.0 ([RFC 0022](0022-datadog-cloud-siem-platform.md)) was written from Datadog's documentation and API reference, without a tenant. A live organisation on `datadoghq.eu` has since answered every open question RFC 0022 listed, and its answers contradict the 1.0 text in several places. Measured on Datadog's own 1,061 default detection rules converted to Tide objects, `opentide validate` refused 912 of 994 convertible rules and 43 of the rest failed to deploy.

This RFC corrects the Datadog platform spec and the Datadog language spec to what the service does:

- what the block accepts (tag case, `THEN` conditions, parentheses and query-to-query comparisons in conditions, anomaly cases without a condition, named `new_value` queries, the impossible-travel field, a baseline without a duration, the `threshold` learning method);
- what the request sends (no `evaluationWindow` on `new_value`; the anomaly window Datadog stores);
- which query findings are errors, which are warnings, and which are new (forms Datadog accepts but that never match);
- how deploy reads Datadog's errors (409 on a stale version, the nested error body, 403 when Cloud SIEM is not activated).

## Motivation

A spec that refuses what the vendor accepts blocks users from writing the rules they already run, and a spec that accepts what the vendor refuses ships deploy failures. Both happened with 1.0:

| Measured on Datadog's 1,061 default rules (December 2026) | Result under 1.0 |
|---|---|
| Rules whose tags carry upper case (`source:CloudTrail`, `Team:...`) | refused, `datadog_tag` (2,010 tags) |
| Conditions with `THEN` | refused, `datadog_condition` (30 rules) |
| Conditions with parentheses | refused, `datadog_condition` (17 rules) |
| Anomaly cases without a condition | refused, `datadog_condition` (15 rules) |
| `new_value` rules | 43 of 49 deployed rules failed with HTTP 400 (the request sent `evaluationWindow`) |
| Anomaly rules | redeploy reports a change forever (Datadog stores 1800 s whatever is sent) |

The query side had the opposite problem: three forms 1.0 calls errors are accepted by Datadog (`!` as NOT, `<` inside a wildcard), and two it calls warnings are refused by Datadog (`*:term` in a rule, a second unescaped `:` in a value), and five forms it says nothing about are accepted but never match.

## Research

Every statement below was recorded against a live organisation through `POST /api/v2/security_monitoring/rules/validation`, `POST /api/v2/security_monitoring/rules/test`, the rule create, read, update and delete calls, and `POST /api/v2/logs/events/search`. The query verdicts are committed in opentide as `crates/testdata/oracles/datadog/` (83 probes with their rule and Logs Search verdicts and whether each matched a seeded event); opentide's `live_verdicts` test holds the engine to them.

### Query syntax

| Form | Rules | Logs Search | Matches |
|---|---|---|---|
| `a OR b c` | accepted | accepted | AND binds tighter than OR, written or implied |
| `!@a:x`, `a && b`, `a \|\| b` | accepted | accepted | operators; lower-case `and`, `or`, `not` are words |
| `alpha&&beta`, `alpha\|\|beta`, `@a:y&&x` (no spaces) | accepted | accepted | `&&` between free-text words is AND; `\|\|` glued is part of the term; `&&` glued to a value is part of the value |
| `@a:x&&@b:y` | 400 | 400 | — (the second `:` in the value) |
| `*:term` | 400 (`The syntax *: is not supported here`) | accepted | — |
| `@url:http://x:8080/y` (second unescaped colon) | 400 | 400 | `\:` escapes it |
| `@q:*<script*` | accepted | accepted | literal |
| `@port>400` (no colon) | accepted | accepted | never |
| `@port:[443 TO *]` | accepted | 400 (`incomplete range query`) | in rules |
| `@duration:>1s`, `@ip:10.0.0.0/8`, `#tag`, `/regex/`, `"*foo*"`, curly quotes, `evt.name:x` | accepted | accepted | never (the wildcard in a phrase is literal) |
| `@a:x OR y` | accepted | accepted | `y` is free text, not a value of `@a` |

### Rule body

| Fact | Evidence |
|---|---|
| `new_value` refuses `evaluationWindow` | 400 `New value rules do not use evaluation window and it should be omitted` when sent; 204 when omitted or 0. Datadog's own 49 `new_value` rules store 0. |
| `new_value` queries may carry a name | accepted; Datadog's own rules name them |
| `learningMethod: threshold` | accepted with `learningThreshold` 0 or 1 only (`Authorized values are [0, 1]`) |
| Anomaly `evaluationWindow` | any allowed window passes validation; every new anomaly rule is stored with 1800 |
| Anomaly cases | a case without `condition` is accepted; percentiles 0.95, 0.99, 0.995, 0.999 only |
| Impossible travel | `metrics` may name any field; `baselineUserLocations` without a duration is accepted; window 0 is accepted; a case `condition` is 400 `This detection method requires a case without a condition`, as under `new_value` |
| Conditions | accepted: parentheses, `a > b`, unspaced `a>1&&b>1`, one upper-case `THEN`; refused: lower-case `then`, two `THEN`s, `THEN` with window 0, `==`, `!=`, `!`, decimals, negatives, a bare name, an unknown query |
| Every query used | 400 `Query b must be used at least once in a case` |
| Case names | with more than one case, an empty or blank name is 400 `Case name cannot be empty when there are multiple cases`, a repeated one `Case name must be unique`; one unnamed case is accepted |
| Tags | case is kept on the rule (signals lower-case it); refused: a space, `env:`, `:x`, over 200 characters, non-ASCII. `security:` tags are the rule's categories, and may combine: of Datadog's 1,056 rules, 921 carry `security:attack` alone, 30 `security:attack` with another category, 19 another category alone (compliance, anomaly, threat-intel, malware, PUA) and 91 none; opentide derived `security:attack` for the 19 as well |
| Errors | 400 `{"error":{"code","message","details":[{"code","message","target"}]}}`; a stale `version` on update is 409 `ConcurrentModification`; Cloud SIEM not activated is 403 with every scope granted |

## Detailed design

The schema ids do not change: the block stays `platform::datadog::1.0` and the language `datadog`. Every change either accepts what Datadog accepts or refuses what Datadog refuses; no rule that deployed under 1.0 changes meaning. Three keys are added. The [upgrade](#12-upgrade) lists what a 1.0 block may need.

### 1. Affected specs

| Spec | Version | Change |
|------|---------|--------|
| [specs/platforms/datadog-1.0.md](../specs/platforms/datadog-1.0.md) | 1.0 to 1.1 | Block fields, constraints, the condition grammar, the compiled body, deploy failures, error bodies, the drift compare, `--live` on a `.datadog` file |
| [specs/languages/datadog-1.0.md](../specs/languages/datadog-1.0.md) | 1.0 to 1.1 | Profiles mirror the two APIs; `!` is NOT; five new codes, three severities changed; the unverified-behaviour table becomes recorded behaviour |

### 2. Complete block

The block that shows every new form, [rule-datadog-then-1.1.yaml](../fixtures/valid/rule-datadog-then-1.1.yaml):

```yaml
configurations:
  datadog:
    schema: platform::datadog::1.0
    status: PRODUCTION
    queries:
      - name: failed
        query: source:okta @evt.name:user.session.start @evt.outcome:FAILURE
        group_by: ["@usr.email"]
      - name: denied
        query: source:okta @evt.name:user.authentication.auth_via_mfa @outcome.reason:"User rejected Okta push verify"
        group_by: ["@usr.email"]
      - name: success
        query: source:okta @evt.name:user.session.start @evt.outcome:SUCCESS
        group_by: ["@usr.email"]
    detection:
      window: 30m
    cases:
      - name: brute force then success
        condition: (failed > 10 || denied > 3) THEN success > 0
      - name: more failures than successes
        severity: low
        condition: failed > success
    tags: ["Team:Identity"]
```

### 3. Minimal block

Unchanged from 1.0:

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

### 4. Block fields

New and changed fields only; the others are as in 1.0.

| Field | Type | Required | Default | Change |
|-------|------|----------|---------|--------|
| `queries[].location` | string | optional | `@network.client.geoip` | New. `impossible_travel` only: the field whose geolocation is compared. Datadog's own rules use `@network.client.ip` too. |
| `detection.learning_threshold` | integer | optional | — | New. `new_value` only, instead of `learning`: `learningMethod: threshold`, `0` or `1`. |
| `detection.baseline_user_locations` | boolean | optional | whether `learning` is set | New. `impossible_travel` only: the baseline without a duration (`true` alone), or off. |
| `detection.window` | duration | optional | `5m` | `anomaly`: `30m` only. `new_value`: not set. |
| `detection.forget_after` | duration | with `new_value` | — | At least `learning`. |
| `queries[].name` | string | optional | `a`, `b`, … | Allowed on a `new_value` query. |
| `cases[].condition` | string | with `threshold` | — | Parentheses, a query on the right, one `THEN`; optional under `anomaly`; refused under `new_value`. |
| `tags` | list[string] | optional | `[]` | Case kept; a tag may start with a digit; it may not end with `:`. |

### 5. Validation

One block code is new, `datadog_case_name`; what the others check changes:

| Code | 1.1 |
|------|-----|
| `datadog_duration` | Also: `anomaly` `window` other than `30m`. |
| `datadog_window_order` | Also: `max_duration` shorter than `keep_alive`; a `threshold` window of `0` with a `keep_alive` or `max_duration` other than `0`. Not checked against a `new_value` window, which does not exist. One finding per path. |
| `datadog_query_name` | No longer refuses a name on a `new_value` query. |
| `datadog_measure` | Also: `location` outside `impossible_travel`, or blank. |
| `datadog_detection_option` | Also: `window` under `new_value`; `forget_after` shorter than `learning`; `learning_threshold` not `0` or `1`, or with `learning`; `learning` with `baseline_user_locations: false`. |
| `datadog_condition` | The new grammar; whole numbers under `threshold`; the four percentiles under `anomaly`; no condition under `new_value`; `THEN` with window `0`; a query no condition uses, at the query. |
| `datadog_tag` | Case kept; starts with an ASCII letter or digit; does not end with `:`. |
| `datadog_case_name` | New: in a block with more than one case, every case has a non-blank `name`, and no two share one (Datadog: `Case name cannot be empty when there are multiple cases`, `Case name must be unique`). |
| `datadog_condition_mixed` (warning) | Judged per group: parentheses settle it. |

The language's codes, in [specs/languages/datadog-1.0.md](../specs/languages/datadog-1.0.md#diagnostics):

| Code | 1.0 | 1.1 |
|------|-----|-----|
| `datadog_full_text_in_rule` | warning | error: the rule API refuses `*:term` |
| `datadog_unescaped_colon` | warning | error in both profiles, but in a value group of `tags` |
| `datadog_range` | error, warning for mixed brackets | also an error for an open bound under `search` |
| `datadog_unescaped_special` | `!`, `<`, `>` in a term | `!` in a term only; `<` and `>` are literal |
| `datadog_symbol_operator` | `&&`, `\|\|` alone | also `!` as NOT and `&&`, `\|\|` glued in a term |
| `datadog_comparison_without_colon` | — | new, error: `@port>400` never matches |
| `datadog_duration_in_rule` | — | new, warning: a unit never matches in a rule |
| `datadog_cidr_as_value` | — | new, warning: `@ip:10.0.0.0/8` is text |
| `datadog_slash_regex` | — | new, warning: `/…/` is not a regular expression |
| `datadog_or_free_text` | — | new, warning: `@a:x OR y` searches `y` as free text |

### 6. Derived fields

The derived name, severity, message, and tags are as in 1.0, but for the message's strategy line: `- Detection method: new_value.` for `new_value`, which has no window, and a `30m` window for `anomaly`. The derived `security:attack` tag is left out when a block tag already names a `security:` category.

### 7. Request

The `new_value` body sends `evaluationWindow: 0`, as Datadog's own rules store it; `anomaly` sends `1800`; an impossible travel query sends its `location` as `metrics`. [rule-datadog-new-value-threshold-1.1.yaml](../fixtures/valid/rule-datadog-new-value-threshold-1.1.yaml)'s first deploy sends:

```json
{
  "method": "POST",
  "path": "/api/v2/security_monitoring/rules",
  "body": {
    "name": "Okta login from a new ASN",
    "type": "log_detection",
    "isEnabled": true,
    "queries": [
      {
        "name": "asn",
        "query": "source:okta @evt.name:user.session.start @evt.outcome:SUCCESS",
        "dataSource": "logs",
        "aggregation": "new_value",
        "groupByFields": [
          "@usr.email"
        ],
        "distinctFields": [],
        "metrics": [
          "@network.client.geoip.as.domain"
        ]
      }
    ],
    "cases": [
      {
        "name": "",
        "status": "medium",
        "notifications": []
      }
    ],
    "options": {
      "detectionMethod": "new_value",
      "evaluationWindow": 0,
      "keepAlive": 0,
      "maxSignalDuration": 0,
      "decreaseCriticalityBasedOnEnv": false,
      "newValueOptions": {
        "forgetAfter": 30,
        "learningMethod": "threshold",
        "learningThreshold": 1
      }
    },
    "hasExtendedTitle": false,
    "message": "## Goal\nA user logs in to Okta from an autonomous system not seen for them,\nonce one value has been learned.\n\n## Strategy\n- Query `asn` searches logs: `source:okta @evt.name:user.session.start @evt.outcome:SUCCESS`\n- Detection method: new_value.\n- A case.",
    "tags": [
      "source:okta",
      "tactic:ta0001-initial-access",
      "tactic:ta0003-persistence",
      "tactic:ta0004-privilege-escalation",
      "tactic:ta0005-stealth",
      "technique:t1078-valid-accounts",
      "security:attack",
      "opentide_uuid:00000000-0000-4000-8003-000000000131",
      "managed-by:opentide"
    ]
  }
}
```

### 8. Tenant setup

Unchanged. The application key needs the scopes 1.0 lists, and Cloud SIEM must be activated in the organisation: the rules API answers `403` before activation, whatever the key's scopes, and `datadog_tenant_unauthorized`'s message now says so.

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

| Status strategy | 1.1 |
|-----------------|-----|
| `INERT` | Unchanged: no call. |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | Unchanged calls. A stale `version` on the `PUT` is `409` (`datadog_concurrent_modification`), not `401`; a `401` anywhere stops the tenant. The drift compare fills in Datadog's method defaults and skips an `anomaly` rule's `evaluationWindow`, so a redeploy of an unchanged rule sends nothing. A rule created again after it was deleted out of band reports the action `create`. |
| `DISABLEMENT`, `DELETION` | Unchanged calls. |

The plan and the dry run show the same bodies (`deploy --dry-run --json` prints them), and every row of `--json` gains `changed`, the properties that drifted. Refusals report Datadog's reasons from each of its three error bodies, each at the block field its `target` names.

### 10. Query validation

| Check | 1.1 |
|-------|-----|
| `opentide validate` | The `rule` profile follows the rule API's verdicts ([language 1.1](../specs/languages/datadog-1.0.md#profiles)). |
| `opentide validate query --live` | Also on a `.datadog` file, on its own, through Logs Search over the last minute; a `400` is `query_rejected`. |
| `opentide query` | Unchanged, but `--limit` caps at 5,000 as on every platform, and one more event is read to report truncation. |

### 11. Fixtures

- Valid: [rule-datadog-then-1.1.yaml](../fixtures/valid/rule-datadog-then-1.1.yaml), [rule-datadog-new-value-threshold-1.1.yaml](../fixtures/valid/rule-datadog-new-value-threshold-1.1.yaml), [rule-datadog-impossible-travel-location-1.1.yaml](../fixtures/valid/rule-datadog-impossible-travel-location-1.1.yaml), each with a create golden.
- Changed: the `anomaly` fixture drops `window: 15m`; the `new_value` and `anomaly` create goldens send `0` and `1800`; the tag fixture is now [rule-datadog-tag.yaml](../fixtures/invalid/rule-datadog-tag.yaml), a tag with a space, since upper case is valid.
- Language: five new invalid queries, one per new code; the range example uses a byte count instead of a duration.
- `scripts/object_fixtures.py` checks the 1.1 constraints, and `scripts/test_platform_datadog.py` derives every golden from the spec's rules.

### 12. Upgrade

A 1.0 block that validated still validates, but for:

- an `anomaly` block with a `window` other than `30m`: remove it. Datadog stored `30m` whatever was sent, so the rule on the tenant does not change;
- a `new_value` block with a `window`: remove it. Datadog refused such a rule, so it never deployed;
- a `threshold` block with `window: 0` and default signal durations: set `keep_alive: 0` and `max_duration: 0`. Datadog refused such a rule;
- a query that no condition uses: use it, or remove it. Datadog refused such a rule;
- a block with several cases, one of them unnamed or two with one name: name each. Datadog refused such a rule;
- a query that is now an error: `*:term` in a rule, a second unescaped `:` in a value, `@attr>N`. Datadog refused the first two and never matched the third.

## Drawbacks

- Five new language codes and stricter severities make some queries that validated under 1.0 fail. Each of them was refused by Datadog or never matched, so no working rule is lost, but a CI run that passed may fail on an upgrade.
- Fixing the anomaly window at `30m` hides a setting Datadog's API still documents. Datadog's own older rules hold `3600` or `300`; a team that imports one must drop the window.
- The probes are of one organisation on one site (`datadoghq.eu`) in December 2026. Datadog may change its validation without notice; the recorded probes in opentide (`crates/testdata/oracles/datadog/`) and `scripts/engine/oracles/datadog/live.py` make a re-check one command.

## Alternatives

- **Keep the warnings, document the refusals.** Rejected: a warning that the vendor turns into a deploy failure is the worst of both, and opentide's rule is an error exactly where the vendor refuses.
- **Lower-case tags at deploy.** Rejected: Datadog keeps a rule tag's case, its own content uses upper case, and rewriting the tags would make every drift compare of an imported rule fail.
- **Send the anomaly window as written and ignore it in the compare only.** Kept for the compare (an older rule keeps its own value), but the block refuses another value, so the file says what the tenant holds.
- **Model `THEN` as two cases.** Rejected: `THEN` orders two conditions inside one case, and Datadog's own rules use it.

## Unresolved questions

1. Third-party, sequence, signal-correlation, and scheduled rules (`third_party`, `sequence_detection`, `signal_correlation`, `schedulingOptions`, `calculatedFields`) stay outside the block: 62 of Datadog's 1,056 default rules use them. Each needs its own RFC.
2. Which of `&&` and `||` binds tighter in a case condition (RFC 0022, open question 3) was not probed: the warning stays.
3. Whether `{a TO b}` is exclusive in Logs Search as it is in rules was not probed.

## Test plan

- `python -m unittest discover -s scripts -p 'test_*.py'` in this repository: the constraints on every fixture, every golden derived from the spec text, the language fixtures, and this RFC's checklist; with `OPENTIDE` set, the language fixtures run through the binary.
- In opentide: the `live_verdicts` test holds the engine to the 83 recorded probes (an error under a profile exactly when that API refused the query); the ignored `tenant_rules` test runs the engine over a dump of an organisation's rules and fails on any false rejection (0 on Datadog's 1,061 rules); `cargo xtask spec-fields` holds the model's field descriptions to the tables above.
- Live, on a trial organisation: Datadog's 1,056 default rules converted to Tide objects pass `validate`, Datadog's validation endpoint, and a dry run; a deploy, a redeploy that changes nothing, a promotion, a disablement, and a deletion.

## References

- [RFC 0022](0022-datadog-cloud-siem-platform.md): the 1.0 design and its open questions.
- [opentidehq/opentide#1918](https://github.com/opentidehq/opentide/issues/1918): the tenant probes, and the comment with their answers.
- opentidehq/opentide [#3408](https://github.com/opentidehq/opentide/issues/3408) to [#3418](https://github.com/opentidehq/opentide/issues/3418): the findings and their fixes.
- Datadog, [Security Monitoring API](https://docs.datadoghq.com/api/latest/security-monitoring/), [Log Search Syntax](https://docs.datadoghq.com/logs/explorer/search_syntax/).
