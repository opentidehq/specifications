# RFC 0023: Backtesting and alert budgets

- **RFC:** 0023
- **Title:** Backtesting and alert budgets
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-03, first drafted in opentidehq/opentide as `docs/internal/rfc-backtest-alert-budgets.md` ([opentide#2568](https://github.com/opentidehq/opentide/pull/2568), closed in favour of this RFC)
- **Revised:** 2026-12-04, after a full review: a simpler `backtest.toml`, corrected platform facts, and the implementation detail moved to an appendix ([Appendix C](#appendix-c-changes-from-the-first-draft))
- **Issue:** [opentidehq/specifications#118](https://github.com/opentidehq/specifications/issues/118)
- **PR:** [opentidehq/specifications#119](https://github.com/opentidehq/specifications/pull/119) (first draft), [opentidehq/specifications#120](https://github.com/opentidehq/specifications/pull/120) (revision)
- **Related:** [RFC 0010](0010-deployment-external-ids.md) (deployment state, which calibration reads), the platform RFCs [0007](0007-elastic-security-platform.md), [0014](0014-sysdig-falco-platform.md) to [0019](0019-google-secops-yara-l.md), [0021](0021-defender-graph-beta-detection-rules.md) and [0022](0022-datadog-cloud-siem-platform.md) (the blocks whose schedules and alert models this reads)
- **Implementation:** opentidehq/opentide, to be tracked once accepted: the `opentide backtest` command, MCP `backtest_rule`, SDK `Connection.backtest`

This RFC is a **draft**. It changes no spec, fixture or schema. On acceptance, the specs it names in [Affected specs](#1-affected-specs) land with their fixtures, `SPECS.md` and `CHANGELOG.md`.

Research was done on 2026-12-03 against:

- the vendors' public documentation and API references for the fourteen built-in platforms;
- vendor source code where the documentation is silent (Kibana's `run_rule_preview.ts`, Graylog's
  `EventProcessorExecutionJob` and `AggregationEventProcessor`);
- opentide's own connectors and platform models at `153fc42`. The revision rechecked every block
  field it names against opentide's platform models.

A fact the public sources did not settle is marked **(unverified)**. Each is listed with the probe
that settles it in [Unresolved questions](#unresolved-questions).

## Summary

A rule that passes `validate` can still flood a SOC. Today the first measure of a rule's noise is
production: it deploys, it fires, someone tunes it. This RFC moves that measure into the pull request.

- **`opentide backtest`** replays each changed rule on the tenants it deploys to, over the last 14
  whole UTC days by default, and counts the **alerts** it would have raised, not the rows its query
  returns. It reproduces the rule's schedule (run frequency, lookback, ingestion delay), its trigger
  threshold, its per-run caps, its grouping and deduplication, and its suppression state across
  runs.
- **Alert budgets**, borrowed from SRE error budgets, set how many alerts a rule may raise on a
  tenant: `daily_mean` (the mean per day over the window) and `daily_peak` (the busiest day).
  `backtest.toml` holds one default `[budget]` and any number of `[[overrides]]` scoped by platform,
  tenant, rule, severity, status or flags. Overrides apply top to bottom, as in `.gitattributes`.
- **The gate.** In CI, a rule over budget fails the check once `breach = "error"`. The bundled
  default is `"warning"`, so the gate is opt-in. A rule passes over budget only through an
  **exception**: an entry with a reason, an owner and an expiry date at most 90 days out, merged
  before the rule change, from the trusted configuration.
- **Adoption is safe.** A rule that is already over budget on the base branch is
  **grandfathered**: a change to it fails only if it makes the rule noisier. A change that leaves
  every tenant's compiled rule identical (a description, a tag) is not backtested at all.
- **Fidelity is reported, never implied.** Each result says how it was measured:
  - `native`: the vendor's own engine replays the rule (Elastic, Google SecOps; Datadog opt-in).
  - `replayed`: opentide replays the schedule run by run (Sentinel, Defender, Splunk, CrowdStrike,
    Graylog, Exabeam).
  - `sampled`: a replay that sampled runs under the cost bound, with an interval.
  - `estimated`: a streaming rule approximated by one search plus client-side grouping
    (SentinelOne, Carbon Black, Datadog without the opt-in).
  - `unsupported`: there is no history to replay (HarfangLab, Sysdig, Bitdefender).

  A count known to be too low (truncated, aborted, partial) is a lower bound and fails closed.
- **Accuracy is measured, not assumed.** For rules already deployed, the platform's alert store is
  ground truth. `opentide backtest --calibrate` compares the backtest of each deployed rule with the
  alerts it actually raised over the same window, per platform and fidelity. Teams turn the gate on
  per platform when the calibration report is good enough for them.

The smallest configuration that turns the gate on:

```toml
# .opentide/configurations/backtest.toml
[budget]
breach = "error"   # a rule over 5 alerts a day, or 25 on any day, fails the pull request
```

```text
opentide backtest --changed --platform sentinel --format markdown
```

```text
rule                          tenant         fidelity  mean/day  peak  budget  vs base   status
Suspicious LSASS access       sentinel-prod  replayed       3.4    11  5 / 25  new       within
Rare parent of rundll32       sentinel-prod  replayed      41.2    97  5 / 25  +38.0     over
Brute force against Entra ID  sentinel-prod  replayed       0.0     0  5 / 25  0.0       no_data
```

## Motivation

**Alert volume is a property of the rule and the tenant, and nothing measures it before deploy.**
`validate` checks that a rule is well formed. `validate query --live` checks that its query runs.
Neither says whether a rule raises 2 alerts a week or 2,000 a day. The answer depends on the
tenant's data, the rule's schedule and the platform's alerting semantics, which differ more than
detection engineers expect:

- a Sentinel rule in `AlertPerResult` mode raises up to 150 alerts per run, the 150th a summary;
- a Defender custom detection deduplicates alerts across overlapping runs on identical entities;
- Elastic dedupes overlapping lookbacks by document, but not for ES|QL results without `_id`;
- Graylog with a lookback longer than its interval raises one event per log line per hop;
- Datadog folds matches into an open signal for as long as they keep arriving within `keep_alive`.

The same query, then, gives different alert counts on different platforms. A count of rows is not
a count of alerts.

**Vendors are converging on the idea, one console at a time.** Splunk ES 8 has a detection
"Test panel" that estimates findings; Sentinel's wizard simulates results; Elastic previews rules;
Google SecOps has retrohunts and test rules; Datadog has historical jobs; SentinelOne simulates
seven days; Panther replays data. Each one is a button in its own console. None of them is a
pull-request check, none is portable across platforms, and few have an API. opentide already
authenticates to every tenant, already knows how a rule routes to its tenants, and already has a
parser for every query language. Those are the three things a cross-platform backtest needs.

**Error budgets gave SRE a way to say "no" to a change with a number.** An alert budget does the
same for detection engineering:

| SRE | Detection engineering |
|-----|-----------------------|
| SLO: 99.9% availability | Alert budget: ≤ 5 alerts a day for this rule on this tenant |
| Error budget remaining | Headroom: budget − backtested rate |
| Burn rate | Backtested alerts a day ÷ budget |
| Error budget policy: freeze releases when spent | CI gate: a change over budget does not merge |
| Policy exception, signed off | `[[exceptions]]` entry, reviewed, with an expiry |
| Post-release monitoring | Calibration: backtest of the deployed version against its real alerts |

## Detailed design

### 1. Affected specs

This draft edits no spec. On acceptance, these land in one PR with their fixtures:

| Path | Change |
|------|--------|
| `specs/backtest.md` (new, 1.0) | `backtest.toml` (4): its tables, keys, types and defaults; conditions; resolution; exceptions; grandfathering. What is measured (5): the window, the schedule and alert model, what counts as an alert, fidelity, completeness. The result model, its statuses and the exit codes (6, 7). |
| `specs/configuration.md` | `backtest.toml` joins the overridable configuration files, with its bundled default. A third merge exception beside `sharing.toml`: `[[overrides]]` and `[[exceptions]]` merge by `name` (4.7). `[tenants.backtest]` credentials in platform configuration (9). |
| `specs/platforms/index.md` | A `backtest` capability per platform: the best fidelity it offers, beside deploy, the tenant check and `opentide query` (Appendix A). |
| `specs/validation.md` | The codes of 4.8. |
| `SPECS.md`, `CHANGELOG.md` | The new spec and the minor bumps above. |

- **Schema IDs.** No `metadata.schema` changes. No object, platform block or vocabulary changes:
  the backtest reads blocks as they are.
- **Fixtures.** `fixtures/valid/configuration/backtest.toml` (the complete file of 4.2) and
  `fixtures/invalid/configuration/backtest-*.toml`, one per validation code; `scripts/validate.py`
  learns the file.

The normative core that `specs/backtest.md` states, in RFC 2119 terms:

- An implementation MUST NOT create a rule, alert, detection, event or notification on a tenant
  while backtesting. The only exceptions are the per-tenant opt-ins this RFC names:
  `allow_persisting` (SecOps retrohunts) and `native_jobs` (Datadog historical jobs) (9).
- A backtest of a rule on a tenant MUST use the block and query text the deploy sends that tenant,
  after its modifiers and exclusions.
- Every result MUST carry its fidelity, its effective window and its status.
- A result whose count is known to be too low MUST be reported as a lower bound (`lower_bound:
  true`). A lower bound within budget MUST NOT be reported as `within`.
- Budget resolution MUST follow 4.4: the result depends only on the configuration and the rule,
  never on the order in which files or rules are read.
- In CI, budgets and exceptions MUST be read from the trusted (base-branch) configuration.
- An exception MUST have `reason`, `owner` and `expires`, and `expires` MUST NOT be more than
  `max_exception_days` after the date it is validated.
- A result where the platform would deactivate the rule (`would_deactivate`) MUST fail, whatever
  the budget, and MUST NOT be excepted.

### 2. Terminology

| Term | Meaning |
|------|---------|
| **Backtest** | Replaying a rule over a past window on one tenant to count the alerts it would have raised. Read-only: it never raises a real alert. |
| **Window** | `[from, to)` in UTC, whole days. A run belongs to the window when its run time falls in it (5.2). |
| **Run** | One scheduled execution of a rule: a run time `t`, reading `[t − delay − lookback, t − delay)`. |
| **Alert model** | How a platform turns one run's results into alerts: per run or per result, threshold, per-run cap, deduplication across runs, suppression, guardrail (5.4). |
| **Fidelity** | How faithfully a result reproduces the platform: `native`, `replayed`, `sampled`, `estimated`, `unsupported` (5.7). |
| **Budget** | The limits a rule must stay within on a tenant: `daily_mean`, `daily_peak`, `increase` (4.3). |
| **Override** | A `[[overrides]]` entry: budget keys that apply to the rules and tenants its `conditions` match (4.4). |
| **Exception** | A reviewed, expiring budget for one rule, with a reason and an owner (4.5). |
| **Grandfathered** | A changed rule already over budget on the base branch, held to "no worse" instead of to the budget (4.6). |
| **Calibration** | Comparing the backtest of a deployed rule with the alerts the platform actually raised over the same window (10.3). |

### 3. Scope

**In 1.0:**

- `opentide backtest` for one rule, a set of rules, or the rules a change touches (`--changed`),
  with a base-branch comparison.
- The schedule and alert model of every built-in platform's block, extracted offline.
- `--plan`, an offline dry run with no tenant: runs, queries, retention needed, and the budget that
  applies with where each key came from.
- Native backtests on Elastic and Google SecOps. Replay on Sentinel, Defender, Splunk, CrowdStrike,
  Graylog and Exabeam. Estimates on SentinelOne, Carbon Black and Datadog; Datadog's historical jobs
  behind an opt-in.
- `backtest.toml`: the default budget, overrides, exceptions, gate levels.
- The CI step in `opentide setup ci` (GitHub, GitLab, Azure); JSON, Markdown and SARIF output.
- `--calibrate` against each platform's alert store, as a report.

**Out of 1.0:**

- **Pools**, budgets on the sum of many rules' alerts (a tenant's whole queue). They need a
  baseline of every rule's rate, refreshed on a schedule, which generated pipelines do not have
  today. See [Future possibilities](#future-possibilities).
- **Incident counts.** Incident grouping is reported where the alert store exposes it, but budgets
  count alerts (unresolved question 4).
- **Splunk finding-based (risk) detections.** They need every upstream event-based detection
  backtested first.
- **Forecasting.** A backtest measures the past; it does not model growth in log volume.
- **Plugin platforms.** A plugin may implement the backtest hook later (Appendix B).
- **HarfangLab, Sysdig and Bitdefender rules:** no queryable history of what they match.

### 4. `backtest.toml`

A new configuration file, `.opentide/configurations/backtest.toml`, with a bundled default, a
typed model, a JSON Schema and checks in `validate`. It has four tables. Every key has a default,
so a file only states what differs.

| Table | Answers | Who changes it |
|-------|---------|----------------|
| `[backtest]` | What is measured: the window and the cost bounds. | Rarely: the platform team. |
| `[budget]` and `[[overrides]]` | How many alerts a rule may raise, and what a breach does. | The SOC that owns the queue. |
| `[gate]` | What a result that could not be measured properly does. | Rarely. |
| `[[exceptions]]` | Which rule may exceed its budget, why, and until when. | Budget owners, one pull request each. |

#### 4.1 The minimal file

The bundled default measures and reports, and fails nothing on volume. Turning the gate on is one
key:

```toml
[budget]
breach = "error"
```

With it, every rule on every tenant gets the bundled budget: a mean of 5 alerts a day and no more
than 25 on any day.

#### 4.2 The complete file

Every key, with the bundled default where the comment says `default`:

```toml
[backtest]
window = "14d"                 # default; whole UTC days
min_window = "3d"              # default; less data than this (a new tenant) is incomplete
settle = "1h"                  # default; the window ends at the last UTC midnight at least 1h ago
measure_as = "release"         # default; "release" | "current" (5.1)
max_queries_per_rule = 200     # default; per tenant, then runs are sampled (5.6)
timeout = "30m"                # default; for the whole command; what has not finished is incomplete

[budget]                       # every rule on every tenant, unless an override says otherwise
daily_mean = 5                 # default; mean alerts a day over the window
daily_peak = 25                # default; alerts on the busiest UTC day
increase = { percent = 50, per_day = 1 }  # not set by default; vs the base branch, breached only when both are
breach = "warning"             # default; "error" | "warning" | "info" | "off"
grandfather = true             # default; a rule already over budget may change if it gets no worse (4.6)

[gate]
incomplete = "error"           # default; the count is a lower bound and within budget
no_data = "warning"            # default; the rule's source had no events in the window
unsupported = "warning"        # default; no backtest for this platform or rule type
unreachable = "error"          # default; a tenant could not be queried
expired_exception = "error"    # default; a changed rule's exception has expired
max_exception_days = 90        # default

# Overrides apply top to bottom; each sets only the keys it names. Broad first, specific last.

[[overrides]]
name = "informational"
conditions = { severity = ["Informational"] }
breach = "off"                 # not triaged: measured and reported, never gated

[[overrides]]
name = "precise-high"
conditions = { severity = ["High", "Critical"] }
daily_mean = 2
daily_peak = 10

[[overrides]]
name = "emea-splunk"
conditions = { platforms = ["splunk"], tenants = ["splunk-soc-emea"] }
daily_mean = 10
daily_peak = 40

[[overrides]]
name = "estimates-warn"
conditions = { platforms = ["sentinel_one", "carbon_black_cloud"] }
breach = "warning"             # gate replayed platforms, only warn on estimated ones

[[exceptions]]
name = "DET-1432"
rule = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"
tenants = ["sentinel-prod"]    # optional; every tenant when absent
daily_mean = 60                # the budget while the exception lasts; or `waive = true`
daily_peak = 150
reason = "Noisy by design during the Entra ID migration; automated triage closes 95%."
owner = "soc-detection"
expires = 2027-01-15
```

#### 4.3 Keys

**`[backtest]`**

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `window` | duration, whole days | `"14d"` | Length of the window (5.2). `--window` overrides it. |
| `min_window` | duration, whole days | `"3d"` | When retention or a tenant's age leaves less data than this, the result is `incomplete`. |
| `settle` | duration | `"1h"` | How long after midnight UTC a day counts as complete, so late data has landed. |
| `measure_as` | `"release"` or `"current"` | `"release"` | Measure each rule on the tenants, and with the block, its release would deploy, or as its current status deploys it (5.1). |
| `max_queries_per_rule` | integer ≥ 1 | `200` | Queries per rule per tenant before runs are sampled (5.6). |
| `timeout` | duration | `"30m"` | Wall-clock bound for the whole command. Results not finished by then are `incomplete` (`timed_out`). |

**`[budget]`, and the same keys in `[[overrides]]` and `[[exceptions]]`**

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `daily_mean` | number ≥ 0 | `5` | Mean alerts a day over the effective window. |
| `daily_peak` | integer ≥ 0 | `25` | Alerts on the busiest whole UTC day. Catches a bursty rule that a mean hides. MUST be ≥ `daily_mean` once resolved. |
| `increase` | table: `percent` (number), `per_day` (number) | not set | Rise of `daily_mean` over the rule's base-branch version on the same tenant and window. Breached only when the rise exceeds every limit set, so a small base (0.07 → 0.2 a day) does not flap. Not checked for a new rule. |
| `breach` | `"error"`, `"warning"`, `"info"` or `"off"` | `"warning"` | The level of a result over this budget, in lint's vocabulary. `"off"` still measures and reports. |
| `grandfather` | boolean | `true` | Hold a rule that is already over budget on the base branch to "no worse" (4.6). |

A key not set and with no default (`increase`) is not checked. Durations are written `"30m"`,
`"1h"`, `"14d"`.

**`[[overrides]]`**

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `name` | string | yes | Unique in the file. Names the override in reports and merges it across layers (4.7). |
| `conditions` | table | yes | Which rules and tenants it applies to (below). |
| budget keys | as above | at least one | The keys it sets. |

**`conditions`**, shared with `[[modifiers]]` in platform configuration, which already has
`status`, `flags` and `tenants` with these meanings:

| Key | Type | Matches |
|-----|------|---------|
| `platforms` | list of platform ids | The result's platform. |
| `tenants` | list of tenant names | The result's tenant, on any platform unless `platforms` narrows it. |
| `rules` | list of rule UUIDs | The rule. |
| `severity` | list of `Informational`, `Low`, `Medium`, `High`, `Critical` (exact case) | The rule's displayed severity. |
| `status` | list of status names (`DEVELOPMENT`, `PRODUCTION`, …) | The block's status. |
| `flags` | list of flags | Any one of the listed flags on the block. |

A condition matches when every key it sets matches, and a key matches when any of its values
does. A `conditions` table with no key is an error, not a match-all: `[budget]` is the match-all.

**`[gate]`**

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `incomplete` | level | `"error"` | A lower bound that is within budget (5.8). A lower bound already over budget is `over`. |
| `no_data` | level | `"warning"` | The rule's source had no events in the window, so zero alerts proves nothing. |
| `unsupported` | level | `"warning"` | No backtest exists for the platform or the rule's type. |
| `unreachable` | level | `"error"` | A tenant could not be queried: credentials refused, network, platform error. |
| `expired_exception` | level | `"error"` | A changed rule's exception has expired. |
| `max_exception_days` | integer, 1–365 | `90` | The furthest `expires` may be from the day it is validated. |

`would_deactivate` has no key: it is always an error (5.4).

**`[[exceptions]]`**

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `name` | string | yes | Unique in the file; a ticket id works well. |
| `rule` | rule UUID | yes | One rule. An exception never covers a condition. |
| `tenants` | list of tenant names | no | Narrows it to these tenants. |
| budget keys, or `waive = true` | | one of | The budget while it lasts, or no limit at all. A waived rule is still measured and reported. |
| `reason` | string | yes | Why the volume is acceptable. |
| `owner` | string | yes | Who answers for it. |
| `expires` | date | yes | The last day it applies, at most `max_exception_days` away. |

#### 4.4 Which budget applies

Each rule × tenant result gets one budget:

1. Start from `[budget]`.
2. Apply every `[[overrides]]` entry whose `conditions` match, **in file order**. Each sets the keys
   it names and leaves the others as they are. When two matching entries set the same key, the
   later one wins.
3. Apply the rule's exception for that tenant, if there is one that has not expired, the same way.

This is the rule `.gitattributes` and `.editorconfig` follow, so it reads top to bottom: put broad
overrides first and specific ones last. In 4.2, a High-severity Splunk rule on `splunk-soc-emea`
gets `daily_mean = 10` and `daily_peak = 40`, because `emea-splunk` comes after `precise-high`; put
`precise-high` last to make severity win instead.

Two exceptions that match the same rule and tenant are an error (`backtest_exception_overlap`).

Every result records where each key came from (`budget.from`), and `opentide backtest --plan`
prints it without a tenant:

```text
Rare parent of rundll32 on splunk-soc-emea
  daily_mean  10       override emea-splunk  (precise-high set 2, overridden)
  daily_peak  40       override emea-splunk
  increase    not set
  breach      error    [budget]
```

#### 4.5 Exceptions

An exception is a budget for one rule (on some tenants, or all) with a reason, an owner and an
expiry. It is how a rule that is noisy by design merges.

- **It lands first.** In CI, budgets and exceptions come from the trusted configuration, the
  default branch's copy that `opentide setup ci` restores before any credential is used
  (`trusted_config`). A pull request therefore cannot raise its own budget. An exception that the
  same pull request adds is reported as `excepted_pending`, at the `breach` level, so the check
  still fails. Merge the exception on its own first, through a pull request that `CODEOWNERS` on
  `backtest.toml` routes to the budget's owners, then re-run the rule's check.
- **It expires.** `expires` is a date at most `max_exception_days` after the day `validate` checks
  it (`backtest_exception_too_long`). Checking against the current date, not a commit date, keeps
  the bound honest: a commit date is the author's to set, and absent from a shallow clone.
- **Expiry is visible without turning trunk red.** `validate` reports an expired exception as a
  warning (`backtest_exception_expired`). The backtest applies `[gate] expired_exception` only to
  the rules it measures, so an expired exception fails the next pull request that changes that
  rule, not every pull request.
- `would_deactivate` cannot be excepted.

#### 4.6 Adopting the gate on an existing catalogue

A catalogue that turns the gate on already has noisy rules. Two rules keep it from blocking every
unrelated edit:

- **Unchanged rules are not measured.** When the block and query text the deploy would send a
  tenant are byte-identical on the base and the head, that tenant's result is `unchanged`: no query
  is sent and nothing is gated. Editing a rule's description, tags or references costs nothing.
- **Grandfathering.** With `grandfather = true` (the default), a changed rule whose base version is
  already over its budget on a tenant is held to "no worse": its head version passes when its
  `daily_mean` and `daily_peak` are each no higher than the base's, over the same window. The
  result is `grandfathered`, reported at most as a warning, with the gap to the budget. `increase`,
  when set, still applies. A team that wants every touched rule brought under budget sets
  `grandfather = false`, globally or in an override.

A rule whose change retires it (its status now maps to `DISABLEMENT` or `DELETION`, or its file is
deleted) is `retired`: reported with its base rate as a negative change, never gated.

#### 4.7 Layers and trust

`backtest.toml` follows [configuration.md](https://github.com/opentidehq/specifications/blob/main/specs/configuration.md):
the bundled default, then the workspace's file, then a parent instance's; tables merge key by key.
`[[overrides]]` and `[[exceptions]]` merge by `name`, as `sharing.toml`'s arrays do: an entry with a
name already present replaces it in place, and a new name is appended. A workspace that adds one
override therefore keeps everything above it. The bundled default ships `[backtest]`, `[budget]` and
`[gate]` with the defaults of 4.3, and no overrides or exceptions.

The trusted configuration covers the whole `.opentide/configurations` directory, platform files
included. A pull request that changes a tenant's modifiers, exclusions or routing is backtested
with the base branch's, so the change's own effect on volume is not measured until it merges. The
report says so when the pull request touches `.opentide/configurations/` (unresolved question 2).

`opentide deploy` never reads `backtest.toml`. The budget is a review gate, not a deploy gate.

#### 4.8 Validation

`validate` checks the file, and `backtest` refuses to run on a file that fails (exit 2).

| Code | Level | When | Failing example |
|------|-------|------|-----------------|
| `backtest_unknown_key` | error | A key the tables above do not have. | `[budget] alerts_per_day = 5` |
| `backtest_unknown_selector` | error | A condition names a platform, tenant, status, flag or severity value that does not exist, or a rule UUID absent from the catalogue. | `conditions = { severity = ["high"] }` |
| `backtest_empty_conditions` | error | An override with no `conditions`, or an empty one. | `conditions = {}` |
| `backtest_duplicate_name` | error | Two overrides, or two exceptions, with one `name` in one file. | |
| `backtest_peak_below_mean` | error | A resolved budget, for some rule and tenant, has `daily_peak < daily_mean`. Names the override or exception that set the larger mean. | an exception with `daily_mean = 60` and no `daily_peak`, under the bundled `daily_peak = 25` |
| `backtest_exception_incomplete` | error | An exception without `reason`, `owner`, `expires`, or without budget keys or `waive`. | |
| `backtest_exception_too_long` | error | `expires` more than `max_exception_days` after today (UTC). | `expires = 2028-01-01` |
| `backtest_exception_overlap` | error | Two exceptions match the same rule and tenant. | |
| `backtest_exception_expired` | warning | `expires` is before today (UTC). | |

### 5. Measuring a rule

#### 5.1 Which rules and tenants

- `--changed` selects the rules whose files the change touches, against the merge base, as
  `validate query --live --changed` does.
- Each rule is measured on the tenants a deploy sends it to. With `measure_as = "release"` (the
  default), a rule in any status that maps to `PREVIEW`, `RELEASE` or `UNIVERSAL` is measured on the
  tenants its `RELEASE` deploy reaches, with the block compiled as released. The budget protects
  the production queue, and a rule in `DEVELOPMENT` is on its way there. Some blocks differ between
  strategies (SecOps `alerting` is off under `PREVIEW`), which is why the released block is used.
  `measure_as = "current"` measures each rule where and as its current status deploys it.
- Rules whose status maps to `INERT` are not measured; those that map to `DISABLEMENT` or
  `DELETION` are `retired` (4.6).
- `--tenant` narrows the tenants. It never adds one the rule does not deploy to.

#### 5.2 The window

- `to` is the last UTC midnight at least `settle` before now. `from` is `to − window`.
- The window is whole days, so `daily_peak` compares whole days. Every run within a UTC day reads
  the same window: a re-run of an approved pull request, base and head, and a cache keyed on the
  compiled rule, the alert model, the tenant and the window all see the same data.
- `--from` and `--to` (dates) set the window explicitly.
- The **effective window** starts at the first run whose whole read span (5.3) has data on the
  tenant. When retention or a new tenant makes it shorter than `window`, the rate is computed over
  it and the result is flagged `clipped`. That is not a lower bound: the rate is measured on fewer
  days, not undercounted. Below `min_window` the result is `incomplete`.

#### 5.3 Schedules and runs

Every block reduces, offline and without a tenant, to a **schedule**:

- **interval**: runs every `every`, each reading `lookback` back from `t − delay`;
- **cron**: runs at each fire time of a cron expression in the block's time zone, each reading
  `earliest..latest` relative to it;
- **streaming**: no runs; each matching event is a candidate alert at its own time, after `delay`.

Run times of an interval schedule are `t_k = epoch + k·every`, so two backtests of one rule over one
window enumerate the same runs. Run `t` reads `[t − delay − lookback, t − delay)` on the block's
clock (event time or ingestion time). The first run therefore needs data from
`from − delay − lookback`, which `--plan` reports against the platform's retention.

| Platform | `every` | `lookback` | `delay` | Clock |
|----------|---------|------------|---------|-------|
| Sentinel scheduled | `scheduling.frequency` (5m–14d) | `scheduling.lookback` (5m–14d) | 5m (built in) | event (`TimeGenerated`) |
| Sentinel NRT (`scheduling.nrt`) | 1m | 1m | 2m | ingest |
| Defender | `schedule.frequency`, `<n>H` or `<n>D` | fixed by frequency: 1H→4h, 3H→12h, 12H→48h, 24H→30d; other values **(unverified)**; or the beta `schedule.lookback` | — | ingest prefilter |
| Defender `NRT` | streaming | — | — | ingest |
| Splunk | `scheduling.schedule.cron` or `frequency` | `scheduling.timerange.earliest`..`latest`, with the tenant's skew | in the offsets | event (`_time`) |
| Splunk `scheduling.type = "Real Time"` | streaming | — | — | event |
| Elastic | `scheduling.interval` | `interval` + `scheduling.lookback` | — | `@timestamp` or the override |
| CrowdStrike | `schedule.frequency` (≥ 5m), runs only between `schedule.start` and `schedule.end` when set | `schedule.lookback` (≤ 168h) | — | event |
| Graylog | `schedule.every` or `schedule.cron` | `schedule.window` | until indexed | event |
| Exabeam | 4m, masked to the block's `schedule` recurrences when set | 4m | `delay` (7m–180m) | `approxLogTime` |
| Google SecOps | the block's `run_frequency` (`LIVE`, `LIVE_CUSTOMIZABLE`, `HOURLY_CUSTOMIZABLE`, `DAILY`), applied by the test rule itself | `match.window` | settlement and true-ups | event |
| Datadog | sliding | `detection.window` | — | event |
| SentinelOne, Carbon Black | streaming | — | — | event |

**Phase.** A real rule's runs are anchored to when it was enabled, not to the epoch. For a
row-wise rule the anchor changes nothing. For an aggregating rule (a threshold, a
`summarize ... by`, a `stats count by`) bucket edges move with it, and so can the count.
`--phases N` replays at N evenly spaced anchors and gates on the highest count. The default is 1;
`--plan` warns when an aggregating rule's `every` is over an hour.

#### 5.4 The alert model

Every block also reduces to an **alert model**, which turns one run's results into alerts and
carries state from run to run:

| Part | Values | Example |
|------|--------|---------|
| unit | one alert per run, per result, per group, or per event | Sentinel `grouping.event`; CrowdStrike `details.trigger` |
| trigger | a result-count operator and threshold, per run | Sentinel `trigger.operator`/`threshold`; Splunk `trigger.comparator`/`threshold` |
| per-run cap | a number, and what happens past it: a summary alert, a drop, a fold | Sentinel 150 with a summary; Graylog `event_limit` |
| deduplication across runs | none, by document, by columns, or an open signal with keep-alive and maximum duration | Elastic by document; Defender by entity columns; Datadog `signal.keep_alive` |
| suppression | the whole rule or per group, for a duration | Sentinel `alert.suppression`; Splunk `trigger.throttling`; SecOps `options.suppression_window`; SentinelOne `condition.cool_off` |
| guardrail | the volume past which the platform disables the rule | CrowdStrike 50 or 100 outcomes a day; Exabeam 50 triggers in 5 minutes |

When lookback exceeds the interval, consecutive runs read the same data. Whether that duplicates
alerts is the platform's choice, so it lives in deduplication, not in the schedule: Sentinel
duplicates, Graylog duplicates once per hop, Elastic dedupes by document, Defender by entity.

The simulator walks runs in order and threads suppression, throttling, open signals and cool-offs
through them as the platform does. A result that crosses a guardrail sets `would_deactivate`.

#### 5.5 What counts as an alert

A budget counts what reaches the SOC's queue. Each platform's unit:

| Platform | Counts | Does not count (reported beside, when available) |
|----------|--------|--------------------------------------------------|
| `sentinel` | Alerts, one per run or per result (`grouping.event`) | Incidents (`grouping.alert`) |
| `microsoft_defender` | Alerts, one per result, or one per run with `alert.grouping = single_alert` | — |
| `splunk` | Notables (findings), one per run (`trigger.type = once`) or one per result | Throttled results; risk-based finding detections are out of scope |
| `elastic` | Alerts | `building_block` rules, and the building-block alerts of EQL sequences |
| `google_secops` | Detections, when the block's `alerting` is on in the measured strategy | Detections with alerting off (`detections`) |
| `datadog` | Signals | Notifications |
| `crowdstrike` | Detections and incidents (`details.outcome`), one each | — |
| `graylog` | Events of a definition with `alert: true` | Events of `alert: false` definitions; notifications |
| `exabeam` | Triggers whose `outcome` is `alert` or `case` | `outcome = none`; triggers under `test_mode` |
| `sentinel_one` | Alerts | — |
| `carbon_black_cloud` | Alerts | Raw watchlist hits |

Every severity counts. A team that does not triage informational alerts gives them their own
override (`breach = "off"`, 4.2).

#### 5.6 Execution plans

There are four ways to measure a rule on a tenant. The planner picks the most faithful one the
platform, the rule and `max_queries_per_rule` allow.

1. **Native.** The vendor's engine replays the rule and opentide reads back the alerts it would
   have raised: Elastic's rule preview, SecOps's test rule, Datadog's historical job. The alert
   model is the vendor's.
2. **Replay, folded.** opentide's parser classifies the query. When it is **row-wise** (filters
   and projections, no aggregation, join, `take`, `top` or `sample`), its result over the whole span
   is the union of what each run sees, so one query (or one per chunk the platform's limits
   require) over `[from − delay − lookback, to)` returns each matching row's timestamp and the
   columns the alert model needs, or counts per `every`-sized bin. The simulator assigns rows to
   runs. This is exact for a row-wise query and costs one query instead of thousands.
3. **Replay, run by run.** An aggregating query is sent once per run with its own window and, where
   the language has one, its own "now" (Splunk `now`; KQL `now()` and `ago()` rebased on the
   syntax tree).
4. **Estimate.** For a streaming rule: one search over the window, then the platform's grouping,
   correlation window and cool-off applied client-side.

- **Cost bound.** Past `max_queries_per_rule` runs, the planner samples runs stratified by hour of
  day and day of week, replays those, and extrapolates with a 90% interval. Fidelity drops to
  `sampled`, and the budget is checked against the interval's upper bound.
- **Self-check.** A folded replay re-sends a few runs (3) one by one and compares. A mismatch
  downgrades the result to `sampled` with `self_check_mismatch`, and is a bug to file.
- **Time-relative text.** A query whose time functions cannot be rebased is replayed with
  `time_relative_query` and graded `sampled`.

#### 5.7 Fidelity

| Fidelity | Meaning |
|----------|---------|
| `native` | The platform's own engine replayed the rule over the window. |
| `replayed` | opentide replayed every run and applied the platform's alert model. |
| `sampled` | Runs were sampled under the cost bound, or the self-check disagreed; the result carries an interval and is checked on its upper bound. |
| `estimated` | A streaming rule approximated by a search and client-side grouping. |
| `unsupported` | No history to replay on this platform or rule type. The result's status is `unsupported`. |

Every fidelity but `unsupported` is checked against the budget. A team that trusts estimates less
gives their platforms an override with `breach = "warning"` (4.2), and turns it to `"error"` when
the calibration report (10.3) supports it.

#### 5.8 Completeness

A backtest never reports a count it knows is too low as if it were exact. Each of these flags makes
the result a lower bound (`lower_bound: true`):

| Flag | When |
|------|------|
| `truncated` | A row or detection cap was hit: Log Analytics' 500,000 records, Defender's 100,000 rows, SecOps's 10,000 test detections, Elastic's preview alerts. Counting queries are used where they exist, so this is rare. |
| `aborted` | A native preview stopped early (Elastic `isAborted`). |
| `partial` | The platform answered with a partial result (Log Analytics `LogsQueryPartialResult`). |
| `timed_out` | `[backtest] timeout` passed before the result finished. |

A lower bound that is already over budget is `over`: more data can only make it worse. One within
budget is `incomplete`, at `[gate] incomplete`.

Two flags do not make a lower bound:

- `clipped`: the effective window is shorter than `window` (5.2);
- `state_reset`: a chunked native backtest lost suppression state at chunk boundaries (Elastic's
  60-second preview calls, SecOps's 14-day test window), so the count may be too high. The
  boundaries are listed.

**Data presence.** Zero alerts means quiet only if the rule's source had data. Each result also
counts the source's events over the window with the rule's source filter alone (the table, index,
data view, repository or stream, before the detection logic). `source_events: 0` makes the status
`no_data`, at `[gate] no_data`.

### 6. Results and the gate

#### 6.1 Statuses

Each rule × tenant result has exactly one status. The first that applies, from the top:

| Status | When | Level |
|--------|------|-------|
| `unchanged` | The tenant's compiled rule is identical on base and head (4.6). No query sent. | not reported in the summary's failures |
| `retired` | The change disables or deletes the rule (4.6). | `info` |
| `unreachable` | The tenant could not be queried. | `[gate] unreachable` |
| `unsupported` | No backtest for the platform or rule type. | `[gate] unsupported` |
| `would_deactivate` | The platform would have disabled the rule (5.4). | `error`, always |
| `excepted` | Over the budget without its exception, within the budget with it. | `info` |
| `grandfathered` | Over budget, already over on the base, and no worse (4.6). | `breach`, at most `warning` |
| `excepted_pending` | Over budget; an exception added in this change would cover it (4.5). | the budget's `breach` |
| `over` | A budget key is breached (a lower bound counts: more data can only add alerts). | the budget's `breach` |
| `incomplete` | A lower bound within budget, or less data than `min_window` (5.8). | `[gate] incomplete` |
| `no_data` | The rule's source had no events (5.8). | `[gate] no_data` |
| `within` | Within budget. | — |

An expired exception adds a finding at `[gate] expired_exception` to its rule's result.

#### 6.2 Exit codes

| Code | When |
|------|------|
| 0 | No finding at `error`. |
| 1 | A finding at `error`. |
| 2 | Usage or configuration error (4.8), or no platform credentials. Never a pass. |
| 3 | Partial: the only findings at `error` are `unreachable`, as elsewhere in opentide. |

The generated CI step fails on any non-zero code. Credentials are guarded as the live query step
guards them: when a tenant's variables are unset, the step names them and exits 2.

### 7. The command

#### 7.1 Usage

```text
opentide backtest [--platform P]... [--tenant T]...
                  [--changed | --all | --file F... | --uuid U...]
                  [--window 14d | --from DATE --to DATE] [--phases N] [--no-base]
                  [--plan] [--calibrate] [--samples N]
                  [--format table|json|markdown|sarif] [--output PATH]
```

- **`--changed`** measures the head and the base version of each changed rule over the same window.
  `--no-base` skips the base: `increase`, grandfathering and `unchanged` are then not available.
- **`--plan`** needs no tenant. For each rule × tenant it prints the schedule and alert model, the
  number of runs, the data span required, the plan and fidelity it expects, the queries it would
  send, and the budget that applies with each key's source (4.4). `validate` reuses it to warn when
  a rule's lookback cannot fit in its platform's retention.
- **The cache** is local (`.opentide/cache/backtest/`, git-ignored) or the CI cache, keyed on the
  compiled rule, the alert model, the tenant and the window.

#### 7.2 Output

The `--json` envelope's `data`:

```json
{
  "window": {"from": "2026-11-20T00:00:00Z", "to": "2026-12-04T00:00:00Z", "days": 14},
  "results": [{
    "rule": {"uuid": "…", "name": "Rare parent of rundll32", "path": "rules/rundll32_rare_parent.yaml"},
    "platform": "sentinel",
    "tenant": "sentinel-prod",
    "status": "over",
    "level": "error",
    "fidelity": "replayed",
    "plan": "folded",
    "window": {"from": "2026-11-20T00:00:00Z", "to": "2026-12-04T00:00:00Z", "days": 14},
    "schedule": {"every": "1h", "lookback": "2h", "delay": "5m", "runs": 336},
    "alerts": 577,
    "daily_mean": 41.2,
    "daily_peak": {"date": "2026-11-27", "alerts": 97},
    "daily": [38, 41, 29, …],
    "source_events": 1840233,
    "lower_bound": false,
    "flags": [],
    "queries_sent": 2,
    "base": {"daily_mean": 3.2, "daily_peak": {"date": "2026-11-27", "alerts": 9}},
    "budget": {
      "daily_mean": 5, "daily_peak": 25, "increase": null, "breach": "error", "grandfather": true,
      "from": {"daily_mean": "[budget]", "daily_peak": "[budget]", "breach": "[budget]"}
    },
    "breaches": ["daily_mean", "daily_peak"],
    "exception": null,
    "findings": []
  }],
  "summary": {"within": 12, "over": 1, "grandfathered": 0, "excepted": 1, "excepted_pending": 0,
              "incomplete": 0, "no_data": 1, "unsupported": 2, "unreachable": 0, "unchanged": 30,
              "retired": 0, "would_deactivate": 0}
}
```

- `flags` lists any of `truncated`, `aborted`, `partial`, `timed_out`, `clipped`, `state_reset`,
  `self_check_mismatch` and `time_relative_query`.
- Durations are written as in `backtest.toml`, timestamps in RFC 3339.
- **`--format markdown`** writes the pull-request summary: findings at `error` first, then
  warnings; a sparkline of `daily` per rule; the budget and where it came from.
- **`--format sarif`** puts one result on each over-budget rule's file, so the breach shows on the
  diff.
- **Data stays out of reports.** Results carry counts, never rows. `--samples N` adds up to N
  grouping keys (the noisiest entities) to the JSON only, never to Markdown or SARIF, because
  pull-request comments are widely readable.

#### 7.3 MCP and SDK

- **MCP `backtest_rule`** refuses until `live: true`, as `run_query` does, runs the command in
  process, and returns the result model, so an agent tuning a rule can loop on its alert rate. It
  shares the command's bounds, the cache and the per-tenant query metering (9).
- **SDK.** `await Connection.open(tenant).backtest(rule, window=...)` returns the same model in
  Python and Node. `opentide.backtest.plan(rule, platform)` is the offline `--plan`.

### 8. CI

`opentide setup ci` adds one backtest step per enabled platform, after the trusted configuration
is restored and beside the live query step, on pull requests:

```yaml
- name: Backtest sentinel rules
  run: opentide backtest --changed --platform sentinel --format markdown --output opentide-reports/backtest-sentinel.md
- name: Summarise the sentinel backtest
  if: ${{ !cancelled() && hashFiles('opentide-reports/backtest-sentinel.md') != '' }}
  run: cat opentide-reports/backtest-sentinel.md >> "$GITHUB_STEP_SUMMARY"
```

- The credential guard, the variable mapping and the fork behaviour are those of the live query
  step: one mechanism, documented once.
- GitLab writes the summary as a merge-request note; Azure as a build summary.
- Generated pipelines run on pull requests and pushes only. 1.0 adds no scheduled job; `--calibrate`
  and a sweep of expired exceptions are commands a team schedules itself (unresolved question 7).
- **Rollout.** The bundled `breach = "warning"` makes the first release report only. A team turns
  `breach = "error"` on in its own `backtest.toml`, through a reviewed pull request, globally or
  per platform with an override.

### 9. Safety and cost

**Read-only by construction.** Each platform's backtester uses only search, preview and test
endpoints. These write endpoints are refused in its module and named in a test that greps for them:
Graylog `/execute`; Elastic `_bulk_action` (`run`, `fill_gaps`); SecOps `retrohunts.create`;
Defender `detectionRules` writes; Datadog historical jobs. Two per-tenant opt-ins lift one each:

- `allow_persisting = true` lets SecOps run a retrohunt for windows the test rule cannot cover.
  Retrohunts persist detections and raise SOAR alerts when alerting is on.
- `native_jobs = true` lets Datadog run a historical job (beta; it creates a job object and needs
  `security_monitoring_rules_write`).

Both live under the tenant's `[tenants.backtest]` table in the platform's configuration file,
which may also hold a separate read-only credential that overrides the tenant's `setup` credentials
for backtests. That is the recommended set-up: CI then needs no write scope for a backtest. Some
native plans need more than read (Elastic's rule preview, Datadog's jobs); with a read-only
credential they fall back to replay or estimate (unresolved question 3).

**Cost.** Backtests share the tenants' query capacity with the SOC's own hunting.

- Folding first, so most rules cost one or a few queries; `unchanged` rules cost none.
- `max_queries_per_rule`, then sampling.
- Per-platform concurrency defaults below the vendor limits (CrowdStrike's 30 concurrent searches
  are shared with production, so the backtest uses 2).
- Defender's query time is metered per tenant across a process and stops with `quota_exhausted`
  (an `incomplete` result) before Defender blocks the tenant's own hunting.
- `[backtest] timeout` bounds the whole command, so a large fleet cannot hold a runner for hours.

### 10. Accuracy

A backtest is only useful if the number is right, and only safe if a wrong number is visible.

#### 10.1 Where a backtest can be wrong

| Source of error | Effect | What the design does |
|-----------------|--------|----------------------|
| The past is not the future: new log sources, seasonal load | Either way | A rate over 14 days, a peak for bursts, calibration over time; noted on every report. |
| Late-arriving data | Under-estimate near `to` | Whole days, `settle`; platforms' own delays modelled (Sentinel 5m, Exabeam `delay`, SecOps settlement). |
| Retention or tenant age shorter than the window | Fewer days measured | `clipped`, an effective window, `min_window`; `--plan` warns before any query. |
| Row and detection caps | Under-estimate | Count queries and bins instead of rows; `truncated` is a lower bound, which fails closed. |
| State across runs (suppression, throttling, dedup, open signals) | Either way | Simulated in run order; chunk boundaries reported (`state_reset`). |
| Phase of the schedule | Either way, for aggregating rules | `--phases N`, gated on the highest. |
| Time-relative query text (`now()`, `ago()`) | Either way | Rebased per run on the syntax tree; otherwise `time_relative_query` and `sampled`. |
| Per-tenant differences (exclusions, exception lists, watchlists, lookups) | Either way | The tenant's own compiled rule; lookups and watchlists are read as they are now (noted). |
| Folding a query that is not row-wise | Wrong count | The parser decides; the self-check re-runs samples and downgrades on mismatch. |
| A configuration change in the same pull request | Not measured | Reported (4.7). |
| A platform's alert semantics misread | Systematic | Calibration against the platform's real alerts (10.3). |
| No data in the source | False "quiet" | `source_events`, `no_data`. |

#### 10.2 Testing the simulator

The simulator is a pure function from rows to alerts, so most of its correctness is proven offline:

- **Semantics fixtures**, one per alert-model behaviour in Appendix A, each naming its source:
  Sentinel's 149 + 1 summary and NRT's 29 + 1; Defender's entity dedup across overlapping runs and
  `single_alert`; Elastic's document dedup and ES|QL without `_id`; Graylog's event per hop;
  Splunk throttling with a missing field; Datadog keep-alive and maximum duration; CrowdStrike
  verbose and summary; Exabeam suppression and active-hours masking; SentinelOne cool-off.
- **Properties:** a lower threshold never lowers the count; a longer suppression never raises it;
  for a row-wise query, folded equals run by run; splitting a stateless window at a day boundary
  sums to the whole.
- **Recorded vendor answers** for every backtester: request shape, chunking, truncation, partial
  results, polling.

#### 10.3 Calibration

For a rule that is deployed and unchanged across a window, the platform's alert store holds the
true count. `opentide backtest --calibrate`:

1. selects deployed rules whose deployed version did not change during the window, by the
   deployment state's git history, and which were enabled throughout it;
2. backtests that version over the window;
3. counts the real alerts over the same window, found by the vendor ids in
   `.opentide/states/deployment/`;
4. reports, per platform and fidelity, the ratio backtest ÷ real, the median and p90 absolute
   error, and the rules furthest off. Rules whose alerts were closed in bulk, or whose platform
   suppression was edited by hand, are excluded when the store shows it.

| Platform | Alert store |
|----------|-------------|
| Sentinel | `SecurityAlert` |
| Defender | `AlertInfo` |
| Splunk | `notable` or findings |
| Elastic | `.alerts-security.alerts-<space>` |
| SecOps | detections |
| Datadog | signals |
| CrowdStrike | detections and incidents |
| Graylog | `gl-events` |
| Exabeam | `rule-trigger` events |
| SentinelOne | alerts |
| Carbon Black | alerts |

Calibration is a report. It does not switch the gate. The documentation recommends turning
`breach = "error"` on for a platform once its report shows a median absolute error of 10% or less
and a p90 of 25% or less over at least 20 rules, and says what a smaller catalogue can conclude.
Those bounds are also the acceptance bar for each platform's implementation on the maintainers'
tenants (Appendix B).

## Drawbacks

- **Complexity.** Each platform's alert semantics must be modelled and kept current with the
  vendor: per-run caps, deduplication, suppression and guardrails. A model that drifts from the
  platform gives confident wrong numbers. Calibration is the defence, and it needs deployed rules
  and alert-store access.
- **Load and quotas on production tenants.** A backtest competes with the SOC's own hunting:
  Defender's daily query-time quota, Log Analytics concurrency, CrowdStrike's concurrent searches.
- **It measures the past.** A rule quiet for 14 days can be noisy on the fifteenth. A budget gate is
  a guardrail, not a guarantee.
- **Coverage is uneven.** Three platforms are `unsupported`, and three are `estimated` by default.
- **Credentials.** CI needs read access to production telemetry: a new trust boundary for
  repositories that today hold only deploy credentials.
- **Two pull requests for an exception.** Landing an exception before the rule is deliberate
  friction (4.5), and costs small teams a round trip (unresolved question 1).

| Risk | Mitigation |
|------|------------|
| Load on production tenants and quotas. | Folding; `unchanged` rules skipped; `max_queries_per_rule`; per-platform concurrency; Defender metering; `timeout`; the cache. |
| A false pass lets a noisy rule through. | Lower bounds fail closed; `no_data` surfaced; the self-check; calibration; `warning` before `error`. |
| A false fail blocks a good rule. | Exceptions; grandfathering; whole-day windows stable within a day; `--plan` shows the budget before any query. |
| Data leaking into PR comments. | Counts only; samples only in JSON, on request. |
| Credentials with more than read scope. | `[tenants.backtest]` read-only credentials; the trusted configuration; the write-endpoint denylist tested. |
| Vendors change semantics. | Semantics fixtures name their source; calibration drift shows the change. |
| Beta APIs (Datadog historical jobs, Defender's `lookback`). | Behind opt-ins; the estimated path stays. |

## Alternatives

| Alternative | Why not |
|-------------|---------|
| **Count the query's rows over the window.** | Cheap, but not an alert count. It ignores schedule overlap, thresholds, per-run caps, dedup and suppression, and errs by orders of magnitude both ways (Motivation). It is the folded plan's input, not its output. |
| **Only the vendors' native backtests.** | Three platforms have one with an API. Sentinel, Defender and Splunk, the most used, have none. Native results are used wherever they exist. |
| **Deploy to a staging tenant and count real alerts.** | Staging lacks production's data, which is what makes a rule noisy. The `PREVIEW` strategy remains the place for that check, after the backtest. |
| **Budgets in the rule's YAML.** | The author would set their own limit. Budgets are SOC policy, owned separately (`CODEOWNERS` on `backtest.toml`) and read from the trusted configuration. |
| **Most-specific-wins resolution** (rule > tenant > platform > severity …), the first draft's. | A fixed ranking nobody remembers, key-by-key merging across entries, and conflicts to report. File order, as in `.gitattributes`, is visible in the file and combines concerns (a platform's level, a severity's limits) without a ranking. |
| **Last matching entry wins whole** (CODEOWNERS). | Simple, but an entry that sets only a mean drops the peak and the level the file set above it. Every entry would have to restate every key. |
| **An override flag**, as `--allow-bulk` overrides `max_changed_rules`. | A flag leaves no reviewed record of why and until when. Exceptions do, and they expire. |
| **Gate on incidents instead of alerts.** | Incident grouping is configured per tenant, can be overridden by Defender's correlation engine, and is not exposed by every platform. Alerts are the unit every platform has. |
| **A `mode` switch plus `on_*` policies**, the first draft's. | Two vocabularies (`enforce`/`warn` and `pass`/`fail`) for one idea. One vocabulary, lint's levels, on the budget and on each gate outcome. |

## Unresolved questions

1. **Exceptions in the same pull request.** Is "pending until merged" (4.5) too strict as the only
   flow? The alternative is to honour the head's exceptions when the CI platform reports a
   `CODEOWNERS` approval of `backtest.toml`, which is platform-specific.
2. **Configuration changes.** Should a pull request that changes a tenant's modifiers or
   exclusions be backtested with the head's platform files for those tenants, when the base's
   trusted copy and the head's differ only there? That measures the change, at the cost of
   reading untrusted routing.
3. **Read-only credentials and native plans.** Should `[tenants.backtest]` be required once
   `breach = "error"`? Which native plans work with read-only roles? Probe: Elastic's preview with
   a read-only role; Datadog jobs without `security_monitoring_rules_write`.
4. **Incidents.** Should a later version budget incidents, where the platform exposes their
   grouping (Sentinel, Defender, Splunk findings)?
5. **Default budget.** Is 5 a day, 25 on any day, the right bundled default? It should come from
   users' calibration data.
6. **Severity source.** Conditions match the rule's displayed severity. Should a block-level
   severity (Sentinel `alert.severity`, Splunk `trigger.severity`) win per platform?
7. **A scheduled job.** Should `opentide setup ci` generate a scheduled pipeline for `--calibrate`,
   the expired-exception sweep and, later, pool baselines?
8. **Large fleets.** An MSSP with 200 tenants measures each changed rule 200 times. Is `timeout`
   enough, or does 1.0 need a per-rule aggregate budget across tenants?
9. **Tenant names in reports.** Do pull-request summaries need an option to redact tenant names?
10. **Sentinel results simulation API (unverified).** Probe: the portal's call behind "Test with
    current data". If an ARM endpoint exists, it gives a native result count per run, though still
    not alerts.
11. **SentinelOne "Simulate" API (unverified).** Probe: the console's network calls on a test site.
12. **Datadog historical job limits (unverified).** The maximum range, the concurrency, and whether
    `notifications: []` guarantees no notification. Probe: a job on the maintainers' tenant.
13. **Defender quota and lookbacks (unverified).** Does Graph `runHuntingQuery` share the 45 calls a
    minute and 4 hours a day of the legacy API? Which lookback does a frequency other than 1H, 3H,
    12H and 24H read? Probe: meter a 200-query backtest and read the 429 headers; a 6H rule's
    first alerts.
14. **Carbon Black watchlist alert grouping (unverified).** Is it by `threat_id` for watchlist hits?
    Probe: calibration on a deployed watchlist.
15. **SecOps true-ups.** Does the test rule reproduce late-data true-up runs, or count each
    detection once? Probe: compare test-rule and real detection counts in calibration.

## Future possibilities

**Pools.** A pool bounds the sum of many rules' alerts: what a tenant's SOC, or one responder
team across platforms, can triage. It reuses the shapes above:

```toml
[[pools]]
name = "sentinel-prod-queue"
conditions = { tenants = ["sentinel-prod"] }
daily_mean = 300
```

A pull request's check is `baseline total − Σ changed rules' base rate + Σ changed rules' head rate
≤ pool`, with retired rules crediting the pool. It needs a baseline of every rule's rate, refreshed
on a schedule (unresolved question 7) and stored as a CI artifact or committed state, and a rule
for a stale baseline. A later RFC settles those.

## References

- [opentidehq/specifications#118](https://github.com/opentidehq/specifications/issues/118), the spec-change issue
- [opentidehq/opentide#2568](https://github.com/opentidehq/opentide/pull/2568), the first draft in opentide (closed)
- [opentide `query` design](https://github.com/opentidehq/opentide/blob/development/docs/internal/query.md), the query runners this builds on
- Microsoft Sentinel: [scheduled rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview), [create rules](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules), [NRT rules](https://learn.microsoft.com/en-us/azure/sentinel/near-real-time-rules), [ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay), [Azure Monitor limits](https://learn.microsoft.com/en-us/azure/azure-monitor/service-limits)
- Microsoft Defender XDR: [custom detections](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules), [advanced hunting](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview), [runHuntingQuery](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0), [API terms](https://learn.microsoft.com/en-us/legal/microsoft-365/api-terms)
- Splunk: [savedsearches.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configuration-file-reference/10.6.1-configuration-file-reference/savedsearches.conf), [ES 8 event-based detections](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.3/detections/create-event-based-detections-in-splunk-enterprise-security), [estimate alert volume](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/detections/estimate-the-volume-of-alerts-from-detection-outputs-in-splunk-enterprise-security)
- Elastic: [rule preview API](https://www.elastic.co/docs/api/doc/kibana/operation/operation-rulepreview), [`run_rule_preview.ts`](https://github.com/elastic/kibana/blob/main/x-pack/solutions/security/plugins/security_solution/server/lib/detection_engine/rule_preview/api/preview_rules/run_rule_preview.ts), [common rule settings](https://www.elastic.co/docs/solutions/security/detect-and-alert/common-rule-settings), [alert suppression](https://www.elastic.co/docs/solutions/security/detect-and-alert/suppress-detection-alerts)
- Google SecOps: [run frequency](https://docs.cloud.google.com/chronicle/docs/detection/rule-execution-frequency), [detection delays](https://docs.cloud.google.com/chronicle/docs/detection/detection-delays), [retrohunt](https://docs.cloud.google.com/chronicle/docs/detection/run-rule-historical-data), [legacyRunTestRule](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.legacy/legacyRunTestRule), [detection limits](https://docs.cloud.google.com/chronicle/docs/detection/detection-limits)
- Datadog: [historical jobs](https://docs.datadoghq.com/security/cloud_siem/historical_jobs/), [run a historical job](https://docs.datadoghq.com/api/latest/security-monitoring/run-a-historical-job/), [real-time rules](https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/create_rule/real_time_rule/)
- CrowdStrike: [NG-SIEM correlation rules](https://developer.crowdstrike.com/ngsiem/correlation-rules/), [Terraform correlation rule](https://developer.crowdstrike.com/cac/terraform/provider/next-gen-siem/resources/correlation-rule/)
- Graylog: [`AggregationEventProcessorConfig`](https://github.com/Graylog2/graylog2-server/blob/master/graylog2-server/src/main/java/org/graylog/events/processor/aggregation/AggregationEventProcessorConfig.java), [event definitions](https://go2docs.graylog.org/current/interacting_with_your_log_data/event_definitions.html)
- Exabeam: [evaluation delay](https://docs.exabeam.com/en/threat-detection-management/all/threat-detection-management-guide/correlation-rules/create-correlation-rules/correlation-rule-evaluation-delay.html), [Search API](https://developers.exabeam.com/exabeam/reference/search-2)
- Carbon Black Cloud: [watchlist API](https://developer.carbonblack.com/reference/carbon-black-cloud/cb-threathunter/latest/watchlist-api/), [process search](https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-api-processes/), [rate limiting](https://developer.carbonblack.com/reference/carbon-black-cloud/rate-limiting)
- SentinelOne: [Singularity Complete retention](https://www.sentinelone.com/platform/singularity-complete/); custom rule behaviour from third-party documentation (marked in A.7)
- Sysdig: [data retention](https://docs.sysdig.com/en/administration/data-retention/); Bitdefender: [retention policies](https://www.bitdefender.com/business/support/en/77211-151423-retention-policies.html), [YARA detection rules](https://www.bitdefender.com/business/support/en/77212-1118491-yara-detection-rules.html)
- Prior art: [Panther Data Replay](https://docs.panther.com/detections/testing/data-replay); Google SRE Workbook, "Implementing SLOs" and "Error budget policy"; `.gitattributes` and EditorConfig for top-to-bottom resolution

## Appendix A. Per platform

The research behind 5.3 to 5.5. Field paths are opentide's platform block fields.

| Platform | Fidelity (1.0) | Method | Main limit |
|----------|----------------|--------|-----------|
| `elastic` | `native` | Rule preview, alerts read from `.preview.alerts-security.alerts-<space>` | 60 s per preview call: chunked |
| `google_secops` | `native` | Test rule (`legacy:legacyRunTestRule`), which persists nothing | 14 days and 10,000 detections a call, 3 calls a minute |
| `datadog` | `estimated`, or `native` with `native_jobs` | Logs aggregate plus the signal model; or a historical job | Beta API for jobs |
| `sentinel` | `replayed` | Log Analytics query, folded or per run | 5 concurrent queries, 200 per 30 s |
| `microsoft_defender` | `replayed`, or `estimated` for 24H and 1D | Graph `runHuntingQuery` | 30-day retention; 4 hours of query time a day |
| `splunk` | `replayed`, or `estimated` for `Real Time` | Search jobs with `earliest_time`, `latest_time` and `now` per run, or folded | Search concurrency |
| `crowdstrike` | `replayed` | NG-SIEM query jobs | 168h lookback; 30 concurrent searches |
| `graylog` | `replayed` | `POST /api/search/messages` and `/api/search/aggregate` | Cluster load |
| `exabeam` | `replayed` | `POST /search/v2/events` with `groupBy` | 100 requests a minute; 31 days |
| `sentinel_one` | `estimated` | PowerQuery over the window, then correlation and cool-off client-side | 14 days of Deep Visibility by default |
| `carbon_black_cloud` | `estimated` | Process search, distinct `process_guid`, the watchlist's 1h rolling window | 30 days; 1,000 POSTs per 5 min |
| `harfanglab` | `unsupported` | Sigma and YARA run on the agent; telemetry is not Sigma | — |
| `sysdig` | `unsupported` | Falco has no stored raw events | — |
| `bitdefender` | `unsupported` | No raw events by default; YARA scans files | — |

So: 2 native (3 with Datadog's opt-in), 6 replayed, 3 estimated, 3 unsupported.

### A.1 Sentinel

- **Schedule.** Scheduled rules: `scheduling.frequency` and `scheduling.lookback` (5m–14d,
  lookback ≥ frequency), plus a built-in 5-minute delay, on `TimeGenerated`. NRT
  (`scheduling.nrt`): every minute over the previous minute's ingested events, 2 minutes late, on
  `ingestion_time()`.
- **Alert model.** `trigger.operator`/`threshold` apply to each run's result count.
  `grouping.event = SingleAlert` gives one alert per triggering run; `AlertPerResult` one per row,
  capped at 150, the 150th a summary (NRT: 30). `alert.suppression` stops the whole rule for its
  duration after an alert. No cross-run dedup: overlapping lookbacks raise duplicates, as
  Microsoft documents. Incident grouping (`grouping.alert`) is reported, not budgeted.
- **Retention.** The analytics tier (90 days by default, up to 2 years). Data only in the data lake
  is visible neither to rules nor to the backtest.
- **Native.** The wizard's "Test with current data" graphs results for 50 runs. It counts results,
  not alerts, and has no documented API **(unverified)**. Not used.
- **Limits.** 5 concurrent queries per user, 200 requests per 30 s, 500,000 records, 10 minutes per
  query.

### A.2 Microsoft Defender XDR

- **Schedule.** `schedule.frequency` is `NRT`, `<n>H` or `<n>D`. The service reads a fixed lookback
  per frequency: 1H→4h, 3H→12h, 12H→48h, 24H→30d; for other values **(unverified)**. The beta
  `schedule.lookback` overrides it. The service prefilters on `ingestion_time()`.
- **Alert model.** One alert per result, capped at 150 per run; with the beta
  `alert.grouping = single_alert`, one per run. Runs that see the same entities, custom details and
  dynamic details raise one alert (dedup by the mapped entity columns).
- **Retention.** 30 days (90 with an eligible licence). A 24H or 1D rule needs 30 days before the
  window starts, so it cannot be replayed on native data: it is `estimated`, one query over the
  window, deduplicated by entity. A 12H rule over 14 days needs 16 days.
- **Native.** None. Saving a rule runs it over the past 30 days and raises **real** alerts, so the
  backtest never creates a rule.
- **Limits.** 100,000 rows, a 10-minute timeout per query, and a per-tenant CPU quota (Microsoft's
  API terms: 45 calls a minute, 4 hours a day). Metered (9).

### A.3 Splunk Enterprise Security

- **Schedule.** `scheduling.schedule.cron` (or `frequency`) and `scheduling.timerange.earliest`/
  `latest`, as deploy writes `cron_schedule` and `dispatch.earliest_time`/`latest_time`, with the
  tenant's skew. Each run is a search job with `earliest_time`, `latest_time` and `now = t`, which
  reproduces relative time modifiers exactly. Row-wise searches are folded. `scheduling.type =
  "Real Time"` deploys `rt` windows: estimated as streaming.
- **Alert model.** `trigger.condition`, `comparator` and `threshold` apply per run.
  `trigger.type = once` gives one notable per run; otherwise one per result. `trigger.throttling`
  (`fields`, `duration`) suppresses per group, statefully. `trigger.custom_condition` is a search
  over the results, appended to the replayed search.
- **Retention.** Per index (`frozenTimePeriodInSecs`), read from `| rest /services/data/indexes`,
  so `clipped` is exact.
- **Native.** The ES 8 detection Test panel gives estimates "calculated from average output", with
  no documented API. Not used, but a sanity check in calibration.

### A.4 Elastic Security

- **Native preview**, already used by `validate query --live`: `POST
  /api/detection_engine/rules/preview` with the compiled rule, `timeframeEnd` and
  `invocationCount`. Kibana replays the schedule itself, carrying executor state, so `max_signals`,
  threshold, new terms, EQL sequences, suppression and document dedup are Elastic's own. Alerts
  are counted by `kibana.alert.rule.uuid = previewId`.
- **Chunks.** One preview call has 60 seconds for all its invocations (`PREVIEW_TIMEOUT_SECONDS`,
  code-verified). The planner sizes chunks from the first one's duration and reports
  `state_reset` at each boundary.
- **Building blocks.** `building_block` rules and the building-block alerts of EQL sequences are not
  counted (5.5).
- **ES|QL.** Results without `_id` are not deduplicated across overlapping runs; the preview
  reproduces that.
- **Never** `_bulk_action` `run` or `fill_gaps`, which raise real alerts and fire actions.

### A.5 Google Security Operations

- **Native test rule.** `legacy:legacyRunTestRule` takes the rule text and at most 14 days, and
  streams detections without persisting them. Longer windows are chunked. `maxResults` is at most
  10,000; `tooManyDetections` sets `truncated`. 3 calls a minute; the planner queues.
- **Schedule.** `run_frequency` (`LIVE`, `LIVE_CUSTOMIZABLE`, `HOURLY_CUSTOMIZABLE`, `DAILY`) is
  applied by the test rule; the plan records it.
- **Alert model.** The budget counts detections when the block's `alerting` is on in the measured
  strategy; `alerting` defaults to off under `PREVIEW`, which is one reason `measure_as =
  "release"` is the default. With alerting off, detections are reported as `detections` and not
  budgeted. `options.suppression_window` is applied by the test rule. Each rule version is limited
  to 10,000 detections a day; a day past it sets `would_deactivate`.
- **Retrohunt** persists detections and raises SOAR alerts when alerting is on. Only under
  `allow_persisting` (9).
- **Retention.** 12 months by default.

### A.6 Datadog Cloud SIEM

- **Estimated by default.** `/api/v2/logs/analytics/aggregate` per query, bucketed at
  `detection.window` and grouped by `group_by`; then `cases[].condition` on the aggregates, and an
  open signal absorbs matches while they arrive within `signal.keep_alive`, until
  `signal.max_duration`.
- **Native with `native_jobs`.** A historical job (`POST /api/v2/siem-historical-detections/jobs`)
  with the compiled rule and no notifications returns historical signals that notify no one.
- **Methods.** `threshold` and `new_value` are estimated; `anomaly` and `impossible_travel` are
  `unsupported` without the historical job.
- **Retention.** 12–15 months.

### A.7 SentinelOne

- Rules are real-time, `Single Event` or `Correlation`. Single event: one PowerQuery counts matching
  events. Correlation: sub-queries return events with the correlation entity and time, and the
  simulator applies `time_window`, `matches_required` and `match_in_order` per entity.
  `condition.cool_off` (up to 24h) is applied statefully. Correlation past 2,000,000 entities sets
  `would_deactivate`.
- **Retention.** 14 days of Deep Visibility by default, up to 365.
- **Native.** The console's "Simulate" (7 days) has no API that was found **(unverified)**. Rule
  behaviour here comes from third-party documentation.

### A.8 CrowdStrike Falcon (Next-Gen SIEM)

- **Schedule.** `schedule.frequency` (≥ 5m) and `schedule.lookback` (≤ 168h); runs outside
  `schedule.start`..`schedule.end` are dropped. Replayed through query jobs, folded when the CQL is
  row-wise.
- **Alert model.** `details.trigger = summary`: one outcome per non-empty run; `verbose`: one per
  row, capped at 50 per run. `details.outcome` is `detection` or `incident`; both count. Thresholds
  and grouping are in the CQL. **Guardrail:** the rule is deactivated past 50 outcomes a day when it
  runs more than once a day, 100 otherwise.
- **Limits.** 30 concurrent scheduled searches per customer, shared with production.

### A.9 Graylog

- **Schedule.** `schedule.every` and `schedule.window`, or `schedule.cron` with
  `schedule.timezone`. Equal values give tumbling windows; a longer window gives hopping windows,
  and Graylog raises an event per message per hop.
- **Alert model.** Filter-only: one event per message, capped by `event_limit` per run.
  Aggregation: one event per `group_by` bucket meeting the condition, replayed through
  `/api/search/aggregate`. Only definitions with `alert: true` count; notifications' grace period
  throttles notifications, not events.
- **Never** `POST /api/events/definitions/{id}/execute`, which stores real events and notifies.

### A.10 Exabeam

- **Schedule.** Every 4 minutes over 4 minutes, ending `delay` (7m–180m) before the run, on
  `approxLogTime`, and only inside the block's `schedule` recurrences when it has any. 30 days is
  10,800 runs, so queries are folded with `groupBy` and windowed client-side.
- **Alert model.** `sequences[].threshold` per `group_by`; `correlation.within` for ordered
  sequences; `suppression` (`for`, `group_by`). Only `outcome = alert` or `case` counts, and nothing
  under `test_mode`. **Guardrail:** more than 50 triggers or 500 sequence matches in 5 minutes stops
  the rule.
- **Limits.** 100 requests a minute per source IP; 31 days of default search.

### A.11 Carbon Black Cloud

- Watchlist query IOCs run every 5 minutes over a rolling hour and are not retroactive. Estimated by
  a process search over the window, counting distinct `process_guid` per report, grouped as alerts
  are (`threat_id`) **(unverified for watchlist alerts)**.
- "Evaluate on all existing data" (`processes/watchlist_evaluation`) returns hits, not alerts; it is
  kept for calibration.
- **Limits.** 30 days of events; 1,000 POSTs per 5 minutes shared across search APIs.

### A.12 HarfangLab, Sysdig, Bitdefender

- **HarfangLab.** Sigma and YARA rules run on the agent. Live telemetry is field filters, not Sigma,
  and retention is the customer's choice. A Sigma-to-filter translation would grade `estimated`; a
  later RFC.
- **Sysdig.** Falco rules run on syscalls that are not stored. A replay of `.scap` captures belongs
  to rule tests, not to a budget.
- **Bitdefender.** Raw events need a paid retention add-on, and YARA rules scan files.

All three are `unsupported`, which is reported, never a fake pass.

### A.13 Machine-learning methods

Anomaly-style methods (Elastic `machine_learning`, Datadog `anomaly`, SecOps metrics) depend on a
model's state. They are `native` where the vendor's engine replays them and `unsupported` otherwise.

## Appendix B. Implementation notes (non-normative)

How opentide would build it; for the implementation issue, not the spec.

| Crate | Adds |
|-------|------|
| `opentide-schema` | The `backtest.toml` model and its JSON Schema; a `backtest` fidelity in `PLATFORMS` (`info --json` prints it); `[tenants.backtest]`. |
| `opentide-compile` | The schedule and alert model per block; the planner (runs, spans, folding, cost); the simulator (rows to alerts, pure); budget resolution and exceptions. All I/O-free. Per-tenant text from `modifiers::rule_for_tenant` and `RuleQuery::text_for`. |
| `opentide-analysis` | Query classification (row-wise, aggregating, time-relative) and the time and projection rewrites, per language, on the typed syntax tree. |
| `opentide-connectors` | A backtester per platform beside `query_runner()`: native, rows, bins, source events, and the alert store for `--calibrate`. |
| `opentide-cli` | The `backtest` command, its output schema, MCP `backtest_rule`, the `setup ci` step. |

| Phase | Delivers | Exit criteria |
|-------|----------|---------------|
| 1 | Offline: schedule and alert model for all 14 blocks; the simulator with its fixtures and properties; `backtest.toml` model, validation and resolution; `--plan`. | A fixture for every alert-model behaviour in Appendix A; `--plan` snapshot cases. |
| 2 | Sentinel (replayed) and Elastic (native) end to end; JSON, Markdown, SARIF; base comparison, `unchanged`, grandfathering; the cache; the `setup ci` step; docs and changelog. | Recorded answers; a live run on the maintainers' tenants. |
| 3 | Splunk, Defender, CrowdStrike, Graylog, Exabeam (replayed); SecOps (native); classifiers and rewrites for KQL, SPL, CQL, Lucene and Exabeam. | Zero self-check mismatches on the corpus's rules. |
| 4 | `--calibrate`; SentinelOne, Carbon Black, Datadog (estimated, and jobs behind `native_jobs`); MCP and SDK. | Calibration within the bar of 10.3 on the maintainers' Sentinel and Elastic tenants. |
| 5 | Companion PR on opentidehq/skills (a backtest skill, platform capabilities in `coverage.json`). | — |

## Appendix C. Changes from the first draft

The first draft merged as [#119](https://github.com/opentidehq/specifications/pull/119). A full
review found that its own sample `backtest.toml` could not pass, and that the file was harder to
predict than it needed to be. This revision:

**`backtest.toml`**

- One default `[budget]` table plus named `[[overrides]]` applied in file order, replacing
  `[[budgets]]` resolved by a fixed specificity ranking with key-by-key merging and conflict errors.
  In the first draft, an exception raising `alerts_per_day` to 60 still inherited `peak_day = 25`,
  so it always failed; `backtest_peak_below_mean` now catches that shape.
- `[[overrides]]` and `[[exceptions]]` merge by `name` across layers. Arrays replace in
  configuration layering, so a workspace adding one entry would have dropped the bundled default.
- `conditions` reuses the modifiers' keys and any-of semantics (`status`, `flags`, `tenants`), and
  adds `platforms`, `rules` and `severity` in the vocabulary's exact case. The first draft's `flags`
  matched all, its severities were lower case, and its sample used `status = ["PREVIEW"]`, a
  strategy.
- One vocabulary, lint's levels: `breach` on the budget, and `[gate]` keys per outcome. Gone:
  `mode` (`enforce|warn|off`), the `on_*` keys (`pass|warn|fail`), and `fidelity_floor`.
- Renamed for what they measure: `daily_mean` and `daily_peak` (were `alerts_per_day` and
  `peak_day`), and `increase = { percent, per_day }` (was the string `"+50%"` or `"+3/day"`, which
  flapped on small bases).
- `[backtest] strategy` became `measure_as = "release" | "current"`; `compare_base`,
  `concurrency`, `phases` and `count_building_blocks` left the file (a flag, an implementation
  default, a flag, and the table of 5.5). `min_window` and `timeout` were added.
- Every key placed and typed in a table, with the defaults and the validation codes' failing
  examples. `exceptions_from`, `baseline_max_age`, `calibration.*`, `ticket` and the tenant opt-ins
  were used without being placed.

**Behaviour**

- Grandfathering and `unchanged` results, so turning the gate on does not block unrelated edits.
- Whole UTC-day windows, so results are stable within a day.
- A lower bound already over budget is `over`; `clipped` is no longer a lower bound; `min_window`
  handles new tenants.
- Exit 2 is never a pass in CI. The first draft mapped it to "skip", which the generated pipelines
  never did, and which would have let a configuration error pass.
- `breach = "warning"` is the bundled default; the first draft said the pipeline set `mode`, which
  lives in the trusted file.
- Calibration is a report and a recommendation, no longer a gate that contradicted `enforce`.
- Exception expiry is checked against today, not a commit date; an expired exception warns in
  `validate` and fails only the rules a change touches.
- One status per result, in an order, with its level; the summary counts every status.
- `deploy` never reads budgets; configuration changes in the same pull request are reported as not
  measured.
- Pools moved to Future possibilities: they need a scheduled baseline that generated pipelines do
  not have.

**Platform facts corrected**

- Defender: frequencies are `NRT`, `<n>H` or `<n>D`, and `alert.grouping = single_alert` is
  modelled.
- Exabeam: `delay` is 7m–180m; `schedule` masks runs; `outcome = none` and `test_mode` raise
  nothing.
- SecOps: `run_frequency` and `options.suppression_window` are modelled; `alerting` is off under
  `PREVIEW`.
- Splunk: the path is `scheduling.timerange.*`; `Real Time` is streaming.
- CrowdStrike: no `use_ingest_time`; `details.outcome` and `schedule.start`/`end` are modelled.
- Graylog: `alert: false` definitions do not count.
- Datadog: the method is `anomaly`.
- Per-tenant text comes from the tenant's modifiers and from `RuleQuery::text_for`, which applies
  only KQL exclusions.

**Structure**

- `backtest.toml` comes first in the design. Rust types, crates and phases moved to Appendix B,
  per-platform research to Appendix A.
- Wrong cross-references fixed.
