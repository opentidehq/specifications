# RFC 0023: Backtesting and alert budgets

- **RFC:** 0023
- **Title:** Backtesting and alert budgets
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-03, first drafted in opentidehq/opentide as `docs/internal/rfc-backtest-alert-budgets.md` ([opentide#2568](https://github.com/opentidehq/opentide/pull/2568), closed in favour of this RFC)
- **Revised:** 2026-12-04, after a full review: a simpler `backtest.toml`, corrected platform facts, and the implementation detail moved to an appendix ([Appendix C](#appendix-c-changes-from-the-first-draft))
- **Revised:** 2026-12-13, rev. 3, after two independent reviews (usability; platform facts against opentide `70f2bac`): one switch turns the gate on, fewer keys, statuses and fidelities, and a position on every design question ([Appendix D](#appendix-d-changes-in-revision-3))
- **Issue:** [opentidehq/specifications#118](https://github.com/opentidehq/specifications/issues/118)
- **PR:** [opentidehq/specifications#119](https://github.com/opentidehq/specifications/pull/119) (first draft), [opentidehq/specifications#122](https://github.com/opentidehq/specifications/pull/122) (revision)
- **Related:** [RFC 0010](0010-deployment-external-ids.md) (deployment state, which calibration reads), the platform RFCs [0007](0007-elastic-security-platform.md), [0014](0014-sysdig-falco-platform.md) to [0019](0019-google-secops-yara-l.md), [0021](0021-defender-graph-beta-detection-rules.md) and [0022](0022-datadog-cloud-siem-platform.md) (the blocks whose schedules and alert models this reads)
- **Implementation:** [opentidehq/opentide#3632](https://github.com/opentidehq/opentide/issues/3632) (epic, 35 sub-issues): the `opentide backtest` command, MCP `backtest_rule`, SDK `Connection.backtest`

This RFC is **accepted** (revision 3). Its normative text is [`specs/backtest.md`](../specs/backtest.md) 1.0, which landed with the specs named in [Affected specs](#1-affected-specs), their fixtures, `SPECS.md` and `CHANGELOG.md`. Where this RFC and the spec differ, the spec wins.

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
  `backtest.toml` holds one default `[budget]` and any number of named `[[overrides]]` scoped by
  platform, tenant, severity, status or flags. Overrides apply top to bottom, as in
  `.gitattributes`. A budget for one rule is always an **exception**: a reason, an owner and an
  expiry date at most `max_exception_days` (90) out.
- **One switch turns the gate on.** The bundled default reports and fails nothing. `breach =
  "error"` fails a pull request whose rule is over budget, and, unless `unmeasured` says otherwise,
  one whose rule could not be measured reliably: a check that cannot count never passes by default.
- **Adoption is safe.** A change that leaves every tenant's compiled rule identical (a description,
  a tag) is not backtested. A rule already over budget on the base branch is **grandfathered**: a
  change to it fails only if it makes the rule noisier.
- **Fidelity is reported, never implied.** Each result says how it was measured: `native` (the
  vendor's engine replayed the rule), `replayed` (opentide replayed every run) or `estimated` (a
  sample of runs, or a streaming rule approximated). A count known to be too low is a lower bound
  and fails closed. `estimated_breach` lets a team gate replays and only warn on estimates.
- **Accuracy is measured, not assumed.** `opentide backtest --calibrate` compares the backtest of
  each deployed rule with the alerts it actually raised over the same window, per platform. Teams
  turn the gate on when the calibration report is good enough for them.

The smallest configuration that turns the gate on:

```toml
# .opentide/configurations/backtest.toml
[budget]
breach = "error"   # over 5 alerts a day on average, or 25 on any day, fails the pull request
```

```text
opentide backtest --changed --platform sentinel --format markdown
```

```text
rule                          tenant         status   alerts/day  peak  budget       base  fidelity
Suspicious LSASS access       sentinel-prod  within          3.4    11  5 / 25       new   replayed
Rare parent of rundll32       sentinel-prod  over           41.2*   97*  5 / 25       3.2   replayed
Brute force against Entra ID  sentinel-prod  no_data         0.0     0  5 / 25       0.0   replayed

* over budget. Reproduce: opentide backtest --uuid 9f3c2a1e-… --tenant sentinel-prod --samples 5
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

On acceptance, these land in one PR with their fixtures:

| Path | Change |
|------|--------|
| `specs/backtest.md` (new, 1.0) | `backtest.toml` (4): its tables, keys, types and defaults; conditions; resolution; exceptions; grandfathering. What is measured (5): the rules and tenants, the window, the schedule and alert model, what counts as an alert, fidelity, completeness. The result model, its statuses and levels, and the exit codes (6, 7). Safety (9). |
| `specs/configuration.md` | `backtest.toml` joins the overridable configuration files. Its `[[overrides]]` and `[[exceptions]]` merge by `name`, an entry replaced whole (4.7). `[tenants.backtest]` in platform configuration (9). |
| `specs/platforms/index.md` | A `backtest` capability per platform: the fidelity it targets, and `no` until its backtester, its recorded answers and its semantics fixtures land (Appendix A). |
| `specs/validation.md` | The codes of 4.8. |
| `SPECS.md`, `CHANGELOG.md` | The new spec and the minor bumps above. |

- **Schema IDs.** `backtest.toml` has the contract `backtest.policy::1.0`. No `metadata.schema`,
  object, platform block or vocabulary changes: the backtest reads blocks as they are.
- **Fixtures.** `fixtures/backtest/valid/*.toml` (the minimal file, the complete file of 4.2) and
  `fixtures/backtest/invalid/*.toml`, one per validation code; resolution cases under
  `fixtures/backtest/resolution/` (a file, a rule × tenant, the expected budget and each key's
  source).

The normative core that `specs/backtest.md` states, in RFC 2119 terms:

- An implementation MUST NOT create a rule, alert, detection, event or notification on a tenant
  while backtesting. The one exception is the per-tenant opt-in `native_jobs` (Datadog historical
  jobs) (9).
- A backtest of a rule on a tenant MUST use the block and query text the deploy sends that tenant,
  after its modifiers and exclusions.
- Every result MUST carry its status and level; every measured result its fidelity and effective
  window (`fidelity` is null for `skipped`, `unreachable` and `unsupported`).
- A result whose count is known to be too low MUST be reported as a lower bound. A lower bound
  within budget MUST NOT be reported as `within`.
- Budget resolution MUST follow 4.4: the budget depends only on the configuration, the rule and the
  tenant, never on the order in which files or rules are read.
- In CI, budgets and exceptions MUST be read from the trusted (base-branch) configuration.
- An exception MUST have `reason`, `owner` and `expires`, and `expires` MUST NOT be more than
  `max_exception_days` after the date it is validated.
- With the bundled configuration, no result MUST be at level `error`: the gate is opt-in.

### 2. Terminology

| Term | Meaning |
|------|---------|
| **Backtest** | Replaying a rule over a past window on one tenant to count the alerts it would have raised. Read-only: it never raises a real alert. |
| **Window** | `[from, to)` in UTC, whole days. A run belongs to the window when its run time falls in it (5.2). |
| **Run** | One scheduled execution of a rule: a run time `t`, reading `[t − delay − lookback, t − delay)`. |
| **Alert model** | How a platform turns one run's results into alerts: per run or per result, threshold, per-run cap, deduplication across runs, suppression, guardrail (5.4). |
| **Fidelity** | How the count was obtained: `native`, `replayed` or `estimated` (5.7). |
| **Budget** | The limits a rule must stay within on a tenant, and what a breach does (4.3). |
| **Override** | A named `[[overrides]]` entry: budget keys for the results its `conditions` match (4.4). |
| **Exception** | A reviewed, expiring budget for one rule, with a reason and an owner (4.5). |
| **Grandfathered** | A changed rule already over budget on the base branch, held to "no worse" instead of to the budget (4.6). |
| **Level** | What a result does to the check, in lint's vocabulary: `error` fails it, `warning` and `info` are reported, `off` is measured and listed only in `--format json` (6.1). |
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
- `backtest.toml`: the default budget, overrides, exceptions.
- The CI step in `opentide setup ci` (GitHub, GitLab, Azure); JSON, Markdown and SARIF output.
- `--calibrate` against each platform's alert store, as a report.

**Out of 1.0:**

- **Pools**, budgets on the sum of many rules' alerts (a tenant's whole queue). They need a
  baseline of every rule's rate, refreshed on a schedule, which generated pipelines do not have
  today. See [Future possibilities](#future-possibilities).
- **Incident counts.** Incident grouping is reported where the alert store exposes it, but budgets
  count alerts.
- **Rules built on other rules' alerts:** Splunk finding-based (risk) detections, Datadog rules with
  a `from: signals` query, and Datadog `third_party` rules (signals from other products' findings).
  They are `unsupported`.
- **Forecasting.** A backtest measures the past; it does not model growth in log volume.
- **Plugin platforms.** A plugin may implement the backtest hook later (Appendix B).
- **HarfangLab, Sysdig and Bitdefender rules:** no queryable history of what they match.

### 4. `backtest.toml`

A new configuration file, `.opentide/configurations/backtest.toml`, with a bundled default, a
typed model, a JSON Schema and checks in `validate`. Every key has a default, so a file only states
what differs. It has three parts:

| Part | Answers | Who changes it |
|------|---------|----------------|
| `[backtest]` | How much to measure: the window and the cost bounds. | Rarely: the platform team. |
| `[budget]` and `[[overrides]]` | How many alerts a rule may raise, and what a breach does. | The SOC that owns the queue. |
| `[[exceptions]]` | Which rule may exceed its budget, why, and until when. | Budget owners, one pull request each. |

#### 4.1 The minimal file

The bundled default measures and reports, and fails nothing. Turning the gate on is one key:

```toml
[budget]
breach = "error"
```

With it, every rule on every tenant gets the bundled budget, a mean of 5 alerts a day and no more
than 25 on any day, and a result that could not be measured reliably fails too (`unmeasured`
follows `breach`).

#### 4.2 The complete file

Every key, with the bundled default where the comment says `default`:

```toml
[backtest]
window = "14d"                 # default; whole UTC days
max_queries_per_rule = 200     # default; per tenant, then runs are sampled (see Execution plans)
timeout = "30m"                # default; for the whole command; what has not finished is incomplete
max_exception_days = 90        # default; the furthest an exception's expiry may be

[budget]                       # every rule on every tenant, unless an override says otherwise
daily_mean = 5                 # default; mean alerts a day over the window
daily_peak = 25                # default; alerts on the busiest UTC day
max_increase = 2               # not set by default; alerts a day a change may add over the base
breach = "error"               # default "warning"; "error" | "warning" | "info" | "off"
# unmeasured = "error"         # default: as breach; incomplete or unreachable results
estimated_breach = "warning"   # default: as breach; an over-budget estimate, never above breach
grandfather = true             # default; a rule already over budget may change if it gets no worse

# Overrides apply top to bottom; each sets only the keys it names. Broad first, specific last.

[[overrides]]
name = "precise-high"
conditions = { severity = ["High", "Critical"] }
daily_mean = 2
daily_peak = 10

[[overrides]]
name = "emea-splunk"           # after precise-high: this tenant's limits win for every severity
conditions = { platforms = ["splunk"], tenants = ["splunk-soc-emea"] }
daily_mean = 10
daily_peak = 40

[[overrides]]
name = "informational"         # last: not triaged, so never gated, whatever matched above
conditions = { severity = ["Informational"] }
breach = "off"                 # unmeasured follows it; estimated_breach is capped by it

[[exceptions]]
name = "DET-1432"
rule = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"
tenants = ["sentinel-prod"]    # optional; every tenant when absent
daily_mean = 60                # the budget while the exception lasts
daily_peak = 150
reason = "Noisy by design during the Entra ID migration; automated triage closes 95%."
owner = "soc-detection"
expires = 2027-01-15
```

#### 4.3 Keys

**`[backtest]`**

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `window` | duration, whole days, 1d–90d | `"14d"` | Length of the window (5.2). `--window` overrides it. |
| `max_queries_per_rule` | integer ≥ 1 | `200` | Queries per rule per tenant before runs are sampled (5.6). |
| `timeout` | duration | `"30m"` | Wall-clock bound for the whole command. Results not finished by then are lower bounds (`timed_out`). |
| `max_exception_days` | integer, 1–365 | `90` | The furthest `expires` may be from the day it is validated (4.5). |

**`[budget]`, and the same keys in `[[overrides]]` and `[[exceptions]]`**

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `daily_mean` | number ≥ 0 | `5` | Mean alerts a day over the effective window. |
| `daily_peak` | integer ≥ 0 | `25` | Alerts on the busiest whole UTC day. Catches a bursty rule that a mean hides. MUST be ≥ `daily_mean` once resolved. |
| `max_increase` | number ≥ 0 | not set | How many alerts a day a change may add to `daily_mean` over the rule's base version on the same tenant and window. Not checked for a rule, or a tenant, with no base. |
| `breach` | level | `"warning"` | The level of a result over this budget. `"off"` still evaluates every limit; a breach is `over` at level `off`. |
| `unmeasured` | level | as `breach` | The level of a result that could not be counted reliably: `incomplete` or `unreachable` (6.1). |
| `estimated_breach` | level | as `breach` | The level of an over-budget result whose fidelity is `estimated`. Never above `breach`. |
| `grandfather` | boolean | `true` | Hold a rule that is already over budget on the base branch to "no worse" (4.6). |

A result is over a limit only when it is strictly greater: a mean of exactly `daily_mean`, a peak
of exactly `daily_peak` and a rise of exactly `max_increase` are within. A level is `"error"`,
`"warning"`, `"info"` or `"off"`, ordered `off` < `info` < `warning` < `error`. A key not set and with no default
(`max_increase`) is not checked; "as `breach`" means the key takes the resolved `breach` of the same
result, after every override and the exception. Durations are a positive whole number and a unit, `m`, `h` or `d`: `"30m"`, `"1h"`, `"14d"`.
`flags` are free text and are not checked against a list.

**`[[overrides]]`**

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `name` | string | yes | Unique in the file. Names the override in reports and merges it across layers (4.7). |
| `conditions` | table | yes | Which results it applies to (below). |
| budget keys | as above | at least one | The keys it sets. |

**`conditions`**: `status`, `flags` and `tenants` mean what they mean in
[`[[modifiers]]`](https://github.com/opentidehq/specifications/blob/main/specs/modifiers.md);
`platforms` and `severity` are added:

| Key | Type | Matches |
|-----|------|---------|
| `platforms` | list of platform ids | The result's platform. |
| `tenants` | list of tenant names | The result's tenant, on any platform unless `platforms` narrows it. |
| `severity` | list of `Informational`, `Low`, `Medium`, `High`, `Critical` (exact case) | The rule's severity. |
| `status` | list of status names (`DEVELOPMENT`, `PRODUCTION`, …) | The block's own status, not the strategy it is measured under (5.1). |
| `flags` | list of flags | Any one of the listed flags on the block. |

A condition matches when every key it sets matches, and a key matches when any of its values does.
A `conditions` table with no key is an error, not a match-all: `[budget]` is the match-all. There is
no `rules` condition: a budget for one rule is an exception, with its reason, owner and expiry.

**`[[exceptions]]`**

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `name` | string | yes | Unique in the file; a ticket id works well. |
| `rule` | rule UUID | yes | One rule. An exception never covers a condition. |
| `tenants` | list of tenant names | no | Narrows it to these tenants. |
| budget keys | as above | at least one | The budget while it lasts. `breach = "off"` lifts every limit: a breach is still measured, at level `off`. |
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
4. Resolve `unmeasured` and `estimated_breach` that no step set to the resulting `breach`, and cap
   `estimated_breach` at `breach` (a higher value is lowered to it; its source is then `as breach`). A value a step set explicitly stays: `unmeasured = "error"` in
   `[budget]` does not follow a later override's `breach = "off"`, which is why the complete file
   leaves it to its default.

This is the rule `.gitattributes` and `.editorconfig` follow, so it reads top to bottom: put broad
overrides first and specific ones last. In 4.2, a High-severity Splunk rule on `splunk-soc-emea`
gets `daily_mean = 10` and `daily_peak = 40`, because `emea-splunk` comes after `precise-high`; put
`precise-high` last to make severity win instead. `informational` comes last so that no later
entry can turn an informational rule's `breach` back on.

When an exception for every tenant and one with `tenants` both match a rule and tenant, the one
with `tenants` applies; if it has expired, the one for every tenant applies, and the result still
carries `exception_expired`. Overlap is checked whatever the expiry dates. Two exceptions that both list the tenant, or two for every tenant, are an
error (`backtest_exception_overlap`).

Every result records where each key came from (`budget.from`), and `opentide backtest --plan`
prints it without a tenant:

```text
Rare parent of rundll32 on splunk-soc-emea
  daily_mean        10       override emea-splunk  (precise-high set 2, overridden)
  daily_peak        40       override emea-splunk
  max_increase      2        [budget]
  breach            error    [budget]
  unmeasured        error    as breach
  estimated_breach  warning  [budget]
```

#### 4.5 Exceptions

An exception is a budget for one rule (on some tenants, or all) with a reason, an owner and an
expiry. It is how a rule that is noisy by design merges.

- **It lands first.** In CI, budgets and exceptions come from the trusted configuration, the
  default branch's copy that `opentide setup ci` restores before any credential is used
  (`trusted_config`). A pull request therefore cannot raise its own budget. A rule over budget whose
  exception the same pull request adds stays `over`, with the note `exception_pending`: the head's
  `backtest.toml` is read for that note alone, and a head file that fails validation is reported by
  `validate`, not by the backtest. The report
  prints the exception to merge first, filled in from the measured values with 20% headroom,
  rounded up:

  ```toml
  # Over budget on sentinel-prod. To accept it, merge this into backtest.toml first:
  [[exceptions]]
  name = "TODO-ticket"
  rule = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"
  tenants = ["sentinel-prod"]
  daily_mean = 50                # measured 41.2, plus 20% headroom
  daily_peak = 117               # measured 97, plus 20% headroom
  reason = "TODO"
  owner = "TODO"
  expires = 2027-03-13           # today + max_exception_days
  ```

  Merge it through a pull request that `CODEOWNERS` on `backtest.toml` routes to the budget's
  owners, then re-run the rule's check.
- **It expires.** `expires` is a date at most `max_exception_days` after the day `validate` checks
  it (`backtest_exception_too_long`). Checking against the current date, not a commit date, keeps
  the bound honest: a commit date is the author's to set, and absent from a shallow clone.
- **An expired exception simply stops applying.** The rule is held to the budget it would have
  without it, and its result carries the note `exception_expired`. `validate` warns
  (`backtest_exception_expired`), so trunk never turns red on a date: only the next pull request
  that changes the rule, and only if the rule is over its budget, fails.
- `would_deactivate` cannot be excepted.

#### 4.6 Adopting the gate on an existing catalogue

A catalogue that turns the gate on already has noisy rules. Two rules keep it from blocking every
unrelated edit:

- **Unchanged rules are skipped.** When the block and query text the deploy would send a tenant are
  byte-identical on the base and the head, that tenant's result is `skipped` (`unchanged`): no
  query is sent and nothing is gated. Editing a rule's description, tags or references costs
  nothing.
- **Grandfathering.** With `grandfather = true` (the default), a changed rule whose base version is
  already over its budget on a tenant is held to "no worse": its head version passes when its
  `daily_mean` and `daily_peak` are each no higher than the base's, over the same window. The
  result is `grandfathered`, at its level as `over` but never above `warning`. "Over budget on the
  base" uses the head's resolved budget. A base that is unreachable, a lower bound, or measured
  over an effective window under 3 days grandfathers nothing. A team that wants every touched rule brought under budget sets `grandfather = false`,
  globally or in an override.

`opentide backtest --all` measures the whole catalogue against its budgets, with no base: nothing
is grandfathered, so every rule over budget is `over`. That is the debt report a team burns down.

A rule whose change retires it (its status now maps to `DISABLEMENT` or `DELETION`, or its file is
deleted) is `skipped` (`retired`): no query is sent and nothing is gated.

#### 4.7 Layers and trust

`backtest.toml` follows [configuration.md](https://github.com/opentidehq/specifications/blob/main/specs/configuration.md):
the bundled default, then the workspace's file, then a parent instance's; tables merge key by key.
`[[overrides]]` and `[[exceptions]]` merge by `name`, like `sharing.toml`'s arrays, but whole: an entry
with a name already present replaces that entry in place, keeping its position (its keys are not merged
one by one, so a layer never inherits half of a budget or a stale `reason`), and a new name is
appended after the earlier layers' entries. An inherited entry cannot be removed, only replaced. The bundled default ships `[backtest]` and `[budget]` with the defaults
of 4.3, and no overrides or exceptions.

The trusted configuration covers the whole `.opentide/configurations` directory, platform files
included. A pull request that changes a tenant's modifiers, exclusions or routing is backtested
with the base branch's, so the change's own effect on volume is not measured until it merges. Every
result of such a pull request carries the note `config_changed`.

Severity, status and flags are read from the rule at the head, because they are the rule's own.
A change to one of them is in the diff, and the report names the override it selected.

`opentide deploy` never reads `backtest.toml`. The budget is a review gate, not a deploy gate.

#### 4.8 Validation

`validate` checks the file, and `backtest` refuses to run on a file that fails (exit 2).

| Code | Level | When | Failing example |
|------|-------|------|-----------------|
| `backtest_unknown_key` | error | A key the tables above do not have. | `[budget] alerts_per_day = 5` |
| `backtest_invalid_value` | error | A file that is not valid TOML, or a value of the wrong type or out of range: a level, a duration, a number, a date, a rule UUID that is not lowercase canonical, an empty or blank `name`, `reason` or `owner`. | `breach = "fail"` |
| `backtest_unknown_selector` | error | A condition names a platform, tenant, status or severity that does not exist. | `conditions = { severity = ["high"] }` |
| `backtest_missing_key` | error | An override without `name` or `conditions`, or an exception without `name` or `rule`. | `[[overrides]]` with only `daily_mean = 2` |
| `backtest_empty_conditions` | error | An override whose `conditions` is empty or has an empty list, or that sets no budget key. | `conditions = {}` |
| `backtest_duplicate_name` | error | Two overrides, or two exceptions, with one `name` in one file. | |
| `backtest_peak_below_mean` | error | A resolved budget, for some rule and tenant, has `daily_peak < daily_mean`. Names the override or exception that set the larger mean. | an exception with `daily_mean = 60` and no `daily_peak`, under the bundled `daily_peak = 25` |
| `backtest_exception_incomplete` | error | An exception without `reason`, `owner`, `expires`, or without a budget key. | |
| `backtest_exception_too_long` | error | `expires` more than `max_exception_days` after today (UTC). | `expires = 2028-01-01` |
| `backtest_exception_overlap` | error | Two exceptions for one rule both list a tenant, or both have no `tenants`. | |
| `backtest_exception_expired` | warning | `expires` is before today (UTC). The exception no longer applies. | |
| `backtest_exception_stale` | warning | An exception names a rule absent from the catalogue, or a tenant the rule does not deploy to. It applies to nothing, so a change that deletes a rule or a tenant is never blocked by the exception that names it. | |

Platforms, tenants, statuses and severities are checked against the configuration the file is read
with (in CI, the trusted one); rules against the catalogue being backtested (the head).

### 5. Measuring a rule

#### 5.1 Which rules and tenants

- `--changed` selects the rules whose files the change touches, against the merge base, as
  `validate query --live --changed` does.
- Each rule is measured where its release would deploy it: a rule in any status that maps to
  `PREVIEW`, `RELEASE` or `UNIVERSAL` is measured on the tenants its `RELEASE` deploy reaches, with
  the block compiled as released. The budget protects the production queue, and a rule in
  `DEVELOPMENT` is on its way there. Some blocks differ between strategies (SecOps `alerting` is off
  under `PREVIEW`), which is why the released block is used.
- `--as-deployed` asks a different question: it measures each rule where and as its current status
  deploys it, for example a `DEVELOPMENT` rule on its staging tenant.
- Rules whose status maps to `INERT` produce no result; those that map to `DISABLEMENT` or
  `DELETION` are `skipped` (`retired`) (4.6).
- `--tenant` narrows the tenants. It never adds one the rule does not deploy to.

#### 5.2 The window

- `to` is the last UTC midnight at least one hour before now, so the last day's late data has
  landed. `from` is `to − window`.
- The window is whole days, so `daily_peak` compares whole days. Every run within a UTC day reads
  the same window: a re-run of an approved pull request, base and head, and a cache keyed on the
  compiled rule, the alert model, the tenant and the window all see the same data.
- `--from` and `--to` (dates) set the window explicitly.
- The **effective window** starts at the first run whose whole read span (5.3) has data on the
  tenant. When retention or a new tenant makes it shorter than `window`, the rate is computed over
  it and the result carries the note `clipped`. That is not a lower bound: the rate is measured on
  fewer days, not undercounted. An effective window under 3 days is `incomplete`, unless the
  result is already `over`.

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
| Sentinel scheduled | `scheduling.frequency` (5m–14d) | `scheduling.lookback` (5m–14d, ≥ frequency) | 5m, built in **(unverified)** | event (`TimeGenerated`) |
| Sentinel NRT (`scheduling.nrt`) | 1m | 1m | 2m | ingest |
| Defender | `schedule.frequency`, `<n>H` or `<n>D` | `schedule.lookback` when set (beta; ≥ frequency, ≤ 30d); else, for a query that reads a Defender XDR table, fixed by frequency (1H→4h, 3H→12h, 12H→48h, 24H→30d); else the frequency | — | ingest prefilter |
| Defender `NRT` | streaming | — | — | ingest |
| Splunk (`platform::splunk::1.0`) | `scheduling.schedule.cron` or `frequency` | `scheduling.timerange.earliest`..`latest`, or `scheduling.timerange.lookback`, with the tenant's skew | in the offsets | event (`_time`) |
| Splunk `scheduling.type = "Real Time"` | streaming | — | — | event |
| Elastic | `scheduling.interval` | `interval` + `scheduling.lookback` | — | `@timestamp` or the override |
| CrowdStrike | `schedule.frequency`, runs only between `schedule.start` and `schedule.end` when set | `schedule.lookback` | — | event |
| Graylog | `schedule.every` (default 5m) or `schedule.cron` with `schedule.timezone` | `schedule.window` (default `every`; required with `cron`) | until indexed | event |
| Exabeam | 4m, masked to the block's `schedule` recurrences when set | 4m | `delay` (7m–180m; 7m when null) | `approxLogTime` |
| Google SecOps | the block's `run_frequency` (`LIVE`, `LIVE_CUSTOMIZABLE`, `HOURLY_CUSTOMIZABLE`, `DAILY`), applied by the test rule itself | `match.window` | `schedule.late_arriving_data_adjustment`, `schedule.ensure_enrichment_completeness` | event |
| Datadog real-time | sliding | `detection.window`; `sequence`: `detection.steps[].window` | — | event |
| Datadog scheduled (`schedule.rrule`) | the recurrence, in `schedule.timezone`, from `schedule.start` | `detection.window` | — | event |
| SentinelOne, Carbon Black | streaming | — | — | event |

**Phase.** A real rule's runs are anchored to when it was enabled, not to the epoch. For a
row-wise rule the anchor changes nothing. For an aggregating rule (a threshold, a
`summarize ... by`, a `stats count by`) bucket edges move with it, and so can the count.
`--phases N` replays at N evenly spaced anchors and gates on the highest `daily_mean` and the
highest `daily_peak`, each over the anchors. The default is 1;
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
  day and day of week, replays those, and extrapolates each day's count with a 90% interval. The
  result is `estimated` with the note `sampled`. `daily_mean` and `daily_peak` are checked on their
  upper bounds and reported as point estimates; grandfathering and `max_increase` compare point
  estimates.
- **Self-check.** A folded replay re-sends three runs one by one and compares. On a mismatch the
  rule is measured run by run instead (sampled past the cost bound), with the note
  `self_check_mismatch`, which is a bug to file.
- **Time-relative text.** A query whose time functions cannot be rebased is replayed as written,
  `estimated`, with the note `time_relative_query`.
- **Base on demand.** With `--changed`, the base version is measured only when it is needed: when
  the head is over budget (for grandfathering) or `max_increase` applies.

#### 5.7 Fidelity

| Fidelity | Meaning |
|----------|---------|
| `native` | The platform's own engine replayed the rule over the window. |
| `replayed` | opentide replayed every run and applied the platform's alert model. |
| `estimated` | Anything less: a sample of runs (with a 90% interval, checked on its upper bound), a streaming rule approximated by a search and client-side grouping, a span past retention, or time functions that could not be rebased. The notes say which. |

A result with no fidelity is `unsupported` (6.1). Every fidelity is checked against the budget; the
level of an over-budget `estimated` result is `estimated_breach`, so a team that gates replays can
still only warn on estimates (4.3), and gate them too when the calibration report (10.3) supports
it.

#### 5.8 Completeness

A backtest never reports a count it knows is too low as if it were exact. A result's `lower_bound`
lists the reasons it may be too low; when it is not empty the count is a lower bound:

| Reason | When |
|--------|------|
| `truncated` | A row or detection cap was hit: Log Analytics' 500,000 records, Defender's 100,000 rows, SecOps's 10,000 test detections, Elastic's preview alerts. Counting queries are used where they exist, so this is rare. |
| `aborted` | A native preview stopped early (Elastic `isAborted`). |
| `partial` | The platform answered with a partial result (Log Analytics `LogsQueryPartialResult`). |
| `timed_out` | `[backtest] timeout` passed before the result finished. |
| `quota_exhausted` | The tenant's query quota was spent (Defender, 9). |

A lower bound that is already over budget is `over`: more data can only make it worse. One within
budget is `incomplete`, at `unmeasured`.

A result's `notes` say what else a reader should know. None of them makes the count a lower bound:

| Note | Meaning |
|------|---------|
| `clipped` | The effective window is shorter than `window` (5.2). |
| `sampled` | Runs were sampled under the cost bound (5.6). |
| `streaming` | A streaming rule approximated by a search and client-side grouping (5.6). |
| `retention_limit` | The rule's read span is longer than the platform's retention (a Microsoft Defender 24H rule's 30-day lookback), so it was approximated by one search over the window. |
| `self_check_mismatch` | A folded replay disagreed with its self-check (5.6). |
| `time_relative_query` | Time functions could not be rebased (5.6). |
| `state_reset` | A chunked native backtest lost suppression state at chunk boundaries (Elastic's 60-second preview calls, SecOps's 14-day test window), so the count may be too high. It is checked as it is; the boundaries are listed. |
| `exception_pending` | The change adds an exception that would cover this result (4.5). |
| `exception_expired` | The rule's exception has expired and no longer applies (4.5). |
| `config_changed` | The change touches `.opentide/configurations/`, which was read from the base (4.7). |

**Data presence.** Zero alerts means quiet only if the rule's source had data. Each result also
counts the source's events over the window with the rule's source filter alone (the table, index,
data view, repository or stream, before the detection logic). A query that reads several sources
counts each; `source_events` is their sum, and the status is `no_data` only when every source had
none.

### 6. Results and the gate

#### 6.1 Statuses

Each rule × tenant result has exactly one status. The first that applies, from the top:

| Status | When | Level |
|--------|------|-------|
| `skipped` | Nothing to measure: the compiled rule is identical on base and head (`reason: unchanged`), or the change retires the rule (`reason: retired`) (4.6). No query sent. | `off` |
| `unreachable` | The tenant could not be queried: credentials refused, network, platform error. | `unmeasured` |
| `unsupported` | No backtest for the platform or the rule's type. | `info` |
| `would_deactivate` | The platform would have disabled the rule: a guardrail was crossed (5.4). Never excepted. | `breach` (`estimated_breach` when `estimated`), but never below `warning` |
| `excepted` | An exception applies, the result would be `over` without it, and with it the result is within budget or its resolved `breach` is `off`. | `info` |
| `grandfathered` | Over budget, already over on the base, and no worse (4.6). | its level as `over`, but never above `warning` |
| `over` | A budget key is breached: `daily_mean`, `daily_peak` or `max_increase` (a lower bound counts: more data can only add alerts). | `breach`; `estimated_breach` when the result is `estimated` and not a lower bound |
| `incomplete` | A lower bound within budget, or an effective window under 3 days (5.2, 5.8). | `unmeasured` |
| `no_data` | The rule's source had no events in the window, so zero proves nothing (5.8). | `warning`, or `breach` when that is lower |
| `within` | Within budget. | `off` |

Levels are ordered `off` < `info` < `warning` < `error`. A result at `off` is listed only in
`--format json`. Each over-budget result names its `breaches`, so a reader sees which limit failed.

With the bundled configuration (`breach = "warning"`), no status reaches `error`: the first release
reports and fails nothing. One key, `breach = "error"`, turns on the whole gate, fail-closed:
`over`, `would_deactivate`, `incomplete` and `unreachable` then fail. `unsupported` and `no_data`
never fail: there is nothing to count, and the report says so.

#### 6.2 Exit codes

| Code | When |
|------|------|
| 0 | No result at `error`. |
| 1 | A result at `error`. |
| 2 | Usage error, or a `backtest.toml` with an `error`-level code (4.8). Never a pass. |

A tenant whose credential variables are unset, or whose credentials are refused, is `unreachable`
(at `unmeasured`), and the report names the variables to set. So a pull request from a fork, or the
first run before secrets exist, fails only once the gate is on. A team that wants unreachable tenants
reported but not failing sets `unmeasured = "warning"`; there is no separate exit code for them. The
generated CI step fails on any non-zero code.

### 7. The command

#### 7.1 Usage

```text
opentide backtest [--platform P]... [--tenant T]...
                  [--changed | --all | --file F... | --uuid U...]
                  [--window 14d | --from DATE --to DATE] [--phases N] [--no-base]
                  [--as-deployed] [--plan] [--calibrate] [--samples N]
                  [--format table|json|markdown|sarif] [--output PATH]
```

- **`--changed`** measures the head of each changed rule and, when needed (5.6), its base version,
  over the same window. `--no-base` skips the base: `max_increase`, grandfathering and `unchanged`
  are then not available.
- **`--all`** measures every rule against its budget: the catalogue's debt report.
- **`--plan`** needs no tenant. For each rule × tenant it prints the schedule and alert model, the
  number of runs, the data span required, the plan and fidelity it expects, the queries it would
  send, and the budget that applies with each key's source (4.4). `validate` reuses it to warn when
  a rule's lookback cannot fit in its platform's retention.
- **`--as-deployed`** measures each rule as its current status deploys it (5.1).
- **The cache** is local (`.opentide/cache/backtest/`, git-ignored) or the CI cache, keyed on the
  compiled rule, the alert model, the tenant and the window.

#### 7.2 Output

The `--json` envelope's `data`:

```json
{
  "window": {"from": "2026-11-20T00:00:00Z", "to": "2026-12-04T00:00:00Z", "days": 14},
  "results": [{
    "rule": {"uuid": "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40", "name": "Rare parent of rundll32", "path": "rules/rundll32_rare_parent.yaml"},
    "platform": "sentinel",
    "tenant": "sentinel-prod",
    "status": "over",
    "level": "error",
    "reason": null,
    "fidelity": "replayed",
    "plan": "folded",
    "window": {"from": "2026-11-20T00:00:00Z", "to": "2026-12-04T00:00:00Z", "days": 14},
    "schedule": {"every": "1h", "lookback": "2h", "delay": "5m", "runs": 336},
    "alerts": 577,
    "daily_mean": 41.2,
    "daily_peak": {"date": "2026-11-26", "alerts": 97},
    "daily": [38, 41, 29, 44, 40, 39, 97, 42, 35, 37, 31, 36, 33, 35],
    "interval": null,
    "source_events": 1840233,
    "lower_bound": [],
    "notes": [],
    "queries_sent": 2,
    "base": {"daily_mean": 3.2, "daily_peak": {"date": "2026-11-26", "alerts": 9}},
    "budget": {
      "daily_mean": 5, "daily_peak": 25, "max_increase": null, "breach": "error",
      "unmeasured": "error", "estimated_breach": "error", "grandfather": true,
      "from": {"daily_mean": "[budget]", "daily_peak": "[budget]", "max_increase": "[budget]",
               "breach": "[budget]", "unmeasured": "as breach", "estimated_breach": "as breach",
               "grandfather": "[budget]"}
    },
    "breaches": ["daily_mean", "daily_peak"],
    "exception": null
  }],
  "summary": {"within": 12, "over": 1, "grandfathered": 0, "excepted": 1, "incomplete": 0,
              "no_data": 1, "unsupported": 2, "unreachable": 0, "would_deactivate": 0,
              "skipped": 30}
}
```

- `reason` is set for `skipped` (`unchanged`, `retired`). `plan` is `native`, `folded`, `per_run`
  or `estimate` (5.6). `interval` is `{"daily_mean": {"low": …, "high": …}, "daily_peak": {…}}`
  for a sampled result. `exception` is `{"name": …, "owner": …, "expires": …}` when one applies or
  is noted. `lower_bound` and `notes` take the values of 5.8. `budget.from` names, per key,
  `[budget]`, `override <name>`, `exception <name>` or `as breach`.
- Durations are written as in `backtest.toml`, timestamps in RFC 3339.
- **`--format table`** prints one row per result above `off`: rule, tenant, status, mean and peak
  with the breached limit marked, the budget, the base and the fidelity.
- **`--format markdown`** writes the pull-request summary: results at `error` first, then
  warnings; per result the limit breached, the base, a sparkline of `daily`, the budget and where
  it came from, the command that reproduces it locally (`opentide backtest --uuid U --tenant T
  --samples 5`), and for an over-budget rule the exception to merge first (4.5).
- **`--format sarif`** puts one result on each rule's file for each result at `info` or above, so
  the breach shows on the diff: `error` → `error`, `warning` → `warning`, `info` → `note`.
- **Data stays out of reports.** Results carry counts, never rows. `--samples N` adds up to N
  grouping keys (the noisiest entities) to the JSON and the table only, never to Markdown or
  SARIF, because pull-request comments are widely readable.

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
  and `--all` are commands a team schedules itself.
- **Rollout.** The bundled `breach = "warning"` makes the first release report only (6.1). A team
  turns `breach = "error"` on in its own `backtest.toml`, through a reviewed pull request, globally
  or per platform with an override.

### 9. Safety and cost

**Read-only by construction.** Each platform's backtester uses only search, preview and test
endpoints. These write endpoints are refused in its module and named in a test that greps for them:
Graylog `/execute`; Elastic `_bulk_action` (`run`, `fill_gaps`); SecOps `retrohunts.create`;
Defender `detectionRules` writes; Datadog historical jobs. SecOps retrohunts persist detections
and raise SOAR alerts, so they are never used: the test rule covers any window, 14 days a call.
One per-tenant opt-in lifts one write:

- `native_jobs = true` lets Datadog run a historical job (beta; it creates a job object, notifies
  no one, and needs `security_monitoring_rules_write`).

It lives under the tenant's `[tenants.backtest]` table in the platform's configuration file, which
may also hold a separate read-only credential that replaces the tenant's `setup` credentials for
backtests. That is the recommended set-up, not a requirement: CI then needs no write scope for a
backtest. Some native plans need more than read (Elastic's rule preview, Datadog's jobs); with a
read-only credential they fall back to replay or estimate, and the result says so.

**Cost.** Backtests share the tenants' query capacity with the SOC's own hunting.

- Folding first, so most rules cost one or a few queries; `unchanged` rules cost none, and a base
  version is measured only when it is needed (5.6).
- `max_queries_per_rule`, then sampling.
- Per-platform concurrency defaults below the vendor limits (CrowdStrike's 30 concurrent searches
  are shared with production, so the backtest uses 2).
- Defender's query time is metered per tenant across a process and stops with `quota_exhausted`
  (a lower bound) before Defender blocks the tenant's own hunting.
- `[backtest] timeout` bounds the whole command, so a large fleet cannot hold a runner for hours.

### 10. Accuracy

A backtest is only useful if the number is right, and only safe if a wrong number is visible.

#### 10.1 Where a backtest can be wrong

| Source of error | Effect | What the design does |
|-----------------|--------|----------------------|
| The past is not the future: new log sources, seasonal load | Either way | A rate over 14 days, a peak for bursts, calibration over time; noted on every report. |
| Late-arriving data | Under-estimate near `to` | Whole days ending an hour after midnight; platforms' own delays modelled (Sentinel 5m, Exabeam `delay`, SecOps `late_arriving_data_adjustment`). |
| Retention or tenant age shorter than the window | Fewer days measured | `clipped`, an effective window, `incomplete` under 3 days; `--plan` warns before any query. |
| Row and detection caps | Under-estimate | Count queries and bins instead of rows; `truncated` is a lower bound, which fails closed. |
| State across runs (suppression, throttling, dedup, open signals) | Either way | Simulated in run order; chunk boundaries reported (`state_reset`). |
| Phase of the schedule | Either way, for aggregating rules | `--phases N`, gated on the highest. |
| Time-relative query text (`now()`, `ago()`) | Either way | Rebased per run on the syntax tree; otherwise `time_relative_query` and `estimated`. |
| Per-tenant differences (exclusions, exception lists, watchlists, lookups) | Either way | The tenant's own compiled rule; lookups and watchlists are read as they are now (noted). |
| Folding a query that is not row-wise | Wrong count | The parser decides; the self-check re-runs samples and downgrades on mismatch. |
| A configuration change in the same pull request | Not measured | `config_changed` on every result (4.7). |
| A platform's alert semantics misread | Systematic | Calibration against the platform's real alerts (10.3). |
| No data in the source | False "quiet" | `source_events`, `no_data`. |

#### 10.2 Testing the simulator

The simulator is a pure function from rows to alerts, so most of its correctness is proven offline:

- **Semantics fixtures**, one per alert-model behaviour in Appendix A, each naming its source:
  Sentinel's 149 + 1 summary and NRT's 29 + 1; Defender's `single_alert` (and
  its entity dedup, once probed); Elastic's document dedup and ES|QL without `_id`; Graylog's event per hop;
  Splunk throttling with a missing field; Datadog keep-alive and maximum duration; CrowdStrike
  verbose and summary; Exabeam suppression and active-hours masking; SentinelOne cool-off.
- **Properties:** a lower threshold never lowers the count; a longer suppression never raises it when
  every run raises at most one alert (restated with backtest 1.2: a longer whole-rule window over runs
  that raise several alerts can skip a small run and let a larger one through);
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
  friction (4.5), and costs small teams a round trip. The report prints the exception to merge,
  filled in, so the round trip costs a review, not a measurement.
- **Conditions read the rule.** `severity`, `status` and `flags` are the author's to change, so a
  change that lowers a rule's severity can select a looser override. The change is in the diff, and
  the report names the override that applied (4.7).

| Risk | Mitigation |
|------|------------|
| Load on production tenants and quotas. | Folding; `unchanged` rules skipped; `max_queries_per_rule`; per-platform concurrency; Defender metering; `timeout`; the cache. |
| A false pass lets a noisy rule through. | Lower bounds fail closed; `no_data` surfaced; the self-check; calibration; `warning` before `error`. |
| A false fail blocks a good rule. | Exceptions; grandfathering; whole-day windows stable within a day; `--plan` shows the budget before any query. |
| Data leaking into PR comments. | Counts only; samples only in JSON and the local table, on request. |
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
| **A `mode` switch plus `on_*` policies**, the first draft's. | Two vocabularies (`enforce`/`warn` and `pass`/`fail`) for one idea. One vocabulary, lint's levels, on the budget. |
| **A `[gate]` table with a level per outcome** (`incomplete`, `no_data`, `unsupported`, `unreachable`, `expired_exception`), the second draft's. | Five global keys, three defaulting to `error`, so the "opt-in" gate failed pull requests with no configuration, and none could be scoped to a tenant. One overridable key, `unmeasured`, that follows `breach`, and fixed levels for the rest. |
| **Specificity, as `drift.toml` resolves its policy** (fields > tenant > platform > kind). | It works for drift's four dimensions, which nest. Budgets have five that do not (a severity is not more specific than a tenant), so a ranking would be arbitrary. File order states the precedence in the file itself. |
| **A `fidelity` condition** in overrides, to warn on estimates. | It is placed in file order like any override, so an estimates override placed last turns an informational rule's `off` back into `warning`. `estimated_breach` is a cap, never above `breach`, so it cannot. |
| **A `rules` condition** in overrides. | A per-rule budget with no reason, owner or expiry: a way around exceptions. |
| **`increase = { percent, per_day }`**, breached only when both limits are, the second draft's. | Two limits joined by "and" to keep a percentage from flapping on small bases. An absolute rise, `max_increase`, has the same unit as every other key and does not flap. |
| **`measure_as` in the file.** | It is a question (measure as released, or as deployed today), not a policy, so it is a flag: `--as-deployed`. |

## Unresolved questions

The review of this revision took a position on every design question of the second draft. They
are recorded here, with their answer, so that the acceptance does not reopen them:

1. **Exceptions in the same pull request.** Pending until merged (4.5) is the only flow in 1.0,
   with a ready-to-paste exception in the report. A CI-specific `CODEOWNERS` approval check may come
   later.
2. **Configuration changes.** Measured with the base's configuration, and every result carries
   `config_changed` (4.7). Reading the head's routing would trust an unreviewed file.
3. **Read-only credentials.** Recommended, never required. A native plan that needs more falls back
   to replay or estimate, and the result says so (9).
4. **Incidents.** Not budgeted in 1.0; reported beside alerts where the store exposes them.
5. **Default budget.** 5 a day and 25 on any day, until calibration data from users says otherwise.
6. **Severity source.** The rule's severity, which every platform shares. A block-level severity
   (Sentinel `alert.severity`, Splunk `trigger.severity`) is not consulted.
7. **A scheduled job.** None in 1.0. `--calibrate` and `--all` are commands a team schedules.
8. **Large fleets.** `timeout` and `max_queries_per_rule` bound a run; a per-rule aggregate budget
   across tenants is a pool (Future possibilities).
9. **Tenant names in reports.** Not redacted. They are configuration names, already in the
   repository.

These remain facts to probe during implementation. Until a probe settles one, the platform's
model follows the position given, and its `backtest` capability stays `no`:

10. **Sentinel results simulation API (unverified).** Not used; if an ARM endpoint exists, it is a
    calibration aid, since it counts results, not alerts.
11. **SentinelOne "Simulate" API (unverified).** Not used.
12. **Datadog historical job limits (unverified).** Maximum range, concurrency, and that a job with
    no notifications notifies no one. Probe: a job on the maintainers' tenant.
13. **Defender quota, per-run cap and deduplication (unverified).** Whether Graph
    `runHuntingQuery` shares the 45 calls a minute and 4 hours a day; whether alerts are capped at
    150 a run; whether runs that see the same entities raise one alert. Probe: meter a 200-query
    backtest; calibration on a deployed rule.
14. **Carbon Black watchlist alert grouping (unverified).** By `threat_id`? Probe: calibration.
15. **SecOps late data.** Does the test rule apply `late_arriving_data_adjustment` re-runs, or count
    each detection once? Probe: calibration.
16. **Guardrails (unverified).** CrowdStrike's 50 or 100 outcomes a day, Exabeam's 50 triggers in 5
    minutes, SentinelOne's 2,000,000 correlation entities, and the CrowdStrike frequency and
    lookback bounds. Probe: vendor documentation or support; until then `would_deactivate` is not
    reported for that platform.

## Future possibilities

**A deadline for grandfathering** (`grandfather_until = 2027-06-30`), after which a grandfathered rule
is held to its budget, and **a window per override**, for rules that run weekly or monthly. Both are
additive keys once teams have run 1.0.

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
on a schedule (unresolved question 7, a scheduled job) and stored as a CI artifact or committed state, and a rule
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
| `datadog` | `estimated`, or `native` with `native_jobs` | Logs aggregate plus the signal model; scheduled rules replayed per run; or a historical job | Beta API for jobs; rules on signals or third-party findings are `unsupported` |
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

- **Schedule.** `schedule.frequency` is `NRT`, `<n>H` or `<n>D`. The beta `schedule.lookback`
  (≥ the frequency, ≤ 30 days) sets the lookback when present. Without it, a query that reads a
  Defender XDR table gets a fixed lookback per frequency (1H→4h, 3H→12h, 12H→48h, 24H→30d), which
  is also what deploy sends; a query over Microsoft Sentinel data only, or another frequency, reads
  one frequency back. Graph accepts custom frequencies (`PT2H`, `PT6H`, `P2D`, observed
  2026-12-11; microsoft-defender-1.0). The service prefilters on `ingestion_time()`.
- **Alert model.** One alert per result (`alert.grouping = alert_per_event`, the default); with the
  beta `single_alert`, one per run, which "does not merge alerts across runs". A cap of 150 per run
  and deduplication of runs that see the same entities are **(unverified)** (unresolved question
  13). `incident.exclude_from_correlation` affects incidents only.
- **Retention.** 30 days (90 with an eligible licence). A 24H or 1D rule needs 30 days before the
  window starts, so it cannot be replayed on native data: it is `estimated`, one query over the
  window, deduplicated by entity. A 12H rule over 14 days needs 16 days.
- **Native.** None. Saving a rule runs it over the past 30 days and raises **real** alerts, so the
  backtest never creates a rule.
- **Limits.** 100,000 rows, a 10-minute timeout per query, and a per-tenant CPU quota (Microsoft's
  API terms: 45 calls a minute, 4 hours a day). Metered (9).

### A.3 Splunk Enterprise Security

- **Block.** This RFC reads `platform::splunk::1.0`. A later block revision (RFC 0030, draft) moves
  these fields (`schedule.cron`, `schedule.earliest`/`latest`, `realtime`, `trigger.mode`,
  `trigger.throttle`); its schedule and alert model are extracted when it lands, with the same
  semantics.
- **Schedule.** `scheduling.schedule.cron` (or `frequency`) and `scheduling.timerange.earliest`/
  `latest` (or `scheduling.timerange.lookback`), as deploy writes `cron_schedule` and `dispatch.earliest_time`/`latest_time`, with the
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
  `invocationCount`. Kibana replays the schedule itself, carrying executor state, so the per-run cap
  (`scheduling.max_alerts`, sent as `max_signals`, default 100), threshold, new terms, EQL
  sequences, suppression (`suppression.group_by`, `duration`, `missing_fields_strategy`) and
  document dedup are Elastic's own. Alerts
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
  applied by the test rule; the plan records it, with `schedule.late_arriving_data_adjustment` and
  `schedule.ensure_enrichment_completeness` where the frequency allows them.
- **Alert model.** The budget counts detections when the block's `alerting` is on in the measured
  strategy; `alerting` defaults to off under `PREVIEW`, which is one reason a rule is
  measured as released (5.1). With alerting off, detections are reported as `detections` and not
  budgeted. `options.suppression_window` is applied by the test rule. Each rule version is limited
  to 10,000 detections a day; a day past it sets `would_deactivate`.
- **Retrohunt** persists detections and raises SOAR alerts when alerting is on. Never used (9).
- **Retention.** 12 months by default.

### A.6 Datadog Cloud SIEM

- **Estimated by default.** `/api/v2/logs/analytics/aggregate` per query, bucketed at
  `detection.window` and grouped by `group_by`; then `cases[].condition` on the aggregates, and an
  open signal absorbs matches while they arrive within `signal.keep_alive`, until
  `signal.max_duration`.
- **Native with `native_jobs`.** A historical job (`POST /api/v2/siem-historical-detections/jobs`)
  with the compiled rule and no notifications returns historical signals that notify no one.
- **Methods.** `threshold` and `new_value` are estimated; `sequence` is estimated per entity over
  `detection.steps[].window` and `within`; `anomaly` and `impossible_travel` are `unsupported`
  without the historical job. `third_party` rules and rules with a `from: signals` query are
  built on other alerts and are `unsupported` (3).
- **Scheduled rules** (`schedule.rrule`, `timezone`, `start`) run at their recurrences, each over
  `detection.window`: replayed run by run like any scheduled rule.
- **Signals.** Grouped by `signal.group_by`; `signal.keep_alive` (default 1h) and
  `signal.max_duration` (default 1d) are applied statefully. `signal.downgrade_non_production`
  changes a signal's severity, not its count.
- **Retention.** 12–15 months.

### A.7 SentinelOne

- Rules are real-time, `Single Event` or `Correlation`. Single event: one PowerQuery counts matching
  events. Correlation: sub-queries return events with the correlation entity and time, and the
  simulator applies `time_window`, `matches_required` and `match_in_order` per entity.
  `condition.cool_off` is applied statefully, when deploy sends it (sentinel-one-1.0 passes it
  through unconverted). Its upper bound and the 2,000,000-entity correlation guardrail are
  **(unverified)** (unresolved question 16).
- **Retention.** 14 days of Deep Visibility by default, up to 365.
- **Native.** The console's "Simulate" (7 days) has no API that was found **(unverified)**. Rule
  behaviour here comes from third-party documentation.

### A.8 CrowdStrike Falcon (Next-Gen SIEM)

- **Schedule.** `schedule.frequency` and `schedule.lookback` (vendor bounds of 5m and 168h
  **(unverified)**); runs outside
  `schedule.start`..`schedule.end` are dropped. Replayed through query jobs, folded when the CQL is
  row-wise.
- **Alert model.** `details.trigger = summary`: one outcome per non-empty run; `verbose`: one per
  row, capped at 50 per run. `details.outcome` is `detection` or `incident`; both count. Thresholds
  and grouping are in the CQL. **Guardrail (unverified):** the rule is deactivated past 50 outcomes a
  day when it runs more than once a day, 100 otherwise.
- **Limits.** 30 concurrent scheduled searches per customer, shared with production.

### A.9 Graylog

- **Schedule.** `schedule.every` and `schedule.window`, or `schedule.cron` with
  `schedule.timezone`. Equal values give tumbling windows; a longer window gives hopping windows,
  and Graylog raises an event per message per hop.
- **Alert model.** Filter-only: one event per message, capped by `event_limit` per run (1–1,000,
  default 100; filters only).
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
  under `test_mode`, which defaults to the tenant's `test_mode`. **Guardrail (unverified):** more than 50 triggers or 500 sequence matches in 5 minutes stops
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
- **Sysdig** (`platform::sysdig::1.1`). Falco rules run on syscalls that are not stored. A replay of `.scap` captures belongs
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
| `opentide-compile` | The schedule and alert model per block; the simulator (rows to alerts, pure); budget resolution and exceptions. All I/O-free. The per-tenant rule is `modifiers::rule_for_tenant`, its queries `rule_query::rule_queries`, and each query's text `RuleQuery::text_for(tenant)`, as `validate query --live` builds them; tenants from `plan::rule_tenants`; the CI step beside `ci::trusted_config`. |
| `opentide-analysis` | Query classification (row-wise, aggregating, time-relative) and the time and projection rewrites, per language, on the typed syntax tree. |
| `opentide-connectors` | The planner (runs, spans, folding, cost) and the executor: the planner needs `opentide-analysis`'s classification, and `opentide-compile` and `opentide-analysis` share a tier in `xtask/layers.toml`, so neither may depend on the other. A backtester per platform beside `query_runner()` (`QueryRunner`, `connector.rs`): native, rows, bins, source events, and the alert store for `--calibrate`. The drift read-backs (`drift/`) are the precedent for a per-platform, read-only module with recorded answers. |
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

## Appendix D. Changes in revision 3

Two independent reviews of the second draft: one read it as a detection engineer, a SOC lead and a
platform engineer would; the other checked every platform fact against opentide `70f2bac` and the
current platform specs.

**One switch, really opt-in**

- The second draft's `[gate]` defaulted `incomplete`, `unreachable` and `expired_exception` to
  `error`, so the "opt-in" gate failed pull requests with no configuration. `[gate]` is gone.
  `unmeasured` (incomplete and unreachable results) is a budget key that follows `breach` unless
  set, and overrides can scope it. `no_data` is a warning, `unsupported` is `info`,
  `would_deactivate` takes `breach` but never less than `warning`. With the bundled file nothing is
  at `error`; with `breach = "error"` the gate is fail-closed.
- An expired exception stops applying (note `exception_expired`) instead of having its own level.

**Fewer keys**

- `[backtest]` keeps `window`, `max_queries_per_rule`, `timeout`, and gains `max_exception_days`
  (from `[gate]`). `settle` and `min_window` are constants (an hour; 3 days). `measure_as` is the
  flag `--as-deployed`.
- `increase = { percent, per_day }` is `max_increase`, alerts a day over the base.
- `waive = true` is gone: an exception sets `breach = "off"`.
- `rules` is no longer a condition: a budget for one rule is an exception.
- `estimated_breach` caps the level of an over-budget estimate. It replaces the second draft's
  platform-list override, which keyed on the wrong thing and, placed last, turned informational
  rules' `off` back on.

**Fewer words in a result**

- Statuses: `unchanged` and `retired` are `skipped` with a `reason`; `excepted_pending` is `over`
  with the note `exception_pending`. Every status has a level, in one table.
- Fidelity: `native`, `replayed`, `estimated`. `sampled` is an `estimated` result with the note
  `sampled`; `unsupported` is a status only.
- `flags` is split: `lower_bound` (the reasons a count may be too low) and `notes` (everything
  else, which never changes the count's direction). `quota_exhausted` is a lower-bound reason.
- The table names the breached limit and the base; the Markdown report gives the command that
  reproduces a result and the exception to merge first, filled in from the measurement.
- `--all` is the catalogue's debt report; the base version is measured only when needed.

**Platform facts corrected**

- Defender: the fixed lookbacks apply only to queries that read Defender XDR tables; custom
  frequencies are accepted; `schedule.lookback` is ≤ 30 days. The 150 cap and entity dedup are
  unverified.
- Datadog: `sequence`, `third_party` and scheduled rules (`schedule.rrule`); rules on signals and
  third-party findings are `unsupported`; `signal.group_by` and the defaults of `keep_alive` and
  `max_duration`.
- SecOps: `late_arriving_data_adjustment` and `ensure_enrichment_completeness`; retrohunts are never
  used, so `allow_persisting` is gone and `native_jobs` is the one opt-in.
- Splunk: the RFC reads `platform::splunk::1.0`, with `scheduling.timerange.lookback`; RFC 0030's
  paths are mapped when it lands.
- Elastic: `scheduling.max_alerts` and the `suppression` fields. Graylog: `event_limit` bounds and
  defaults. Exabeam: `test_mode` defaults to the tenant's. Sysdig: `platform::sysdig::1.1`.
- CrowdStrike's bounds and guardrail, Exabeam's and SentinelOne's guardrails, and Sentinel's built-in
  delay are marked unverified; `would_deactivate` is not reported for a platform until its
  guardrail is confirmed.

**Questions**

- Every design question has a recorded position; the vendor probes remain, each holding its
  platform's `backtest` capability at `no` until settled.

**Acceptance review**

An adversarial review of this revision, before acceptance, settled what did not compose:

- Unset or refused credentials are `unreachable`, never exit 2, so the bundled file fails no pull
  request; exit 2 is a usage or `backtest.toml` error.
- An exception naming a deleted rule or tenant is `backtest_exception_stale`, a warning, so a
  deletion is never blocked by it. `backtest_missing_key` is added.
- `breach = "off"` still evaluates the limits (`over` at level `off`); `excepted` covers an
  exception with `breach = "off"`. A lower bound over budget is never softened by
  `estimated_breach`. Grandfathering needs a measured base, and `--all` grandfathers nothing.
- An exception with `tenants` wins over one for every tenant.
- `status` matches the block's own status; `INERT` rules produce no result; `retention_limit`
  joins the notes; the exception template adds 20% headroom; SARIF levels and `plan` values are
  stated.

- Exit code 3 is gone: an `unreachable` result at `error` exits 1 like any other, and a team that
  wants unreachable tenants reported but not failing sets `unmeasured = "warning"`, so one key
  covers what a separate code did. Drift reports an incomplete run the same way.
- `[[overrides]]` and `[[exceptions]]` merge on `name` but are replaced whole, unlike
  `sharing.toml`'s entries, which merge key by key: a layer never inherits half a budget.
