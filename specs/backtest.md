---
spec: backtest
version: "1.19"
schema_id: backtest.policy::1.0
status: normative
supersedes: null
---

# Backtesting and alert budgets

## Summary

A rule that passes `validate` can still flood a SOC. `opentide backtest` replays a rule on the tenants it deploys to, over a past window of whole UTC days, and counts the **alerts** it would have raised, not the rows its query returns: it reproduces the rule's schedule, its trigger, its per-run caps, its grouping and deduplication, and its suppression state across runs. **Alert budgets** set how many alerts a rule may raise on a tenant, as a mean per day and on the busiest day, and a pull request whose rule is over budget fails once the gate is on.

The policy lives in one file, `.opentide/configurations/backtest.toml`, with the contract `backtest.policy::1.0`: one default `[budget]`, named `[[overrides]]` applied top to bottom, and `[[exceptions]]` that let one rule exceed its budget for a stated reason, until a date. The bundled default reports and fails nothing; `breach = "error"` turns on the whole gate, fail-closed. Every result says how it was measured (`native`, `replayed` or `estimated`), and a count known to be too low is a lower bound that never passes as within budget.

This spec is the normative text of accepted [RFC 0023](../rfcs/0023-backtesting-and-alert-budgets.md). The per-platform research behind [Platforms](#platforms) is the RFC's Appendix A.

## Requirements

Measuring:

- An implementation MUST NOT create, update, enable, disable or delete a rule, alert, detection, event, job or notification on a tenant while backtesting. The one exception is a Datadog historical job on a tenant whose `[tenants.backtest]` sets `native_jobs = true` ([Safety and cost](#safety-and-cost)).
- A backtest of a rule on a tenant MUST use the block and query text the deploy sends that tenant, after its [modifiers](modifiers.md) and exclusions, compiled for the strategy of [Rules and tenants](#rules-and-tenants).
- The schedule, the read span and the alert model MUST be those of the request the deploy sends that tenant, not a second reading of the block: a value the deploy converts is replayed as converted.
- A result MUST count alerts as [What counts as an alert](#what-counts-as-an-alert) defines them for its platform, never the rows its query returns.
- Every result MUST carry its status, its level, its effective window, and, unless it is `skipped`, `unreachable` or `unsupported`, its fidelity.
- A result whose count may be too low MUST list why in `lower_bound`, and such a result within budget MUST be `incomplete`, never `within`.
- A result with no events in the rule's source over the window MUST be `no_data`, never `within`.
- A platform or rule type with no backtest MUST give `unsupported`, never a count.
- A run's window MUST be whole UTC days, so that every run within one UTC day reads the same window.

Budgets:

- `backtest.toml` MUST contain only the keys of [The budget file](#the-budget-file). A file that fails [Validation](#validation) at `error` MUST stop `opentide backtest` with exit 2 before any query.
- The budget of a result MUST be resolved as [Which budget applies](#which-budget-applies) states. It depends only on the configuration, the rule and the tenant, never on the order in which files or rules are read. The level of an over-budget `estimated` result is then `estimated_breach`.
- In CI, budgets and exceptions MUST be read from the trusted (base-branch) configuration. An exception the change itself adds MUST NOT apply.
- An exception MUST have `reason`, `owner` and `expires`, and `expires` MUST NOT be more than `max_exception_days` after the date it is validated. An expired exception MUST NOT apply.
- With the bundled configuration, no result MUST be at level `error`.
- `opentide deploy` MUST NOT read `backtest.toml`.

Reports:

- A report MUST carry counts, never rows. Grouping keys (`--samples`) MUST NOT appear in Markdown or SARIF output.
- A run that cannot start (a usage error, an invalid `backtest.toml`) MUST exit 2, never 0 ([Exit codes](#exit-codes)).

## Definition

### Terminology

| Term | Meaning |
|------|---------|
| **Backtest** | Replaying a rule over a past window on one tenant to count the alerts it would have raised. Read-only: it never raises a real alert. |
| **Window** | `[from, to)` in UTC, whole days. A run belongs to the window when its run time falls in it ([The window](#the-window)). |
| **Run** | One scheduled execution of a rule: a run time `t`, reading `[t − delay − lookback, t − delay)`. |
| **Alert model** | How a platform turns one run's results into alerts: per run or per result, threshold, per-run cap, deduplication across runs, suppression, guardrail ([The alert model](#the-alert-model)). |
| **Fidelity** | How the count was obtained: `native`, `replayed` or `estimated` ([Fidelity](#fidelity)). |
| **Budget** | The limits a rule must stay within on a tenant, and the levels of what does not ([Keys](#keys)). |
| **Override** | A named `[[overrides]]` entry: budget keys for the results its `conditions` match. |
| **Exception** | A reviewed, expiring budget for one rule, with a reason and an owner ([Exceptions](#exceptions)). |
| **Grandfathered** | A changed rule already over budget on the base branch, held to "no worse" instead of to the budget ([Adopting the gate](#adopting-the-gate)). |
| **Level** | What a result does to the check, as `validate`'s severities, ordered `off` < `info` < `warning` < `error`: `error` fails it, `warning` and `info` are reported, `off` is listed only in `--format json`. |
| **Calibration** | Comparing the backtest of a deployed rule with the alerts the platform actually raised over the same window ([Calibration](#calibration)). |

### Scope

In 1.0: `opentide backtest` for one rule, a set of rules, the rules a change touches (`--changed`, with a base-branch comparison) or the whole catalogue (`--all`); the schedule and alert model of every built-in platform's block, extracted offline; `--plan`, an offline dry run; native backtests, replays and estimates per [Platforms](#platforms); `backtest.toml`; the CI step of `opentide setup ci` (GitHub, GitLab, Azure); table, JSON, Markdown and SARIF output; `--calibrate` as a report; MCP `backtest_rule` and the SDKs' `backtest`.

Out of 1.0, each `unsupported` or absent, never approximated silently:

- **Pools**, budgets on the sum of many rules' alerts. They need a scheduled baseline of every rule's rate.
- **Incident counts.** Incidents are reported beside alerts where the alert store exposes them; budgets count alerts.
- **Rules built on other rules' alerts:** Splunk finding-based (risk) detections, Datadog rules with a `from: signals` query, and Datadog `third_party` rules: `unsupported`.
- **Forecasting** growth in log volume.
- **Plugin platforms**, until the plugin API gains a backtest hook.
- **HarfangLab, Sysdig and Bitdefender rules:** no queryable history of what they match: `unsupported`.

### The budget file

The configuration file `.opentide/configurations/backtest.toml` has a bundled default, a
typed model, a JSON Schema and checks in `validate`. Every key has a default, so a file only states
what differs. It has three parts:

| Part | Answers | Who changes it |
|------|---------|----------------|
| `[backtest]` | How much to measure: the window and the cost bounds. | Rarely: the platform team. |
| `[budget]` and `[[overrides]]` | How many alerts a rule may raise, and what a breach does. | The SOC that owns the queue. |
| `[[exceptions]]` | Which rule may exceed its budget, why, and until when. | Budget owners, one pull request each. |

#### The minimal file

The bundled default measures and reports, and fails nothing. Turning the gate on is one key:

```toml
[budget]
breach = "error"
```

With it, every rule on every tenant gets the bundled budget, a mean of 5 alerts a day and no more
than 25 on any day, and a result that could not be measured reliably fails too (`unmeasured`
follows `breach`).

#### The complete file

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

#### Keys

**`[backtest]`**

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `window` | duration, whole days, 1d–90d | `"14d"` | Length of the window ([The window](#the-window)). `--window` overrides it. |
| `max_queries_per_rule` | integer ≥ 1 | `200` | Queries per rule per tenant before runs are sampled ([Execution plans](#execution-plans)). |
| `timeout` | duration | `"30m"` | Wall-clock bound for the whole command. Results not finished by then are lower bounds (`timed_out`). |
| `max_exception_days` | integer, 1–365 | `90` | The furthest `expires` may be from the day it is validated ([Exceptions](#exceptions)). |

**`[budget]`, and the same keys in `[[overrides]]` and `[[exceptions]]`**

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `daily_mean` | finite number ≥ 0 | `5` | Mean alerts a day over the effective window. |
| `daily_peak` | integer ≥ 0 | `25` | Alerts on the busiest whole UTC day. Catches a bursty rule that a mean hides. MUST be ≥ `daily_mean` once resolved. |
| `max_increase` | finite number ≥ 0 | not set | How many alerts a day a change may add to `daily_mean` over the rule's base version on the same tenant and window. Not checked for a rule, or a tenant, with no base, or whose base has no counts (`unreachable` or `unsupported`). A base that is a lower bound is used as measured: the rise it gives can only be overstated. A cut base under a `<`, `<=`, `==` or `!=` trigger is no bound ([Completeness](#completeness)), and `max_increase` is not checked against it. |
| `breach` | level | `"warning"` | The level of a result over this budget. `"off"` still evaluates every limit; a breach is `over` at level `off`. |
| `unmeasured` | level | as `breach` | The level of a result that could not be counted reliably: `incomplete` or `unreachable` ([Statuses and levels](#statuses-and-levels)). |
| `estimated_breach` | level | as `breach` | The level of an over-budget result whose fidelity is `estimated`. Never above `breach`. |
| `grandfather` | boolean | `true` | Hold a rule that is already over budget on the base branch to "no worse" ([Adopting the gate](#adopting-the-gate)). |

A result is over a limit only when it is strictly greater: a mean of exactly `daily_mean`, a peak
of exactly `daily_peak` and a rise of exactly `max_increase` are within. A level is `"error"`,
`"warning"`, `"info"` or `"off"`, ordered `off` < `info` < `warning` < `error`. A key not set and with no default
(`max_increase`) is not checked; "as `breach`" means the key takes the resolved `breach` of the same
result, after every override and the exception. Durations are a positive whole number and a unit, `m`, `h` or `d`: `"30m"`, `"1h"`, `"14d"`.
`flags` are free text and are not checked against a list.

**`[[overrides]]`**

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `name` | string | yes | Unique in the file. Names the override in reports and merges it across layers ([Layers and trust](#layers-and-trust)). |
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
| `status` | list of status names (`DEVELOPMENT`, `PRODUCTION`, …) | The block's own status, not the strategy it is measured under ([Rules and tenants](#rules-and-tenants)). |
| `flags` | list of flags | Any one of the listed flags on the block. |

A condition matches when every key it sets matches, and a key matches when any of its values does.
The five keys mean what they mean in [linting](linting.md#the-file), and an implementation MUST read both files
with the same code.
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

#### Which budget applies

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
overrides first and specific ones last. In [The complete file](#the-complete-file), a High-severity Splunk rule on `splunk-soc-emea`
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

#### Exceptions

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

#### Adopting the gate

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
  base" uses the head's resolved budget, and the base is measured over the head's window. A base that is
  unreachable or unsupported, a lower bound, or measured over an effective window under 3 days
  grandfathers nothing. A team that wants every touched rule brought under budget sets `grandfather = false`,
  globally or in an override.

`opentide backtest --all` measures the whole catalogue against its budgets, with no base: nothing
is grandfathered, so every rule over budget is `over`. That is the debt report a team burns down.

A rule whose change retires it (its status now maps to `DISABLEMENT` or `DELETION`, or its file is
deleted) is `skipped` (`retired`): no query is sent and nothing is gated. So is a rule on the
tenants of a platform block the change removes: each tenant that block deployed to is reported
`skipped` (`retired`), never left out of the report. A tenant the block's `tenants` list no longer
names (while the block stays) is retired the same way.

#### Layers and trust

`backtest.toml` follows [configuration.md](https://github.com/opentidehq/specifications/blob/main/specs/configuration.md):
the bundled default, then the workspace's file, then a parent instance's; tables merge key by key.
`[[overrides]]` and `[[exceptions]]` merge by `name`, like `sharing.toml`'s arrays, but whole: an entry
with a name already present replaces that entry in place, keeping its position (its keys are not merged
one by one, so a layer never inherits half of a budget or a stale `reason`), and a new name is
appended after the earlier layers' entries. An inherited entry cannot be removed, only replaced. The bundled default ships `[backtest]` and `[budget]` with the defaults
of [Keys](#keys), and no overrides or exceptions.

The trusted configuration covers the whole `.opentide/configurations` directory, platform files
included. A pull request that changes a tenant's modifiers, exclusions or routing is backtested
with the base branch's, so the change's own effect on volume is not measured until it merges. Every
result of such a pull request carries the note `config_changed`.

Severity, status and flags are read from the rule at the head, because they are the rule's own.
A change to one of them is in the diff, and the report names the override it selected.

`opentide deploy` never reads `backtest.toml`. The budget is a review gate, not a deploy gate.

#### Validation

`validate` checks the file, and `backtest` refuses to run on a file that fails (exit 2).

| Code | Level | When | Failing example |
|------|-------|------|-----------------|
| `backtest_unknown_key` | error | A key the tables above do not have. | `[budget] alerts_per_day = 5` |
| `backtest_invalid_value` | error | A file that is not valid TOML, or a value of the wrong type or out of range: a level, a duration, a number, a date, a rule UUID that is not lowercase canonical, an infinite or NaN limit, an empty or blank `name`, `reason` or `owner`. | `breach = "fail"` |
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

### Measuring a rule

#### Rules and tenants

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
  `DELETION` are `skipped` (`retired`) ([Adopting the gate](#adopting-the-gate)).
- `--tenant` narrows the tenants. It never adds one the rule does not deploy to.

#### The window

- `to` is the last UTC midnight at least one hour before now, so the last day's late data has
  landed. `from` is `to − window`.
- The window is whole days, so `daily_peak` compares whole days. Every run within a UTC day reads
  the same window: a re-run of an approved pull request, base and head, and a cache keyed on the
  compiled rule, the alert model, the tenant and the window all see the same data.
- `--from` and `--to` (dates) set the window explicitly.
- The **effective window** starts at the first run whose whole read span ([Schedules and runs](#schedules-and-runs)) has data on the
  tenant. When retention or a new tenant makes it shorter than `window`, the rate is computed over
  it and the result carries the note `clipped`. That is not a lower bound: the rate is measured on
  fewer days, not undercounted. An effective window under 3 days is `incomplete`, unless the
  result is already `over`.
- An alert belongs to the UTC day it is raised on, also when the effective window starts inside a
  day: `daily` holds UTC days, the first of them partial.

#### Schedules and runs

Every block reduces, offline and without a tenant, to a **schedule**:

- **interval**: runs every `every`, each reading `lookback` back from `t − delay`;
- **cron**: runs at each fire time of a cron expression in the block's time zone, each reading
  `earliest..latest` relative to it;
- **streaming**: no runs; each matching event is a candidate alert at its own time, after `delay`.

A run time is a real instant; its window is absolute, whatever the zone. Where the zone's clock
changes, a schedule that fires several times a day (a cron whose hour field is `*`, has a step
that selects more than one hour such as `*/2` or `0/2`, or selects all 24 hours; an `HOURLY`,
`MINUTELY` or `SECONDLY` recurrence without `BYHOUR`) fires at every real instant whose local time matches: twice in a repeated hour,
never in a skipped one. Every other schedule is fixed to a local hour, including a cron hour list or
range short of all 24 hours, a step that selects one hour (`2/24`), and `BYHOUR` on any frequency;
it fires once: at the first of a repeated
time, and a skipped time moves forward by the length of the gap. An `HOURLY` recurrence without
`BYMINUTE` or `BYSECOND`, or a `MINUTELY` one without `BYSECOND`, takes the missing field from
`schedule.start`'s local clock, as RFC 5545 takes it from `DTSTART`, and no run's local time is
before `schedule.start`'s. An `HOURLY`, `MINUTELY` or `SECONDLY` recurrence with `INTERVAL` over 1
counts its steps in local time, which no instant arithmetic reproduces across a change: where the
zone changes its offset between the day before `schedule.start` and the window's end, the rule is
`unsupported` on that tenant, and the result names the schedule, the zone and the first change.
`INTERVAL=1` and every cron are modelled. No vendor documents this, so it is **(unverified)** and the plan says so for a zone other than UTC.

Run times of an interval schedule are `t_k = epoch + k·every`, so two backtests of one rule over one
window enumerate the same runs. Run `t` reads `[t − delay − lookback, t − delay)` on the block's
clock (event time or ingestion time). The first run therefore needs data from
`from − delay − lookback`, which `--plan` reports against the platform's retention.

Elastic is the exception at the end: Kibana's range filter is `lte`, so its run `t` reads
`[t − lookback, t]`, and an event stamped exactly at `t` is read by that run (and, where runs
overlap, by the next, where Kibana's document dedup keeps it one alert). A replay of an Elastic
rule includes the run's end instant.

| Platform | `every` | `lookback` | `delay` | Clock |
|----------|---------|------------|---------|-------|
| Sentinel scheduled | `scheduling.frequency` (5m–14d) | `scheduling.lookback` (5m–14d, ≥ frequency) | 5m, built in **(unverified)** | event (`TimeGenerated`) |
| Sentinel NRT (`scheduling.nrt`) | 1m | 1m | 2m | ingest |
| Defender | `schedule.frequency`, `<n>H` or `<n>D` | `schedule.lookback` when set (beta; ≥ frequency, ≤ 30d); else, for a query that reads a Defender XDR table, fixed by frequency (1H→4h, 3H→12h, 12H→48h, 24H→30d); else the frequency | — | ingest prefilter |
| Defender `NRT` | streaming | — | — | ingest |
| Splunk (`platform::splunk::1.0`) | the `cron_schedule` the deploy sends: `scheduling.schedule.cron`, or the cron of `frequency` (`45m` is `*/45 * * * *`, which runs 48 times a day) | `scheduling.timerange.earliest`..`latest`, or `scheduling.timerange.lookback`, with the tenant's skew | in the offsets | event (`_time`) |
| Splunk `scheduling.type = "Real Time"` | streaming | — | — | event |
| Splunk (`platform::splunk::2.0`) | `schedule.cron`; `realtime` is streaming | `schedule.earliest`..`latest`, as written | in the offsets | event (`_time`), and index time (`_indextime`) too when the block has `index_earliest` or `index_latest` |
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

#### The alert model

Every block also reduces to an **alert model**, which turns one run's results into alerts and
carries state from run to run:

| Part | Values | Example |
|------|--------|---------|
| unit | one alert per run, per result, per group, or per event | Sentinel `grouping.event`; CrowdStrike `details.trigger` |
| trigger | a result-count operator and threshold, per run | Sentinel `trigger.operator`/`threshold`; Splunk `trigger.comparator`/`threshold` |
| per-run cap | a number, and what happens past it: a summary alert, a drop, a fold | Sentinel 150 with a summary; Graylog `event_limit` |
| deduplication across runs | none, by document, by columns, or an open signal with keep-alive and maximum duration | Elastic by document; Defender by entity columns; Datadog `signal.keep_alive` |
| suppression | the whole rule or per group, for a duration | Sentinel `alert.suppression`; Splunk `trigger.throttling` (2.0: `trigger.throttle`); SecOps `options.suppression_window`; SentinelOne `condition.cool_off` |
| guardrail | the volume past which the platform disables the rule | CrowdStrike 50 or 100 outcomes a day; Exabeam 50 triggers in 5 minutes |

When lookback exceeds the interval, consecutive runs read the same data. Whether that duplicates
alerts is the platform's choice, so it lives in deduplication, not in the schedule: Sentinel
duplicates, Graylog duplicates once per hop, Elastic dedupes by document, Defender by entity.

The simulator walks runs in order and threads suppression, throttling, open signals and cool-offs
through them as the platform does. A result that crosses a guardrail sets `would_deactivate`.
Where a platform's documentation leaves the order open, these rules hold:

- **Trigger.** The trigger compares the run's raw row count, before deduplication, throttling and
  the per-run cap. For a per-group unit it compares each group's own row count, and a group with
  no rows in the run raises nothing.
- **Suppression.** Whole-rule suppression is decided per run: a run that raises alerts raises all
  of them, and the rule then raises nothing until `duration` after that run. Per-group suppression
  is decided per alert: within a run, the first alert of a group is raised and the rest of that
  group are suppressed. A window ends exactly at its start plus `duration`, so an alert then is
  raised, and a suppressed alert never extends it. An alert carried to a later run by a per-run cap
  (a fold) passes that run's suppression like any other.
- **Deduplication by document.** A document is seen once it has raised an alert. A document dropped
  by a per-run cap has raised none, so a later overlapping run may still alert on it.

#### What counts as an alert

A budget counts what reaches the SOC's queue. Each platform's unit:

| Platform | Counts | Does not count (reported beside, when available) |
|----------|--------|--------------------------------------------------|
| `sentinel` | Alerts, one per run or per result (`grouping.event`) | Incidents (`grouping.alert`) |
| `microsoft_defender` | Alerts, one per result, or one per run with `alert.grouping = single_alert` | — |
| `splunk` | Notables (findings), one per run (`trigger.type = once`, or no type) or one per result | Throttled results; risk-based finding detections are out of scope |
| `elastic` | Alerts | `building_block` rules, and the building-block alerts of EQL sequences |
| `google_secops` | Detections, when the block's `alerting` is on in the measured strategy | Detections with alerting off (`detections`) |
| `datadog` | Signals | Notifications |
| `crowdstrike` | Detections and incidents (`details.outcome`), one each | — |
| `graylog` | Events of a definition with `alert: true` | Events of `alert: false` definitions; notifications |
| `exabeam` | Triggers whose `outcome` is `alert` or `case` | `outcome = none`; triggers under `test_mode` |
| `sentinel_one` | Alerts | — |
| `carbon_black_cloud` | Alerts | Raw watchlist hits |

A rule whose whole output is in the right-hand column (a Graylog definition with `alert: false`, an Elastic `building_block` rule, a Google SecOps rule with alerting off in the measured strategy) is `skipped` (`not_counted`): no query is sent and nothing is gated. Output that does not count inside a rule that does (the building-block alerts of an EQL sequence) is left out of its count.

Every severity counts. A team that does not triage informational alerts gives them their own
override (`breach = "off"`, [The complete file](#the-complete-file)).


#### Execution plans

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

#### Fidelity

| Fidelity | Meaning |
|----------|---------|
| `native` | The platform's own engine replayed the rule over the window. |
| `replayed` | opentide replayed every run and applied the platform's alert model. |
| `estimated` | Anything less: a sample of runs (with a 90% interval, checked on its upper bound), a streaming rule approximated by a search and client-side grouping, a span past retention, or time functions that could not be rebased. The notes say which. |

A result with no fidelity is `unsupported` ([Statuses and levels](#statuses-and-levels)). Every fidelity is checked against the budget; the
level of an over-budget `estimated` result is `estimated_breach`, so a team that gates replays can
still only warn on estimates ([Keys](#keys)), and gate them too when the calibration report ([Calibration](#calibration)) supports
it.

#### Completeness

A backtest never reports a count it knows is too low as if it were exact. A result's `lower_bound`
lists the reasons it may be too low; when it is not empty the count is a lower bound:

| Reason | When |
|--------|------|
| `truncated` | A row or detection cap was hit: Log Analytics' 500,000 records, Defender's 100,000 rows, SecOps's 10,000 test detections, Elastic's preview alerts. Counting queries are used where they exist, so this is rare. |
| `aborted` | A native preview stopped early (Elastic `isAborted`). |
| `partial` | The platform answered with a partial result (Log Analytics `LogsQueryPartialResult`). |
| `timed_out` | `[backtest] timeout` passed before the result finished. |
| `quota_exhausted` | The tenant's query quota was spent (Microsoft Defender's per-tenant query-time quota). |

A lower bound that is already over budget is `over`: more data can only make it worse. One within
budget is `incomplete`, at `unmeasured`.

That holds while a run's trigger can only be met by more rows (`>`, `>=`, or no threshold). Under a
`<`, `<=`, `==` or `!=` trigger a cut read can add an alert as well as drop one, so its count is no
bound at all: the result is `incomplete`, at `unmeasured`, over budget or not; `lower_bound` still
names the cut; reports do not mark the count as "at least"; and it is not used as a base for
`max_increase` or `grandfathered`, nor to fill an exception's headroom.

A result's `notes` say what else a reader should know. None of them makes the count a lower bound:

| Note | Meaning |
|------|---------|
| `clipped` | The effective window is shorter than `window` ([The window](#the-window)). |
| `retention_unknown` | The platform's retention was asked for and could not be read (no permission, a partial answer, or a tenant that cannot say), so the window is not clipped: the rate is over the days asked for, and a day before the data begins counts as a quiet day. |
| `sampled` | Runs were sampled under the cost bound ([Execution plans](#execution-plans)). |
| `streaming` | A streaming rule approximated by a search and client-side grouping ([Execution plans](#execution-plans)). |
| `retention_limit` | The rule's read span is longer than the platform's retention (a Microsoft Defender 24H rule's 30-day lookback), so it was approximated by one search over the window. |
| `self_check_mismatch` | A folded replay disagreed with its self-check ([Execution plans](#execution-plans)). |
| `time_relative_query` | Time functions could not be rebased ([Execution plans](#execution-plans)). |
| `state_reset` | A chunked native backtest lost suppression state at chunk boundaries (Elastic's 60-second preview calls, SecOps's 14-day test window), so the count may be too high. It is checked as it is; the boundaries are listed. |
| `exception_pending` | The change adds an exception that would cover this result ([Exceptions](#exceptions)). |
| `exception_expired` | The rule's exception has expired and no longer applies ([Exceptions](#exceptions)). |
| `config_changed` | The change touches `.opentide/configurations/`, which was read from the base ([Layers and trust](#layers-and-trust)). |
| `job_may_remain` | A Datadog historical job this backtest created could not be confirmed deleted ([Safety and cost](#safety-and-cost)). The job is named on standard error, never in a report; an SDK also names it on the error it raises (`jobs`). |

**Data presence.** Zero alerts means quiet only if the rule's source had data. Each result also
counts the source's events over the window with the rule's source filter alone (the table, index,
data view, repository or stream, before the detection logic). A query that reads several sources
counts each; `source_events` is their sum, and the status is `no_data` only when every source had
none.

### Results

#### Statuses and levels

Each rule × tenant result has exactly one status. The first that applies, from the top:

| Status | When | Level |
|--------|------|-------|
| `skipped` | Nothing to measure: the compiled rule is identical on base and head (`reason: unchanged`), the change retires the rule (`reason: retired`) ([Adopting the gate](#adopting-the-gate)), or nothing the rule raises counts as an alert ([What counts as an alert](#what-counts-as-an-alert); `reason: not_counted`). No query sent. | `off` |
| `unreachable` | The tenant could not be queried: credentials refused, network, platform error. | `unmeasured` |
| `unsupported` | No backtest for the platform, the rule's type, or its schedule ([Schedules and runs](#schedules-and-runs)). | `info` |
| `would_deactivate` | The platform would have disabled the rule: a guardrail was crossed ([The alert model](#the-alert-model)). Never excepted. | `breach` (`estimated_breach` when `estimated`), but never below `warning` |
| `excepted` | An exception applies, the result would be `over` without it, and with it the result is within budget or its resolved `breach` is `off`. | `info` |
| `grandfathered` | Over budget, already over on the base, and no worse ([Adopting the gate](#adopting-the-gate)). | its level as `over`, but never above `warning` |
| `over` | A budget key is breached: `daily_mean`, `daily_peak` or `max_increase` (a lower bound counts: more data can only add alerts). | `breach`; `estimated_breach` when the result is `estimated` and not a lower bound |
| `incomplete` | A lower bound within budget, or an effective window under 3 days ([The window](#the-window), [Completeness](#completeness)). | `unmeasured` |
| `no_data` | The rule's source had no events in the window, so zero proves nothing ([Completeness](#completeness)). | `warning`, or `breach` when that is lower |
| `within` | Within budget. | `off` |

Levels are ordered `off` < `info` < `warning` < `error`. A result at `off` is listed only in
`--format json`. Each over-budget result names its `breaches`, so a reader sees which limit failed.

With the bundled configuration (`breach = "warning"`), no status reaches `error`: the first release
reports and fails nothing. One key, `breach = "error"`, turns on the whole gate, fail-closed:
`over`, `would_deactivate`, `incomplete` and `unreachable` then fail. `unsupported` and `no_data`
never fail: there is nothing to count, and the report says so.

#### Exit codes

| Code | When |
|------|------|
| 0 | No result at `error`. |
| 1 | A result at `error`. |
| 2 | Usage error, or a `backtest.toml` with an `error`-level code ([Validation](#validation)). Never a pass. |

A tenant whose credential variables are unset, or whose credentials are refused, is `unreachable`
(at `unmeasured`), and the report names the variables to set. So a pull request from a fork, or the
first run before secrets exist, fails only once the gate is on. A team that wants unreachable tenants
reported but not failing sets `unmeasured = "warning"`; there is no separate exit code for them. The
generated CI step fails on any non-zero code.

### The command

#### Usage

```text
opentide backtest [--platform P]... [--tenant T]...
                  [--changed | --all | --file F... | --uuid U...]
                  [--window 14d | --from DATE --to DATE] [--phases N] [--no-base]
                  [--as-deployed] [--exclusions] [--plan] [--calibrate] [--samples N]
                  [--format table|json|markdown|sarif] [--output PATH]
```

- **`--changed`** measures the head of each changed rule and, when needed ([Execution plans](#execution-plans)), its base version,
  over the same window. `--no-base` skips the base: `max_increase`, grandfathering and `unchanged`
  are then not available.
- **`--all`** measures every rule against its budget: the catalogue's debt report.
- **`--plan`** needs no tenant. For each rule × tenant it prints the schedule and alert model, the
  number of runs, the data span required, the plan and fidelity it expects, the queries it would
  send, and the budget that applies with each key's source ([Which budget applies](#which-budget-applies)). `validate` reuses it to warn when
  a rule's lookback cannot fit in its platform's retention.
- **`--as-deployed`** measures each rule as its current status deploys it ([Rules and tenants](#rules-and-tenants)).
- **`--exclusions`** also counts what each exclusion removed ([What each exclusion removes](#what-each-exclusion-removes)).
- **The cache** is local (`.opentide/cache/backtest/`, git-ignored) or the CI cache, keyed on the
  compiled rule, the alert model, the tenant and the window. A measurement taken with `--samples`
  keeps its grouping keys, so its file is readable by its owner only.

#### Output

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

- `reason` is set for `skipped` (`unchanged`, `retired`, `not_counted`). `plan` is `native`, `folded`, `per_run`
  or `estimate` ([Execution plans](#execution-plans)). `interval` is `{"daily_mean": {"low": …, "high": …}, "daily_peak": {…}}`
  for a sampled result. `exception` is `{"name": …, "owner": …, "expires": …}` when one applies or
  is noted. `lower_bound` and `notes` take the values of [Completeness](#completeness). `budget.from` names, per key,
  `[budget]`, `override <name>`, `exception <name>` or `as breach`.
- Durations are written as in `backtest.toml`, timestamps in RFC 3339.
- `lints` holds the [findings of a run on a tenant](linting.md#findings-of-a-run-on-a-tenant): a query that took longer than the `max_runtime` of `lint.toml`. Only a query that stands for one scheduled run is compared, and an invocation of a native preview. The table, Markdown and SARIF outputs show them too. They never change a `status` or the exit code.
- **`--format table`** prints one row per result above `off`: rule, tenant, status, mean and peak
  with the breached limit marked, the budget, the base and the fidelity.
- **`--format markdown`** writes the pull-request summary: results at `error` first, then
  warnings; per result the limit breached, the base, a sparkline of `daily`, the budget and where
  it came from, the command that reproduces it locally (`opentide backtest --uuid U --tenant T
  --samples 5`), and for an over-budget rule the exception to merge first ([Exceptions](#exceptions)).
- **`--format sarif`** puts one result on each rule's file for each result at `info` or above, so
  the breach shows on the diff: `error` → `error`, `warning` → `warning`, `info` → `note`.
- **Data stays out of reports.** Results carry counts, never rows. `--samples N` adds up to N
  grouping keys (the noisiest entities, N at most 20, counted exactly) to the JSON and the table
  only, never to Markdown or SARIF, because pull-request comments are widely readable.

#### What each exclusion removes

With `--exclusions`, each result has `exclusions`: one entry per [exclusion](exclusions.md) that applies to the rule on the tenant, of the rule and of `exclusions.toml`, with its `name`, `source` (`rule` or `workspace`), `owner` and `expires`. The rule is measured again without that exclusion, everything else as deployed and over the same window, and the two counts are compared.

| `outcome` | When | `alerts_removed` |
|-----------|------|------------------|
| `removes` | The rule raises more alerts without it | How many more. `at_least` is `true` when the count without it was cut short, `estimated` when a count is sampled or estimated |
| `removes_nothing` | The same alerts without it, on every day, and also without every such exclusion of the rule at once | `0` |
| `overlaps` | The same alerts without it, and more without it and those named in `overlaps_with` | `0` |
| `unknown` | Anything else. `cause` says why | `null` |

- `removes_nothing` names an exclusion a person may delete, so it MUST NOT be reported unless both counts are whole, were made the same way, and cover at least 3 whole days of data known to be there: the rule raised an alert, or its source had events. A sampled count, a query that reads the clock, a read past the platform's retention, and a retention that could not be read (unless the rule raised an alert on the window's first day) are `unknown`.
- When the rule itself was not measured, or raises nothing a budget counts, each exclusion that applies is `unknown`. A `retired` or `unchanged` result has no `exclusions`.
- An implementation MUST NOT count a rule with a part of what the deploy sends left out. A replay that cannot carry the filters an exclusion compiles to is `unsupported`, never a higher count.
- The extra measurements change neither the status, the level nor the exit code, and are not in `queries_sent`. They share the cache and `timeout`.
- `--calibrate` with `--exclusions` is a usage error. SARIF does not carry the outcomes.

#### MCP and SDK

- **MCP `backtest_rule`** refuses until `live: true`, as `run_query` does, runs the command in
  process, and returns the result model, so an agent tuning a rule can loop on its alert rate. It
  shares the command's bounds, the cache and the per-tenant query metering ([Safety and cost](#safety-and-cost)).
- **SDK.** `await Connection.open(tenant).backtest(rule, window=...)` returns the same model in
  Python and Node. `opentide.backtest.plan(rule, platform)` is the offline `--plan`.

### CI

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
- **Rollout.** The bundled `breach = "warning"` makes the first release report only ([Statuses and levels](#statuses-and-levels)). A team
  turns `breach = "error"` on in its own `backtest.toml`, through a reviewed pull request, globally
  or per platform with an override.

### Safety and cost

**Read-only by construction.** Each platform's backtester uses only search, preview and test endpoints. These write endpoints MUST NOT be called by a backtester, and an implementation SHOULD hold a test that fails when its backtest modules name them: Graylog `POST /api/events/definitions/{id}/execute`; Elastic `_bulk_action` (`run`, `fill_gaps`); Google SecOps `retrohunts.create`; Microsoft Defender `detectionRules` writes; Datadog `POST /api/v2/siem-historical-detections/jobs`, except under `native_jobs`. A Google SecOps retrohunt persists detections and raises SOAR alerts, so it is never used: the test rule covers any window, 14 days a call.

**`[tenants.backtest]`.** A tenant in a platform configuration file may carry a `[tenants.backtest]` table:

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `native_jobs` | boolean | `false` | Datadog only: let the backtest run a historical job (beta; it creates a job object, notifies no one, and needs `security_monitoring_rules_write`). Any other platform: `backtest_unknown_key`. |
| credential keys | as the tenant's `setup` | the tenant's `setup` credentials | A separate credential for backtests, with the same keys and environment-variable mapping as the tenant's `setup` credentials. It replaces them for backtests only. |

**Jobs under `native_jobs`.** A backtest MUST cancel and delete every Datadog historical job it creates, whatever ends the run: an error, the `timeout`, an interrupt or a cut create request. It names each job so that one whose create got no readable answer can be found by a read and deleted. It MUST NOT resend a create that may have reached the tenant, except after a `429`. When it cannot confirm that a job is gone (the delete failed, the search for it did not finish, or the cleanup ran out of time), the result carries the note `job_may_remain` and the implementation names the job on standard error, so an operator can delete it; an SDK also names it on the error it raises (`jobs`, with `job_may_remain` set). A job name is never written to a report.

A read-only backtest credential is RECOMMENDED, not required: CI then holds no write scope for a backtest. A `[tenants.backtest]` credential is not assumed to be read-only: an implementation tries the native plan with it. When the tenant refuses that plan for privilege (Elastic's rule preview answering `403`), the rule falls back to replay or estimate and the result's fidelity says so; where the rule has no replay, it is `unsupported`, with the reason, never `unreachable`, since the tenant refused no search. A credential the tenant does not accept at all (`401`) is `unreachable`. Datadog's jobs are the exception: they are used only under `native_jobs`, whatever the credential can do.

**Cost.** Backtests share the tenants' query capacity with the SOC's own hunting. An implementation MUST:

- fold row-wise queries ([Execution plans](#execution-plans)) and send nothing for a `skipped` result;
- measure a base version only when it is needed ([Execution plans](#execution-plans));
- stop at `max_queries_per_rule` per rule per tenant and sample beyond it;
- keep per-platform concurrency below the vendor's limits, shared with production;
- meter Microsoft Defender's query time per tenant across a process and stop with `quota_exhausted` before Defender blocks the tenant's own hunting;
- stop at `[backtest] timeout`, leaving what has not finished `incomplete` with `timed_out`.

### Calibration

For a rule that is deployed and unchanged across a window, the platform's alert store holds the true count. `opentide backtest --calibrate`:

1. selects deployed rules whose deployed version did not change during the window, by the deployment state's git history, and which were enabled throughout it. The version in force at an instant is the one of the last first-parent commit at or before it, by commit time; a history that does not reach back to the window's start (a shallow clone) gives `history_unavailable` for the rule;
2. backtests that version over the window;
3. counts the real alerts over the same window, found by the vendor ids in `.opentide/states/deployment/`;
4. reports, per platform and fidelity, the ratio backtest ÷ real, the median and p90 absolute error (|backtest − real| ÷ max(real, 1), percentiles interpolated linearly between ranks), and the rules furthest off. Rules whose alerts were closed in bulk, or whose platform suppression was edited by hand, are excluded when the store shows it.

| Platform | Alert store |
|----------|-------------|
| `sentinel` | `SecurityAlert` |
| `microsoft_defender` | `AlertInfo` |
| `splunk` | `notable` or findings |
| `elastic` | `.alerts-security.alerts-<space>` |
| `google_secops` | detections |
| `datadog` | signals |
| `crowdstrike` | detections and incidents |
| `graylog` | `gl-events` |
| `exabeam` | `rule-trigger` events |
| `sentinel_one` | alerts |
| `carbon_black_cloud` | alerts |

Calibration is a report: it never changes a level. Its JSON is the `--json` envelope with `data.calibration[]`, one entry per platform and fidelity (`platform`, `fidelity`, `rules`, `ratio`, `median_abs_error`, `p90_abs_error`, `furthest[]`). Turning `breach = "error"` on for a platform is RECOMMENDED once its report shows a median absolute error of 10% or less and a p90 of 25% or less over at least 20 rules.

### Platforms

Each platform's `backtest` capability in the [capability matrix](platforms/index.md#platform-capability-matrix) is the fidelity it targets, and `no` until it ships. A platform's `backtest` capability MUST be other than `no` only once its backtester, its recorded vendor answers, and a semantics fixture for each alert-model behaviour below have landed. A behaviour marked **(unverified)** is modelled as stated until a probe or calibration settles it, and a guardrail marked so MUST NOT produce `would_deactivate`.

| Platform | Target fidelity | Method | Main limit |
|----------|-----------------|--------|-----------|
| `elastic` | `native` | Rule preview (`POST /api/detection_engine/rules/preview`), alerts read from `.preview.alerts-security.alerts-<space>` by `kibana.alert.rule.uuid` | 60 s per preview call: chunked, `state_reset` at each boundary |
| `google_secops` | `native` | Test rule (`legacy:legacyRunTestRule`), which persists nothing | 14 days and 10,000 detections a call (`truncated` past it), 3 calls a minute |
| `datadog` | `estimated`; `native` with `native_jobs` | Logs aggregate plus the signal model; scheduled rules replayed per run; or a historical job | Beta API for jobs |
| `sentinel` | `replayed` | Log Analytics query, folded or per run | 5 concurrent queries, 200 per 30 s, 500,000 records |
| `microsoft_defender` | `replayed`; `estimated` when the read span exceeds retention (a 24H rule's 30-day lookback) | Graph `runHuntingQuery` | 30-day retention; 100,000 rows; query-time quota |
| `splunk` | `replayed`; `estimated` for `scheduling.type = "Real Time"` | Search jobs with `earliest_time`, `latest_time` and `now` per run, or folded | Search concurrency |
| `crowdstrike` | `replayed` | NG-SIEM query jobs | Concurrent searches shared with production |
| `graylog` | `replayed` | `POST /api/search/messages` and `/api/search/aggregate`; on Graylog 6.3, `POST /api/views/search/sync` for counts of the whole and per time bucket (below) | Cluster load |
| `exabeam` | `replayed` | `POST /search/v2/events` with `groupBy`, windowed client-side | 100 requests a minute; 31 days |
| `sentinel_one` | `estimated` | PowerQuery over the window, then correlation and cool-off client-side | Deep Visibility retention |
| `carbon_black_cloud` | `estimated` | Process search, distinct `process_guid` per report over the watchlist's rolling hour | 30 days; 1,000 POSTs per 5 minutes |
| `harfanglab` | `unsupported` | Sigma and YARA run on the agent | — |
| `sysdig` | `unsupported` | Falco runs on syscalls that are not stored | — |
| `bitdefender` | `unsupported` | No raw events by default; YARA scans files | — |

Anomaly-style methods (Elastic `machine_learning`, Datadog `anomaly` and `impossible_travel`) are `native` where the vendor's engine replays them and `unsupported` otherwise.

Per platform, the alert model a backtester reproduces:

- **Sentinel.** `trigger.operator`/`threshold` per run. `grouping.event = SingleAlert`: one alert per triggering run; `AlertPerResult`: one per row, capped at 150 with the 150th a summary (NRT: 30) **(unverified)**. `alert.suppression` stops the whole rule for its duration after an alert. No cross-run dedup: overlapping lookbacks raise duplicates. Incident grouping (`grouping.alert`) is reported, not budgeted.
- **Microsoft Defender.** One alert per result (`alert.grouping = alert_per_event`); one per run with `single_alert`, which does not merge alerts across runs. A cap of 150 per run and deduplication of runs that see the same entities **(unverified)**. Saving a rule raises real alerts over the past 30 days, so a backtest never creates one.
- **Splunk** (`platform::splunk::1.0`). `trigger.condition`, `comparator` and `threshold` per run; `trigger.type = once`, or no `trigger.type` (Splunk's default `alert.digest_mode = 1`, which a deploy that sets no type leaves in place): one notable per run that returns a result; any other type: one per result; `trigger.throttling` (`fields`, `duration`) per group, statefully, a result that lacks a throttling field being one group of the empty value **(unverified)**; `trigger.custom_condition` appended to the replayed search. Relative time modifiers are reproduced by `now = t`. A key of `advanced` replaces the setting it names, in the schedule, the read span and the alert model. A block whose `advanced` sets `dispatch.index_earliest` or `dispatch.index_latest`, or leaves the search disabled or unscheduled, is `unsupported`. A later block revision brings its own extraction with the same semantics.
- **Elastic.** Kibana's own: `scheduling.max_alerts` per run, threshold, new terms, EQL sequences, `suppression`, and document dedup across overlapping runs (none for ES|QL results without `_id`). `building_block` rules, and the building-block alerts of EQL sequences, do not count.
- **Google SecOps.** The test rule's own, with `options.suppression_window`. Detections count only when the block's `alerting` is on in the measured strategy; otherwise they are reported as `detections` and not budgeted. A day past 10,000 detections for one rule version is `would_deactivate`.
- **Datadog.** `cases[].condition` on aggregates per `detection.window` and `group_by`; an open signal per `signal.group_by` absorbs matches within `signal.keep_alive` (default 1h), until `signal.max_duration` (default 1d). `new_value` and `sequence` (per entity over `detection.steps[].window` and `within`) are estimated; scheduled rules (`schedule.rrule`) run at their recurrences.
- **CrowdStrike.** `details.trigger = summary`: one outcome per non-empty run; `verbose`: one per row, capped at 50 per run. `details.outcome` `detection` and `incident` both count. Runs outside `schedule.start`..`end` are dropped. Guardrail of 50 outcomes a day (100 for a rule that runs at most once a day) **(unverified)**.
- **Graylog.** Filter-only: one event per message per run, capped by `event_limit`, and once per hop when `schedule.window` exceeds the interval. Aggregation: one event per `group_by` bucket meeting the condition. Only definitions with `alert: true` count.
  - **Graylog 6.3.** `POST /api/search/aggregate` takes `field` and `limit` in a grouping on 6.3 and answers a `timeunit` grouping with HTTP 400 (`Unable to map property timeunit`); it also refuses an empty grouping. When it does, a count of the whole (a rule with no `group_by`, the data-presence count, and the bins) is one pivot of `POST /api/views/search/sync`: a `count()` series, and for bins a `time` row grouping of the same unit, on the rule's streams and absolute time range. That request runs a search and stores nothing, and the least-privilege token can run it ([opentide#4043](https://github.com/opentidehq/opentide/pull/4043)). The tenant is found to be a 6.3 by that 400, once, and the backtester MUST NOT read `GET /api/system` for it (it needs `system:read`). Graylog 7.x, and a count with `group_by` fields (`field` and `limit`), use `/api/search/aggregate` as before.
- **Exabeam.** Runs every 4 minutes over 4 minutes ending `delay` before the run, masked to the block's `schedule`; `sequences[].threshold` per `group_by`; `correlation.within`; `suppression`. Only `outcome` `alert` or `case` counts, and nothing under `test_mode` (the block's, else the tenant's). Guardrails **(unverified)**.
- **SentinelOne.** Single event: one alert per match. Correlation: `time_window`, `matches_required` and `match_in_order` per entity. `condition.cool_off` statefully, when deploy sends it.
- **Carbon Black Cloud.** Alerts grouped by `threat_id` **(unverified)** over distinct `process_guid` per report. Raw watchlist hits do not count.

### Fixtures

- `fixtures/backtest/valid/`: `minimal.toml` and `complete.toml` (the complete file of [The complete file](#the-complete-file)), and other valid files.
- `fixtures/backtest/invalid/`: one file per `error` code of [Validation](#validation), whose first line is `# expect: <code>`; `fixtures/backtest/warning/` for `backtest_exception_expired` and `backtest_exception_stale`.
- `fixtures/backtest/catalogue.toml`: the small catalogue (platforms, tenants, rules with severity, status and flags) those fixtures are checked against.
- `fixtures/backtest/resolution/`: a budget file, rule × tenant cases, and each case's resolved budget with `budget.from`.
- `fixtures/backtest/status/`: measured results and their resolved budgets, with the status and level [Statuses and levels](#statuses-and-levels) gives them.

Every fixture is checked on 2026-12-13 unless it names another date (`today = …`). `scripts/test_rfc_0023.py` checks them with a reference reading of this spec, and checks this spec's tables against the RFC.

## Relationships

- [RFC 0023](../rfcs/0023-backtesting-and-alert-budgets.md) — accepted proposal; per-platform research in its Appendix A
- [configuration.md](configuration.md) — `backtest.toml` among the overridable files, its merge by `name`, and `[tenants.backtest]`
- [modifiers.md](modifiers.md) — the per-tenant block a backtest measures, and the `conditions` keys overrides share
- [deployment.md](deployment.md) — statuses, strategies and the tenants a release reaches
- [deployment-state.md](deployment-state.md) — the vendor ids calibration reads
- [platforms/index.md](platforms/index.md) — the `backtest` capability column; each platform spec for the block fields read
- [validation.md](validation.md) — `opentide validate` checks `backtest.toml`
- [drift.md](drift.md) — the other read-only, per-platform check against tenants

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| Window | 14 whole UTC days, ending at the last midnight at least an hour ago | `[backtest] window`; `--window`; `--from`/`--to` |
| Budget | 5 alerts a day on average, 25 on any day | `[budget]`, `[[overrides]]`, `[[exceptions]]` |
| Gate | `breach = "warning"`: reports only | `breach = "error"` |
| Unmeasured results | as `breach` | `unmeasured` |
| Estimated results over budget | as `breach` | `estimated_breach` (never above `breach`) |
| Grandfathering | on | `grandfather = false` |
| Increase over the base | not checked | `max_increase` |
| Strategy measured | as released | `--as-deployed` |
| Queries | 200 per rule per tenant, then sampling | `max_queries_per_rule` |
| Time | 30 minutes for the command | `timeout` |
| Exception length | 90 days at most | `max_exception_days` |
| Writes on a tenant | none | `[tenants.backtest] native_jobs` (Datadog) |
| Report format | `table` | `--format` `json`, `markdown` or `sarif` |

## Examples

The complete file of [The complete file](#the-complete-file) is [fixtures/backtest/valid/complete.toml](../fixtures/backtest/valid/complete.toml); the minimal one is [fixtures/backtest/valid/minimal.toml](../fixtures/backtest/valid/minimal.toml). The invalid files are under [fixtures/backtest/invalid/](../fixtures/backtest/invalid/).

```text
opentide backtest --plan --uuid 9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40        # no tenant: runs, queries, the budget
opentide backtest --changed --platform sentinel --format markdown --output opentide-reports/backtest-sentinel.md
opentide backtest --all --format json --output opentide-reports/backtest-debt.json
opentide backtest --calibrate --platform elastic --window 30d
```

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.19 | 2026-12-25 | `data.lints`: the [slow queries](linting.md#findings-of-a-run-on-a-tenant) a run measured. |
| 1.18 | 2026-12-25 | The keys of `conditions` are read by the same code as those of `lint.toml` ([linting](linting.md) 1.5). No result changes. |
| 1.0 | 2026-12-13 | Initial normative spec from accepted [RFC 0023](../rfcs/0023-backtesting-and-alert-budgets.md), revision 3: `backtest.toml` (`backtest.policy::1.0`) with `[backtest]`, `[budget]`, `[[overrides]]` in file order and `[[exceptions]]`; the window, schedules, alert models, what counts, execution plans, fidelity and completeness; statuses, levels and exit codes; `opentide backtest`, its output, MCP and SDK; the CI step; safety and cost; calibration; each platform's target fidelity, `no` everywhere until its backtester lands. |
| 1.1 | 2026-12-13 | Clarifications from the implementation review of opentide#3686: a base with no counts (`unreachable` or `unsupported`) is no base, for `max_increase` as for grandfathering; a lower-bound base still feeds `max_increase`, whose rise it can only overstate; the base is measured over the head's window. No change to a valid file or to any fixture's expected result. |
| 1.2 | 2026-12-13 | Clarifications from the implementation review of opentide#3687 (the simulator): `daily` holds UTC days, the first partial, also in a clipped window; the trigger compares raw rows, per group for a per-group unit; whole-rule suppression is per run, per-group suppression per alert, and a window's end is exact; a folded alert passes the next run's suppression; a document dropped by a per-run cap may alert later; a Splunk result without a throttling field is one group (unverified). No change to a valid file or to any fixture's expected result. |
| 1.3 | 2026-12-14 | From the implementation review of opentide#3689 (the file model): `daily_mean` and `max_increase` are finite (TOML `inf` and `nan` are `backtest_invalid_value`); the reference validator rejects a blank `name` as the spec already said. A file with an infinite or NaN limit, which no budget could mean, is now invalid; no fixture's expected result changes. |
| 1.4 | 2026-12-14 | From the implementation review of opentide#3755 (Datadog historical jobs): under `native_jobs` a backtest cancels and deletes every job it creates, whatever ends the run, finds a job whose create got no readable answer by its name, and never resends such a create except after a `429`; a job it cannot confirm deleted gives the new note `job_may_remain` and is named on standard error, never in a report. No change to a valid file or to any fixture's expected result. |
| 1.5 | 2026-12-14 | Clarifications from the implementation reviews of opentide#3764 (zone-aware schedules) and #3762 (the run path): run times are real instants with absolute windows; where a zone's clock changes, a schedule that fires several times a day fires at every matching instant (twice in a repeated hour) and one fixed to a local hour fires once (the first of a repeated time; a skipped time moves forward by the gap's length), unverified; a removed platform block reports its tenants `skipped` (`retired`). No change to a valid file or to any fixture's expected result. |
| 1.6 | 2026-12-14 | Clarification from the second implementation review of opentide#3764: a cron hour field fires several times a day when it is `*`, has a step or selects all 24 hours, and is otherwise fixed to a local hour; `BYHOUR` on any frequency is fixed to a local hour; an `HOURLY` or `MINUTELY` recurrence takes an unset minute or second from `schedule.start`'s local clock. No change to a valid file or to any fixture's expected result. |
| 1.7 | 2026-12-14 | Clarifications from the final implementation review of opentide#3764: a cron hour step that selects one hour (`2/24`) is fixed to a local hour; no recurrence run's local time is before `schedule.start`'s; an `HOURLY`, `MINUTELY` or `SECONDLY` recurrence with `INTERVAL` over 1 is `unsupported` where the zone changes its offset between the day before `schedule.start` and the window's end, naming the change. No change to a valid file or to any fixture's expected result. |
| 1.8 | 2026-12-14 | Clarifications from the implementation reviews of opentide#3772, #3773, #3779 and #3780: a tenant the block's `tenants` list no longer names is `skipped` (`retired`); an SDK names a job that may remain on its error (`jobs`); `--samples` keeps at most 20 keys, counted exactly, and a cached measurement holding them is owner-readable only; calibration takes the deployed version by first-parent commit time, gives `history_unavailable` where history does not reach the window's start, and defines its absolute error and percentile interpolation. No change to a valid file or to any fixture's expected result. |
| 1.9 | 2026-12-15 | From the live test of opentide's Elastic backtester: a `[tenants.backtest]` credential is not assumed read-only; the native plan is tried with it, a privilege refusal (`403`) falls back to replay or estimate, or `unsupported` with the reason where the rule has no replay, never `unreachable`; a `401` stays `unreachable`. No change to a valid file or to any fixture's expected result. |
| 1.10 | 2026-12-15 | From the live tests of opentide's Graylog and Splunk backtesters (opentide#3809): a rule whose whole output does not count as an alert (Graylog `alert: false`, an Elastic `building_block` rule, Google SecOps with alerting off) is `skipped` with the new reason `not_counted`, and nothing is sent or gated; the new note `retention_unknown` says a retention asked for could not be read, so the window is not clipped; a Splunk rule with no `trigger.type` is one notable per run, as Splunk's default digest mode deploys it. No change to a valid file; a Splunk rule with no `trigger.type` counts one alert per run that returns a result instead of one per result. |
| 1.11 | 2026-12-15 | From the live test of opentide's Elastic backtester: an Elastic run reads `[t − lookback, t]`, its end instant included, as Kibana's `lte` range filter does, and a replay does the same. No change to a valid file or to any fixture's expected result. |
| 1.12 | 2026-12-15 | From opentide#3825: a cut read under a `<`, `<=`, `==` or `!=` trigger is not a lower bound, since fewer rows can add an alert as well as drop one; such a result is `incomplete` whatever its count, and is never a base for `max_increase` or `grandfathered`. No change to a valid file; a cut result of such a rule that was `over` is `incomplete`. |
| 1.13 | 2026-12-18 | From the platform tier against Graylog 6.3.5 ([opentide#4043](https://github.com/opentidehq/opentide/pull/4043), opentide#4020): a Graylog 6.3 backtest counts through `POST /api/views/search/sync` where `/api/search/aggregate` refuses a `timeunit` grouping; Graylog 7.x is unchanged. No change to a file or a result. |
| 1.14 | 2026-12-23 | Splunk: the fields of a `platform::splunk::2.0` block that hold the schedule and the suppression ([splunk-2.0](platforms/splunk-2.0.md#backtest), [RFC 0030](../rfcs/0030-splunk-2.0-saved-searches.md)). Semantics unchanged. |
| 1.17 | 2026-12-25 | `--exclusions` counts [what each exclusion removes](#what-each-exclusion-removes), as [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md) asked for ([opentide#4467](https://github.com/opentidehq/opentide/issues/4467)). No change to a file or a verdict. |
| 1.16 | 2026-12-24 | Splunk: a `platform::splunk::2.0` block with an index time window is replayed inside both windows ([splunk-2.0](platforms/splunk-2.0.md#backtest) 2.5). |
| 1.15 | 2026-12-24 | Erratum ([opentide#4687](https://github.com/opentidehq/opentide/issues/4687)): the schedule, the read span and the alert model are those of the request the deploy sends. A Splunk `frequency` runs as the cron it is deployed as, and `advanced` counts; an `advanced` index-time bound, or a search it turns off, is `unsupported`. No change to a valid file; the count of such a Splunk rule can change. |
