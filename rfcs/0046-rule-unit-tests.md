# RFC 0046: Rule unit tests on sample logs

- **RFC:** 0046
- **Title:** Rule unit tests: a rule lists sample logs and the alerts they must raise, and opentide checks them offline and live
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Extends:** question 1, adds `specs/rule-tests.md`
- **Spec:** on acceptance: `specs/rule-tests.md` (new), [`specs/objects/rule-2.0.md`](../specs/objects/rule-2.0.md), [`specs/validation.md`](../specs/validation.md), and the platform specs of [section 5](#5-live-tests-by-platform)
- **Issue:** [specifications#324](https://github.com/opentidehq/specifications/issues/324)
- **Builds on:** [RFC 0012](0012-rule-document-shape.md) (`rule::2.0`), [RFC 0045](0045-detection-mir.md) (the detection MIR), [RFC 0023](0023-backtesting-and-alert-budgets.md) (what counts as an alert)
- **Related:** [RFC 0040](0040-query-contracts.md) (query contracts), [RFC 0013](0013-visibility-logsource-is-a-dataset.md) (visibility), [RFC 0048](0048-linting.md) (linting), and the drafts [RFC 0047](0047-visibility-check-and-sync.md) (visibility check), [RFC 0050](0050-objective-model-2.0.md) (objective model 2.0), [RFC 0051](0051-visibility-2.0.md) (visibility 2.0) and [RFC 0052](0052-threat-simulation.md) (threat simulation)

## Summary

A rule MAY carry **tests**. A test is a name, a few logs and the number of alerts those logs must raise.
`opentide test` checks them in two ways:

- **Offline, the default.** opentide lowers the query to the MIR and evaluates it on the test's logs. It
  needs no tenant, no credentials and no network. It is a confidence check: it says what opentide expects
  the platform to answer, and never says "pass".
- **Live, with `--live`.** The platform runs the rule's own query on the test's logs, apart from real
  data. Five platforms could do this in our trials, and two more can by their documentation, which is not
  enough to ship them. Only a live test says "pass" or "fail".

Both can run at every commit of a pull request. A rule without tests gets a finding that never blocks by
default, and a team can make tests mandatory, for all rules or under conditions. No user ever has to run
a vendor's engine.

## Motivation

A rule can be valid, compile on its platform and never alert. Microsoft's public rule for Qakbot
discovery commands is an example: it looks for `whoami /all` and similar commands in the command line of
the parent process, which it also requires to be `explorer.exe`. Four such commands written as logs raise
nothing. `validate` cannot see this, and a backtest shows zero alerts, which is also what a good rule
shows in a quiet month.

RFC 0040 proves that a query matches a contract on every trace, and leaves log injection to a test
framework that does not exist. This RFC defines that framework's unit tests. The two complement each
other: a test needs only a few logs and any author can write one, and a proof covers every case for the
rules that carry a contract.

## Detailed design

### 1. The `tests` field

`tests` is a field of the [platform block](../specs/objects/rule-2.0.md#platform-block)'s envelope in
`rule::2.0`, beside `status` and `alert_severity`. It is in the block because log columns belong to the
platform. No opentide release registers `rule::2.0`, so the revision is amended in place. `rule::1.0` and
`rule::1.1` do not change, and a `tests` key there stays an unknown key.

```yaml
rule:
  detection:
    sentinel:
      status: PRODUCTION
      alert_severity: High
      query: |
        SigninLogs
        | where ResultType == "50126"
        | summarize Accounts = dcount(UserPrincipalName) by IPAddress, bin(TimeGenerated, 20m)
        | where Accounts >= 5
      tests:
        - name: One address fails for five accounts
          logs:
            SigninLogs:
              - at: 0s
                repeat: 5
                every: 30s
                ResultType: "50126"
                IPAddress: 203.0.113.9
                UserPrincipalName: user{n}@contoso.com
          alerts: 1
          contains:
            IPAddress: 203.0.113.9
        - name: Four accounts stay below the threshold
          logs:
            SigninLogs:
              - at: 0s
                repeat: 4
                every: 30s
                ResultType: "50126"
                IPAddress: 203.0.113.9
                UserPrincipalName: user{n}@contoso.com
          alerts: 0
```

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | What the logs show. Unique in the block. |
| `logs` | map[dataset, list[row]] | yes | — | The rows of each dataset, under the key that [the table below](#what-a-key-of-logs-is) gives for the platform. A dataset the query reads and the test does not name is empty. |
| `alerts` | integer ≥ 0 | yes | — | The alerts the rule MUST raise on the logs, as [section 2](#2-what-a-test-compares) counts them. `0` means silence. |
| `contains` | map[column, value] | no | null | Values that one and the same alert MUST carry, all of them. Not allowed with `alerts: 0`. |
| `entities` | map[entity, identifiers] | no | null | The entities one of the alerts MUST carry, in the words of RFC 0050: `Host: { name: ws-01 }`. It reads the same on every platform, because the block's `entities` map says which column holds each. Not allowed with `alerts: 0`. |
| `starts` | datetime (UTC) | no | `2024-01-10T12:00:00Z`, a Wednesday | When the test begins, for a rule that depends on the hour or the weekday. |
| `tenants` | list[string] | no | every tenant of the block | The tenants whose deployed query the test is about. |
| `lookups` | map[name, list[row]] | no | null | Rows of a watchlist, lookup or reference list, under the name the query uses. |
| `recorded` | object | no | null | Written by opentide when the logs come from a real run: `procedures` (list of UUIDs) and `date`. |

A row holds columns of the dataset and these keys:

| Key | Type | Required | Default | Description |
|-----|------|----------|---------|-------------|
| `at` | duration | yes | — | When the log happened, counted from the start of the test: `0s`, `40s`, `61m`. |
| `repeat` | integer ≥ 1 | no | `1` | Writes the row this many times. |
| `every` | duration | no | `0s` | The time between two copies. |

`{n}` in a string value is the number of the copy, from 1. A column of the platform that is named like one
of these keys is written in quotes with a leading backslash (`"\\at"`).

- A row MAY leave out any column. A column that is left out, or is `null`, is missing in the log. `""` is a
  value. In a language that reads a missing text as empty, such as KQL, the two give the same answer.
- A value may be a list or a map. `a.b: 1` and `a: {b: 1}` are the same column, and writing both in one row is
  `rule_test_value_type`.
- The platform's own time column (`TimeGenerated`, `Timestamp`, `_time`, `@timestamp`) MUST NOT be written: `at` sets it.
- `{n}` works in every string of a value, nested ones included. `{{n}}` writes the text `{n}`.
- A test has at most 10,000 logs once `repeat` is applied, and 1 MiB of text.
- A list the query reads and `lookups` does not name is not empty: the result is `cannot_say` or `not_run`, with
  the reason `lookup_missing`.
- A plugin or a platform MUST NOT define a payload field named `tests`.
- `tests` MUST NOT change what a deploy sends, a rule's fingerprint, or its drift result.

#### What a key of `logs` is

| Platform | A key of `logs` is | It sets on each row |
|----------|--------------------|---------------------|
| `sentinel`, `microsoft_defender` | the KQL table | the table, and `Type` on Sentinel |
| `splunk` | the sourcetype, or the data model as the query names it (`Authentication.Authentication`) | `sourcetype` for the first. Nothing for the second, whose fields keep their prefix |
| `elastic` | the name of one index or data stream that the rule's `index`, or its `FROM`, matches. It holds no `*` | `_index` |
| every other platform | `events` | nothing |

Everything else the query tests is a column the author writes: `index` on Splunk, `source` on Datadog,
`#event_simpleName` on CrowdStrike. A key is never a record name of RFC 0051, such as `Sysmon::1`.

#### When an alert carries a value

One and the same alert MUST carry every value of `contains` and of `entities`. Each identifier of `entities`
is first replaced by the column the block's map gives it. An alert carries a value when one of its rows has
the column, as the query returns it, and the two are equal by the MIR's `eq` with `case: exact`, after the
value is read as the column's type.
A list column matches a list with the same elements in any order, and matches a single value when one element
equals it. `null` means that the column is missing.

### 2. What a test compares

- **The text.** A test MUST run the query and block that a `RELEASE` deploy would send each tenant, after its
  modifiers and the exclusions that apply on the run's UTC date, which is read once. Exclusions of source
  `lab` (RFC 0052) are left out. Tenants that get the same text share one run. There is one result for each
  test and distinct text, and it names its tenants. With no configured tenant, the block runs as written,
  with the exclusions that name no tenant. When the test's logs meet an exclusion, the report names the
  exclusion and its last day.
- **The count.** The answer MUST be counted as
  [What counts as an alert](../specs/backtest.md#what-counts-as-an-alert) counts it. A threshold or grouping set beside
  the query therefore applies, and the comparison is between alerts, never rows. What that section leaves out
  of a budget, such as a building block rule, still counts here: a test asks whether the rule fires, not
  whether it fills a queue. For Splunk's finding-based detections the unit is the finding. A rule built on
  machine learning or on another product's alerts is `not_run`, with the reason `rule_type`.
- **The logs.** A log happens at `starts` plus its `at`, and arrives when it happens. Late logs are
  `schedule_gap`'s subject (RFC 0048), which reads `delay` (RFC 0051).
- **The run of a scheduled rule.** There is one. Its time `t` is the earliest whole second for which the
  run's window, as [the MIR's alert level](../specs/mir.md#the-alert-level) computes it from `lookback`, `delay` and
  `snap`, ends after the last log. A run without `snap` has a snap of one second. A log before the window's
  start is `rule_test_span_too_long`.
- **The runs of a streaming rule.** There is one at the arrival of each log that a source of the rule reads,
  in order of time, then of place in the file. `rule_test_span_too_long` does not apply.
- Deduplication, suppression, throttling and open signals start empty. They and the cap per run apply as in
  [the alert model](../specs/backtest.md#the-alert-model), and `alerts` is the total. Later runs of a schedule are not
  simulated: that is a backtest. The rule's active hours apply. A run outside them raises nothing, and the
  report says so.
- `now()`, `ago()` and their equivalents MUST be bound to `t`, offline and live, so that the same query gives
  the same answer on any day. Where the language's profile leaves open whether `now()` is `t` or the window's
  end, the offline check tries both, and the live report says which it sent. A query that reads the arrival
  time (`ingestion_time()`, `_indextime`) gets the log's time. Where a live query cannot be given one of
  these, the result is `not_run`.

### 3. Results

| Result | JSON | Mode | Meaning |
|--------|------|------|---------|
| Pass | `pass` | live | The platform gave the expected number of alerts, with the expected values. |
| Fail | `fail` | live | The platform gave another answer. The report shows both. |
| Looks right | `looks_right` | offline | opentide expects the platform to give the right answer. |
| Looks wrong | `looks_wrong` | offline | opentide expects another answer. The report names the condition that stopped the logs. |
| Cannot say | `cannot_say` | offline | The answer depends on something the vendor does not document (an [open value](../specs/mir.md#open-values) or a box), on a choice the engine makes among equal rows, or on a list the test does not give. |
| Not run | `not_run` | both | No credentials, no live test on this platform, a language that does not lower yet, or a query opentide refuses to send. The report gives the reason. |

- An offline result MUST NOT be reported as `pass` or `fail`, in any output.
- Every offline result MUST carry its `basis`: `measured` when everything the query uses has been compared
  with the vendor's engine, else `documented`.
- Every report MUST end with what no platform has confirmed.
- `not_run` MUST NOT be counted as a success.
- **Clock check.** The offline evaluator MUST also move the start of the test over the edges of the query's
  fixed blocks: `bin`, `hop`, and parts of the day or week in a zone with a fixed offset. When the answer
  changes, the result carries `clock: sensitive` and a warning. Microsoft's public password spray rule, which
  the example above shortens, alerts for 18 of 20 start minutes and stays silent for 2, because `bin()` cuts
  the burst in half.
  - When the test sets `starts`, only blocks of an hour or less are tried, and no start that moves a log over
    the edge of a day or week part. Otherwise a rule for nights would always warn.
  - `clock: stable` is allowed only when every other use of a time in the module is a difference of two
    times. Else, for a block without a fixed width such as a calendar month, or with more than 1,000 starts to
    try, it is `partial`.
  - `stable` speaks of the query's blocks, and not of a burst that falls between two runs, which is
    `schedule_gap` of RFC 0048.

| Exit | `failure.code` | When |
|-----:|----------------|------|
| `0` | | No failure, and every live test that could be asked was asked. The outcome line counts `not_run` |
| `1` | `tests_failed` | A `fail`, or a `looks_wrong` whose basis is `measured` |
| `2` | `tests_unconfirmed` | No failure, but with `--live` a platform gave no answer: missing or refused credentials, no reply in time, or logs that did not arrive |
| `2` | `usage_*` and configuration codes | The run could not start |

A `looks_wrong` whose basis is `documented` is a warning, because the mistake may be opentide's. A `not_run`
because the platform, language or rule type has no live test, or because opentide refuses the query, does not
change the exit code.

### 4. Where the logs of a live test go

A live test MUST use the first of these that the platform supports:

1. **In the query.** The language can hold rows in the query's text. Nothing is stored.
2. **In isolated storage.** The query cannot hold rows, and the platform has a place that no deployed rule
   reads.
3. **Nowhere.** The platform has no live test, and its tests are offline only.

For the first way:

- opentide MUST list every source the query reads and MUST replace each with the test's rows, or with no
  rows. If it cannot list them all, it MUST NOT send the query. For a language that lowers, the list MUST be
  the MIR's `reads`.
- opentide MUST send a query only when it knows every command, function and plugin in it, and each one only
  reads the rows it is given. One that it does not know, or that writes, downloads, runs another search by
  name or text (`map`, `savedsearch`), or reaches another workspace or cluster is refused, and the result is
  `not_run`.
- Both checks read **the final text**, parsed again after the rows are in it, and never the rule's query.
  Dataset and column names are written with the language's identifier quoting. A name that the language cannot
  quote is refused.
- Where the language can forbid other sources (`restrict access to` in KQL), opentide MUST use it. When the
  platform refuses that statement, the result is `not_run`. opentide MUST NOT send the query again without it.
- opentide MUST also ask for the number of rows of each supplied dataset, in the same request or beside it.
  When a number is not the test's, the result is `not_run`.
- A column the query reads and no row sets is still declared, with its known type. When its type is not known,
  the result is `not_run`, and the reason names the column.

For the second way, the same checks of the final text apply, with the test's place as the only source. In addition:

- The platform's spec MUST show that no deployed rule can read the place, and say what is stored, where,
  and for how long. The user documentation MUST say the same.
- A place made for one test MUST be named `opentide-test-` and twelve random lowercase hex digits, and the
  credential SHOULD reach nothing else to write. opentide MUST delete it when the test ends, also when the
  test fails, and MUST delete places older than one hour that an interrupted run left behind. The age is the
  platform's own creation date, never this machine's: a place of another run that is still going MUST stay.
- Where making a place would need an administrator's credential in CI, it is set up once and named
  `opentide-test`. A test never deletes it, and tells runs apart by the run's id. Its own retention removes the
  logs, and the documentation says after how long.
- Logs in a store that rules can also search MUST carry times far in the past, so that no rule's window
  reaches them. On Graylog a test whose logs are less than 400 days old is `not_run`. The default start is
  older.
- Before it runs the query, opentide MUST read back the test's logs by the run's id, without the rule's query,
  and MUST find each of them once, in the test's place and in no other, with every column the query reads. It
  waits at most 60 seconds for them. If one is missing or lies elsewhere, the result is `not_run`, with the
  reason. Without this, a test that expects silence would pass when nothing was stored.
- The visibility check and `opentide sync` (RFC 0047) MUST NOT read, report or write down such a place.
- A platform where test logs can reach a stream, index or rule that is not the test's MUST NOT use this
  way.

### 5. Live tests by platform

A live test MUST NOT ship for a platform until it has run on that platform, or on its vendor's own engine,
with an alerting and a silent test for each rule type it covers. Until then its live result is `not_run`. The
platform's engine MUST do everything the query and its aggregation say. opentide MAY only apply the trigger,
deduplication, suppression and cap to the rows the platform returned, and lists each one it applied under
`unconfirmed`.

| Platform | Live test | Stored | Evidence |
|----------|-----------|--------|----------|
| `sentinel`, `microsoft_defender` | `let <Table> = view () { datatable(...) [...] }`, then `restrict access to` | nothing | Ran on Microsoft's Kusto emulator. Not tried on a tenant. |
| `splunk` | `makeresults format=json`, in pieces of at most 30,000 characters. `tstats` is rewritten as `search` and `stats` | nothing | Ran on Splunk 10.6. |
| `crowdstrike` | `createEvents()` and `parseJson()`. A query with `correlate()` has no live test | nothing | **Documentation only.** Never run, so not shipped yet. |
| `datadog` | The rule test endpoint, which says whether a query matches a log. `pass` and `fail` are possible only for a case that one matching log decides (`a > 0`). Any other case gets its offline result, with the matches listed as confirmed | nothing, as far as documented | **Documentation only.** Never run, so not shipped yet. |
| `elastic` | A hidden index with the field types of the real one | the test's logs, for a second or two | Ran on Elasticsearch 9.5.6: EQL sequence, threshold, ES\|QL with `KQL()` and `MATCH()`, in 1.5 s together. |
| `graylog` | A stream and an index set of the test's own, filled through a pipeline | the test's logs, until the index set's retention removes them | Ran on Graylog 7.2.2 and 6.3.5. |

Elastic cannot take rows with an EQL or KQL query. ES|QL's `ROW` can hold them, but `KQL()` is refused
after it and `MATCH()` returns nothing without an error. The measured key could create, write, read and
delete `opentide-test-*` and read the field types of `logs-*`. Reading or writing `logs-*` was refused, and
searches over `logs-*` and `*` did not return the test's logs.

**Graylog.** A log sent as it is reaches every stream whose rules match it: in a first trial, all five test
logs landed in an existing stream and stayed there. So opentide sends an envelope instead:

1. The message holds only `opentide_test` (the run's id) and `opentide_payload` (the log as JSON), with a
   time in the past.
2. Graylog's stream rules see the envelope, so rules on the log's own fields do not match it. The stream
   `opentide-test` takes it out of the default stream and into its own index set. That stream MUST take a
   message only when `gl2_source_input` is the test's own input **and** `opentide_test` is present, and the
   pipeline MUST test the same before it changes anything. A log that holds the field but came through another
   input MUST stay where it is. Otherwise anyone who can write a field of a real log could hide it from every
   rule by adding `opentide_test`.
3. A pipeline on that stream then writes the payload's fields into the message and drops the payload. Stream
   rules do not run again.
4. Streams that take any message (always match, a field that is absent, an inverted rule) are found with
   Graylog's `testMatch`, and the pipeline takes the message out of them.
5. The rule's query runs on that stream over that time as `(<query>) AND opentide_test:<run>`.

On both versions, four streams of these kinds, the default stream and a search over all streams for the
last seven days held none of the test logs. A log unpacked this way had the same fields as the same log
sent normally, and an account that may read only `opentide-test` was refused on a real stream. A search
over all streams and all time still finds the logs, which is a person's search and not a rule's.

An administrator creates the index set, stream, pipeline and input once (`opentide setup` prints them).
The platform configuration names them as `setup.test_stream` and `setup.test_input`. `opentide doctor
--live` MUST check that the pipeline processor runs after the stream rules, which is Graylog's default, that
the stream and the pipeline both test the input, and that no stream added since takes the envelope. The set-up
documentation MUST say who may reach the test input. Our trial did not test the input: the platform's nightly
trial MUST include a log that holds the field and came another way.

**Needs further research, not built.**

| Platform | What we know | What is missing |
|----------|--------------|-----------------|
| `sentinel_one` | A PowerQuery can read a saved data table, and an API writes and deletes tables | The official manual needs a login. Whether the rule's S1QL filter means the same over a table, and how a table's columns are typed |
| `exabeam` | A correlation rule reads only logs from a recent window of four minutes, so a log dated in the past reaches none | A log is stored through a parser, so a test cannot set the fields directly. How to delete it, and whether other Exabeam analytics read it |

**Offline only.** `google_secops`, `sysdig`, `bitdefender`, `harfanglab` and `carbon_black_cloud`.

- **`google_secops`:** decided on Google's public documentation. Its event simulation stores labelled
  events and hides their detections, but the coverage check that uses them takes no rule, the rule test
  documents no way to read them alone, and no page says how to delete them or how long they stay. It is
  also a preview. This is reviewed when Google documents a rule test on simulated events.
- **`sysdig`:** its API definition has one test call, for posture policies and not for Falco rules.
- **`harfanglab`:** checked on a 6.3.25 tenant and in its documentation. A Sigma rule can be compiled
  without storing it (`dry_run`), but not run on supplied logs. A compile check says that a rule is
  accepted, not that it matches, so it belongs to `validate query --live` and not to a test.
- **`carbon_black_cloud`:** its public API list has no call that takes endpoint events.
- **`bitdefender`:** its public documentation has no call that runs a rule on a supplied file.

A platform moves between these groups by an amendment of its platform spec.

### 6. Validation

`opentide validate` and the editor check the logs offline, with the shipped schemas and the workspace's visibility
configuration (a folder with one file for each platform, RFC 0051):

| Code | Level | When |
|------|-------|------|
| `rule_test_name_duplicate` | error | Two tests of a block have the same `name` |
| `rule_test_source_unread` | error | A KQL table the query does not read, an Elastic name no pattern matches, a data model a Splunk query does not name, or a key other than `events` on another platform |
| `rule_test_tenant_unknown` | error | `tenants` names a tenant the block does not reach |
| `rule_test_time_column` | error | A row writes the platform's own time column |
| `rule_test_too_large` | error | More than 10,000 logs or 1 MiB of text. The editor stops counting there |
| `rule_test_column_unknown` | error; `info` on `splunk` | A column the dataset does not have, or a column in `contains` that the query does not return. The message names the nearest one |
| `rule_test_value_type` | error | A value of the wrong type for its column |
| `rule_test_span_too_long` | error | The logs cover more time than one run looks back |
| `rule_test_contains_silent` | error | `contains` or `entities` with `alerts: 0` |
| `rule_test_entity_unmapped` | error | `entities` names an entity or an identifier that the block's map does not hold |
| `rule_test_kind_absent` | warning | A row's kind of record is one that the visibility configuration says is not collected. A test MAY describe a log that is planned, so it is never an error. Reported once for each rule |
| `rule_test_column_unset` | info | The query reads a column that no row sets |

A dataset that nothing declares gets the finding a query gets for it today. A finding about a column says
which source it comes from, and a check that needs the tenant's snapshot says so when there is none, as in
a pull request from a fork. A finding whose only source is that snapshot is `advisory`, whatever its code's
level (RFC 0047). Where
opentide knows no columns for a dataset, it checks none and says so.

### 7. Lint: missing tests

`opentide lint` gets a check `tests`, in the group `tests`, with two codes:

| Code | Level | When |
|------|-------|------|
| `rule_tests_missing` | `advisory` | A block with a query has no tests |
| `rule_tests_one_sided` | `advisory` | A block has only tests that alert, or only tests that stay silent |

Neither is reported on a `rule::1.x` document, on a block without a query, such as an Elastic machine learning
job, or on a block whose language has no test format, which is YARA today. Nobody could fix it there.

`advisory` is shown as a warning and never fails a run, `--strict` included. The level, the groups and
`[[overrides]]` are the lint design's, [RFC 0048](0048-linting.md). A team makes tests mandatory
with an override:

```toml
[[overrides]]
name = "Severe rules are tested before production"
conditions = { severity = ["High", "Critical"], status = ["PRODUCTION"] }
codes = { rule_tests_missing = "error", rule_tests_one_sided = "error" }
allow = false

[[overrides]]
name = "Rules that count, join or order events are tested"
conditions = { uses = ["threshold", "join", "sequence"] }
codes = { rule_tests_missing = "error" }
```

### 8. CI

- `opentide setup ci` adds `opentide test --changed` after `validate` and before the backtest. `--no-test`
  leaves it out. A pull request from a fork gets the offline tests.
- `--test-live <platform>`, repeatable, adds a live step for that platform, and `--no-test-live` removes
  it. The wizard offers the platforms that have a live test, already ticked. A script MUST name them, so
  that no pipeline starts to query a tenant unasked.
- `[tenants.tests]` MAY hold a credential for live tests, with the keys of the tenant's `setup`, as
  `[tenants.backtest]` does. Without it, `setup`'s is used. On Graylog and Elastic it is RECOMMENDED, because it
  writes only to the test's place. Elastic needs a role for
  `opentide-test-*`, and Graylog the objects of section 5 and an account that reads only that stream. Setup
  prints both.
- A pull request MUST NOT choose the tenant: the live step reads its configuration from the default
  branch, and the offline step reads the checkout. A live result carries the note `config_changed` when the
  change touches the configuration directory, so a changed `exclusions.toml` is known to be tested offline
  only. An exclusion in the rule's own block is part of the rule and is tested live.
- A changed macro, watchlist or exclusion also runs the tests of the rules that use it.

### 9. What Verus proves

The evaluator and `reads` are part of the crate `opentide-mir`
([opentide#4516](https://github.com/opentidehq/opentide/issues/4516)). The rest is a new crate, `opentide-test`,
which does no input or output: it takes the rule, the test and the platform's answer as values. Both are
`verified` crates from their first pull request, in the house style (`verus_spec` on the code, ghost items in
`verus!`). The contracts below are normative for the implementation: a name may change, a guarantee may not.

What a query means is defined once, in [specs/mir.md](../specs/mir.md#verification): `well_formed`, `admits`, `extends`,
`runs`, `meaning` and `reads`. This RFC defines no meaning of its own.

| # | Guarantee | Function | Trial |
|---|-----------|----------|-------|
| 1 | An answer of the evaluator is the MIR's `meaning` for every environment the module admits. Otherwise it names what it lacks | `evaluate`, M9 of the MIR spec | Not tried here |
| 2 | `repeat` and `every` write exactly the logs they say, or are refused | `expand` | Proved |
| 3 | A live query is sent only when every source of the final text was replaced | `may_send` | Proved, for a given list of sources |
| 4 | A value or a name written into a query comes back unchanged and cannot end its literal, whatever follows it | `literal`, `literal_json`, `embed` | Proved, on opentide's escape kernel |
| 5 | A live answer counts only when every log was found once, in the test's place alone | `confined` | Proved |
| 6 | A clean-up deletes only a test's place that this run made, or one older than an hour | `may_delete` | Proved |
| 7 | "Pass" and "looks right" need the right number and one alert with all the values. A wrong answer is always "fail" or "looks wrong" | `word` | Proved |
| 8 | The exit code is 1 exactly when a result fails, and 2 exactly when none fails and a platform gave no answer | `exit_code` | Proved |
| 9 | The clock check tries every start that is worth trying, and gives up only for a stated reason | `start_times` | Proved, for any number of widths with offsets |
| 10 | No log of a test is lost at the edge of the run's window, and the run is the earliest such one | `run_of` | Proved |
| 11 | The logs of all datasets become one trace: none lost, none added, in order | `trace_of` | Proved |

```rust
// 1. In `opentide-mir`. `t` holds the test's logs, and its `now` is the time of the run, so a scheduled rule runs once.
// `given` holds the test's `lookups`. It answers for every pick and open value at once, or says what it lacks.
fn evaluate(m: &Module, t: &Trace, given: &Environment) -> (r: Result<Vec<Alert>, Lacks>)
    requires well_formed(m@), well_formed_trace(t@),
    ensures
        r matches Ok(alerts) ==> forall|e: Env| admits(m@, e) && extends(e, given@) ==>
            #[trigger] meaning(m@, t@, e) == alerts@.to_multiset(),
        r matches Err(lacks) ==> asked(m@, t@, given@, lacks@);

// 2. The callers pass what is left of the test's 10,000 logs as `max`.
fn expand(at: u64, repeat: u64, every: u64, max: u64) -> (r: Option<Vec<u64>>)
    ensures
        r is Some <==> 1 <= repeat <= max && at + (repeat - 1) * every <= u64::MAX,
        r is Some ==> r->Some_0.len() == repeat
            && forall|k: int| 0 <= k < repeat ==> #[trigger] r->Some_0@[k] == at + k * every;

// 3. `sources`: those of the final text. `None`: it holds anything opentide does not know.
// For a language that lowers, `sources` MUST be what `reads` gives. That `reads` misses none is a requirement on
// `opentide-mir` (M6), and not proved here. For a stored test, `supplied` is the test's place alone.
fn may_send(sources: &Option<Vec<SourceId>>, supplied: &Vec<SourceId>) -> (r: bool)
    ensures r == (sources.is_some()
        && forall|i: int| 0 <= i < sources.unwrap().len() ==> supplied@.contains(#[trigger] sources.unwrap()@[i]));

// 4. `Escapes`, `well_formed`, `must`, `named_by` and `written` are those of `opentide_core::escape`.
/// The language's reader, from just after the opening quote: the value, and the text after the closing quote.
pub open spec fn read_to(t: Escapes, quote: char, s: Seq<char>) -> Option<(Seq<char>, Seq<char>)> decreases s.len() {
    if s.len() == 0 { None }
    else if s[0] == quote { Some((Seq::empty(), s.skip(1))) }
    else if s[0] == t.escape {
        if s.len() < 2 { None } else {
            match (named_by(t.named@, s[1]), read_to(t, quote, s.skip(2))) {
                (Some(c), Some((v, rest))) => Some((seq![c] + v, rest)), _ => None } }
    } else if must(t, s[0]) { None }
    else { match read_to(t, quote, s.skip(1)) { Some((v, rest)) => Some((seq![s[0]] + v, rest)), None => None } }
}
pub open spec fn quoted(quote: char, body: Seq<char>) -> Seq<char> { seq![quote] + body + seq![quote] }
/// `r` is one whole literal for `value`: whatever text follows it, the reader stops at its last character.
pub open spec fn is_literal(t: Escapes, quote: char, r: Seq<char>, value: Seq<char>) -> bool {
    r.len() >= 2 && r[0] == quote
        && forall|tail: Seq<char>| #[trigger] read_to(t, quote, (r + tail).skip(1)) == Some((value, tail))
}
/// The quote is escaped, and it is not the escape character.
pub open spec fn table_for(t: Escapes, quote: char) -> bool { well_formed(t) && must(t, quote) && t.escape != quote }
/// 4. `quote`, `value` escaped by `t`, `quote`.
pub fn literal(t: &Escapes, quote: char, value: &str) -> (r: String)
    requires table_for(*t, quote),
    ensures is_literal(*t, quote, r@, value@), r@ == quoted(quote, written(*t, value@));
/// JSON (RFC 8259): a control character that has no one-character escape cannot be written by a table.
pub open spec fn json_named() -> Seq<(char, char)> {
    seq![('\\','\\'), ('"','"'), ('\n','n'), ('\r','r'), ('\t','t'), ('\u{8}','b'), ('\u{c}','f')]
}
pub open spec fn json_ok(t: Escapes, c: char) -> bool { c as u32 >= 0x20 || must(t, c) }
pub open spec fn json_text(t: Escapes, s: Seq<char>) -> bool { forall|i: int| 0 <= i < s.len() ==> json_ok(t, #[trigger] s[i]) }
/// 4b. A JSON string inside a quoted string of the query (`makeresults format=json data="…"`, `parseJson("…")`).
/// Read twice it is the value. `None`: the value holds a control character that JSON writes only as \u00XX.
pub fn literal_json(outer: &Escapes, quote: char, json: &Escapes, value: &str) -> (r: Option<String>)
    requires table_for(*outer, quote), table_for(*json, '"'),
    ensures
        r is None <==> !json_text(*json, value@),
        r matches Some(q) ==> exists|text: Seq<char>| is_literal(*outer, quote, q@, text) && #[trigger] is_literal(*json, '"', text, value@);
/// 4c. The same for a whole JSON document: the platform's JSON reader gets exactly the bytes opentide wrote.
pub fn embed(outer: &Escapes, quote: char, json: &str) -> (r: String)
    requires table_for(*outer, quote),
    ensures is_literal(*outer, quote, r@, json@);

// 5. `places[i]`: every place where log i was found when the platform was asked for the run's logs.
fn confined(places: &Vec<Vec<PlaceId>>, own: PlaceId, sent: usize) -> (r: bool)
    ensures r == (places.len() == sent && forall|i: int| 0 <= i < places.len() ==> (#[trigger] places@[i])@ == seq![own]);

// 6. `test_place`: `opentide-test-`, then twelve lowercase hex digits, and nothing else. `mine`: this process made it.
// `age`: seconds since the platform says it was made. `None`: it does not say.
fn may_delete(name: &Vec<u8>, mine: bool, age: Option<u64>) -> (r: bool)
    ensures r == (test_place(name@) && (mine || (age matches Some(a) && a > 3600)));

// 7. Columns and values are numbers in the trial.
pub enum Asked { Platform, Opentide, Nobody }
/// One alert: its values by column. Columns and values are numbers here.
pub struct Alert { pub values: Vec<(u64, u64)> }
pub enum Answer { Alerts(Vec<Alert>), Unknown }
pub enum Word { Pass, Fail, LooksRight, LooksWrong, CannotSay, NotRun }
/// One alert carries every value of `contains`.
pub open spec fn carries(a: Alert, contains: Seq<(u64, u64)>) -> bool {
    forall|i: int| 0 <= i < contains.len() ==> a.values@.contains(#[trigger] contains[i])
}
/// The expected answer: the number of alerts, and one alert with all the values of `contains`, if it names any.
pub open spec fn right(alerts: Seq<Alert>, expected: u64, contains: Seq<(u64, u64)>) -> bool {
    alerts.len() == expected && (contains.len() > 0 ==> exists|i: int| 0 <= i < alerts.len() && carries(#[trigger] alerts[i], contains))
}
pub open spec fn word_of(asked: Asked, answer: Answer, expected: u64, contains: Seq<(u64, u64)>) -> Word {
    match (asked, answer) {
        (Asked::Nobody, _) => Word::NotRun,
        (Asked::Platform, Answer::Unknown) => Word::NotRun,
        (Asked::Opentide, Answer::Unknown) => Word::CannotSay,
        (Asked::Platform, Answer::Alerts(a)) => if right(a@, expected, contains) { Word::Pass } else { Word::Fail },
        (Asked::Opentide, Answer::Alerts(a)) => if right(a@, expected, contains) { Word::LooksRight } else { Word::LooksWrong },
    }
}
pub fn word(asked: Asked, answer: &Answer, expected: u64, contains: &Vec<(u64, u64)>) -> (w: Word)
    ensures w == word_of(asked, *answer, expected, contains@);

// 8. Unasked: a `not_run` of the exit code table's third row.
pub enum Counts { Fails, Unasked, Neither }
fn exit_code(rs: &Vec<Counts>) -> (code: u8)
    ensures
        code == 0 || code == 1 || code == 2,
        code == 1 <==> rs@.contains(Counts::Fails),
        code == 2 <==> !rs@.contains(Counts::Fails) && rs@.contains(Counts::Unasked);

// 9. All times are in seconds.
/// Blocks of `width`, cut at every `offset + k * width` since the epoch. `bin(t, 20m)` is (20m, 0);
/// "after 22:00" is (1d, 22h); "on Mondays" is (7d, 4d) and (7d, 5d), because the epoch is a Thursday.
pub struct Bin { pub width: u64, pub offset: u64 }
/// The block that a moment falls in. Verus divides downwards for a positive width.
pub open spec fn block(at: int, b: Bin) -> int { (at - b.offset) / (b.width as int) }
/// Every log falls in the same block for both starts, for each bin.
pub open spec fn alike(s: int, t: int, ats: Seq<u64>, bins: Seq<Bin>) -> bool {
    forall|i: int, j: int| 0 <= i < ats.len() && 0 <= j < bins.len() ==>
        #[trigger] block(s + ats[i], bins[j]) == #[trigger] block(t + ats[i], bins[j])
}
pub open spec fn opens(at: int, b: Bin) -> bool { (at - b.offset) % (b.width as int) == 0 }
/// A start at which some log is the first moment of a block.
pub open spec fn edge(t: int, ats: Seq<u64>, bins: Seq<Bin>) -> bool {
    exists|i: int, j: int| 0 <= i < ats.len() && 0 <= j < bins.len() && #[trigger] opens(t + ats[i], bins[j])
}
pub open spec fn divides(b: Bin, m: int) -> bool { m % (b.width as int) == 0 }
pub open spec fn common(m: int, bins: Seq<Bin>) -> bool { m > 0 && forall|j: int| 0 <= j < bins.len() ==> #[trigger] divides(bins[j], m) }
/// The least common multiple of the widths: after it the blocks repeat.
pub open spec fn is_cycle(c: int, bins: Seq<Bin>) -> bool { common(c, bins) && forall|m: int| #[trigger] common(m, bins) ==> c <= m }
/// A start worth trying: the first one, or an edge.
pub open spec fn worth(t: int, ats: Seq<u64>, bins: Seq<Bin>) -> bool { t == 0 || edge(t, ats, bins) }
pub open spec fn ascending(r: Seq<u64>) -> bool { forall|a: int, b: int| 0 <= a < b < r.len() ==> r[a] < r[b] }
/// `t` behaves like one of the starts in `v`.
pub open spec fn tried(v: Seq<u64>, t: int, ats: Seq<u64>, bins: Seq<Bin>) -> bool {
    exists|k: int| 0 <= k < v.len() && #[trigger] alike(v[k] as int, t, ats, bins)
}
/// More than `max` starts are worth trying in one cycle.
pub open spec fn too_many(c: int, ats: Seq<u64>, bins: Seq<Bin>, max: int) -> bool {
    exists|e: Seq<u64>| #[trigger] ascending(e) && e.len() > max && forall|k: int| 0 <= k < e.len() ==> #[trigger] e[k] < c && worth(e[k] as int, ats, bins)
}
/// `v` holds every start of the cycle that is worth trying and no other, and no start of the cycle behaves unlike all of them.
pub open spec fn complete(v: Seq<u64>, c: int, ats: Seq<u64>, bins: Seq<Bin>) -> bool {
    &&& forall|t: int| 0 <= t < c ==> (v.contains(t as u64) <==> #[trigger] worth(t, ats, bins))
    &&& forall|k: int| 0 <= k < v.len() ==> #[trigger] v[k] < c
    &&& forall|t: int| 0 <= t < c ==> #[trigger] tried(v, t, ats, bins)
}
pub const LONGEST: u64 = 400 * 86400;
pub const TOP: u64 = 1_000_000_000_000;
pub open spec fn sane(ats: Seq<u64>, bins: Seq<Bin>) -> bool {
    &&& forall|i: int| 0 <= i < ats.len() ==> #[trigger] ats[i] <= TOP
    &&& forall|j: int| 0 <= j < bins.len() ==> 0 < (#[trigger] bins[j]).width <= LONGEST && bins[j].offset < bins[j].width
}
/// 9. Every start worth trying, in order. None: the cycle is too long, or it has more than `max` of them (`partial`).
pub fn start_times(ats: &Vec<u64>, bins: &Vec<Bin>, max: usize) -> (r: Option<Vec<u64>>)
    requires sane(ats@, bins@),
    ensures
        r is None <==> forall|c: int| #[trigger] is_cycle(c, bins@) ==> c > LONGEST || too_many(c, ats@, bins@, max as int),
        r matches Some(v) ==> v.len() <= max && ascending(v@) && forall|c: int| #[trigger] is_cycle(c, bins@) ==> complete(v@, c, ats@, bins@);

// 10. `None`: the logs do not fit one run (`rule_test_span_too_long`), or a time is out of range.
pub struct Run { pub now: u64, pub start: u64, pub end: u64 }
pub open spec fn cut(x: int, snap: int) -> int { (x / snap) * snap }
pub open spec fn end_at(now: int, delay: int, snap: int) -> int { cut(now - delay, snap) }
fn run_of(first: u64, last: u64, lookback: u64, delay: u64, snap: u64) -> (r: Option<Run>)
    requires snap > 0, first <= last,
    ensures
        r matches Some(run) ==> {
            &&& run.end == end_at(run.now as int, delay as int, snap as int)
            &&& run.start == cut(run.end - lookback, snap as int)
            &&& run.start <= first && last < run.end
            &&& forall|t: int| delay <= t < run.now ==> #[trigger] end_at(t, delay as int, snap as int) <= last
        },
        r is None ==> {
            ||| last + snap + delay > u64::MAX
            ||| cut(last as int, snap as int) + snap < lookback
            ||| first < cut(cut(last as int, snap as int) + snap - lookback, snap as int)
        };

// 11. `place`: the log's place in the file.
pub struct Log { pub at: u64, pub place: u64 }
pub open spec fn before(a: Log, b: Log) -> bool { a.at < b.at || (a.at == b.at && a.place <= b.place) }
pub open spec fn in_order(s: Seq<Log>) -> bool { forall|i: int, j: int| 0 <= i < j < s.len() ==> before(#[trigger] s[i], #[trigger] s[j]) }
fn trace_of(logs: &Vec<Log>) -> (r: Vec<Log>)
    ensures in_order(r@), r@.to_multiset() == logs@.to_multiset();
```

- An evaluator's `Err` is `Answer::Unknown` for `word`, and so is a live answer that did not come or was not
  confirmed.
- For rows inside a query, opentide writes the whole JSON document with its JSON writer and puts it into the
  query with one call of `embed`. A single value uses `literal`, and a dataset or column name uses it with the
  language's identifier quote.
- A start that `start_times` gives is counted from a moment at which every tried block begins its cycle, near
  the test's own start. Which starts are left out when the test sets `starts` is in [section 3](#3-results).

**Trial.** On opentide's pinned Verus, every function of the table but `evaluate` verifies, with no `assume`. 22
versions with a planted mistake were all refused, such as a run that ends at the last log, a stored test that
passes when nothing was stored, or a clean-up that ignores the age. The first draft of this section had
contracts that wrong functions met: an evaluator that never answers, a clock check that always gives up, and a
wrong answer reported as "not run". The trial works on numbers in place of columns, places and sources, except
in `literal`, which runs on real text. It is not product code.

**Not proved, and how it is held:**

- **The list of sources a query reads.** It MUST come from the MIR's `reads`, whose definition and
  guarantee M6 are in [specs/mir.md](../specs/mir.md#verification). The guarantee is proved of the definition;
  the function that computes the list is not written yet. Until a language lowers, its parser gives the list, and
  a parser is tested, not proved. So where the language can refuse other sources, the query says so as well
  (section 4).
- **The list of commands, functions and plugins that only read** (section 4). It is a closed list for each
  language, reviewed by hand, and anything not in it is refused.
- **That a language reads a quoted string as `read_to` says**, with no other escape. This is tested on the
  vendor's engine.
- **That a vendor's engine means what the MIR says.** This is measured, by running the vendor's engine or a
  tenant of our own in opentide's development, once for each language feature. Seven rules lowered by hand
  gave the same alerts as Kusto, Elasticsearch and Splunk on 2,100 of 2,100 random logs, after one
  correction: EQL reads a condition on a missing field as false.
- **That a platform keeps the test's place apart.** This is shown by a trial on the platform, repeated in
  opentide's nightly platform tests for Elastic and Graylog.

### 10. The command and its report

```
opentide test [--live] [--changed | --all | --file F | --uuid U] [--platform P] [--tenant T] [--name N]
              [--format table|json|markdown|sarif] [--output F]
```

The options that select rules mean what they mean in [`backtest`](../specs/backtest.md#usage). With none, every
rule runs. Offline, a block runs whatever its `enabled` and `status`. With `--live`, the blocks and tenants are
those of `validate query --live`, and each test is also checked offline. There is no `--strict`: warnings never
change the exit code.

`--json` is the usual envelope. `data.results[]` is sorted by rule, platform, test and first tenant, and
`data.summary` counts each word:

| Key | Value |
|-----|-------|
| `rule`, `platform`, `tenants`, `test` | UUID, id, names, and the test's `name` |
| `mode` | `offline` or `live` |
| `result` | A word of [section 3](#3-results) |
| `reason` | For `not_run` and `cannot_say`: `no_live_test`, `no_credentials`, `unreachable`, `timed_out`, `logs_not_confirmed`, `query_refused`, `language_not_lowered`, `rule_type`, `lookup_missing`, `open_value`, `box`, `engine_choice`, `too_large` |
| `basis` | Offline: `measured` or `documented` |
| `expected`, `actual` | `{"alerts": n, "contains": {…}}`. `actual` is `null` without an answer |
| `stopped_by` | Offline, for too few alerts: `{"path", "start", "end", "logs"}`, the first condition of the plan, in the order rows flow, after which no log of the test is left, or the comparison of an aggregate that failed |
| `clock` | Offline: `stable`, `sensitive` or `partial`. When sensitive, also `{"start", "alerts"}` for one start that differs |
| `unconfirmed` | What no platform has confirmed, as sentences: rewrites (`tstats`), parts opentide applied, open values assumed |

Logs MUST NOT appear in Markdown or SARIF, as a backtest's rows do not. The MCP tool `test_rule` and the SDKs'
`test` give the same object, offline unless the caller asks for live.

### 11. Affected files on acceptance

- `specs/rule-tests.md`: sections 1 to 5 and 8 to 10 as normative text.
- `specs/objects/rule-2.0.md`: `tests` in the platform block's envelope; pins and fixtures.
- `specs/validation.md`: the codes of sections 6 and 7.
- `specs/platforms/`: a "Unit tests" section in each platform spec, with how a live test works or why
  there is none.
- `specs/modifiers.md`: `tests` joins the fields a modifier MUST NOT edit.
- `specs/exclusions.md`: `opentide test` joins the commands that share the exclusion compiler.
- `specs/sharing.md`: a shared rule MUST NOT carry `tests`, because recorded logs can hold personal data.
- `specs/configuration.md` and the Graylog spec: `[tenants.tests]`, `setup.test_stream`, `setup.test_input`.
- `fixtures/`: valid and invalid rules with tests, and one case for each result.
- No vocabulary changes.

The field of section 1 is accepted together with the fields of RFCs 0049, 0050, 0051 and 0052, and registered in
one release. What `opentide test` does with it ships later.

## Drawbacks

- Rule files get longer. Tests with many logs may outgrow the query.
- An author's wrong idea of the log format ends up in both the rule and the test. Offline validation
  catches it where the columns are known, a live test does not, and only a real run settles it.
- Offline tests wait for the MIR evaluator and for each language's lowering.
- On Elastic and Graylog a test stores its logs, and a recorded log can hold personal data. Recorded logs have to
  be reduced and anonymised, and reviewed, before they are committed.

## Alternatives

- **Ingest test logs as normal events.** Real rules would read them. The first Graylog trial showed it.
- **Run vendor engines in the user's CI.** Too heavy, and possible for only a few platforms. Rejected; they
  stay in opentide's own development.
- **Offline only.** Simpler, but nobody learns whether the platform agrees where it could be asked.
- **Live only.** Leaves at least seven platforms and every fork without tests.
- **Tests in files of their own.** Keeps rules short, but a query and its tests then drift apart.
- **A `rule::1.2`.** Tests would arrive sooner, and every user would migrate twice.
- **Fail a rule without tests.** Existing workspaces would break on upgrade. A team can choose it.

## Unresolved questions

1. **CrowdStrike.** Whether `createEvents()` can set a tag field such as `#event_simpleName`.
2. **YARA.** A test for `bitdefender` or a HarfangLab YARA rule needs the bytes of a file, not a log. The
   field for it is not designed here, and depends on whether YARA-X is small enough to include.
3. **Sentinel parsers.** A stored function read the replaced table on the emulator. A tenant has to
   confirm it.

4. **An open value that no test asks about.** The MIR's `evaluate` gives whole alerts, so an open value in a
   column that neither the count nor `contains` needs still gives `cannot_say`. If that is common, the lowering
   can leave such columns out.
5. **CrowdStrike and Datadog.** Nobody has run their live tests. We have no CrowdStrike tenant.

## References

- Graylog: [streams](https://go2docs.graylog.org/current/making_sense_of_your_log_data/streams.html), [pipelines](https://go2docs.graylog.org/current/making_sense_of_your_log_data/pipelines.html); Exabeam: [rule evaluation delay](https://docs.exabeam.com/correlation-rules/create-correlation-rules/correlation-rule-evaluation-delay.md); Carbon Black: [API list](https://developer.carbonblack.com/reference/carbon-black-cloud/)
- Issue: [specifications#324](https://github.com/opentidehq/specifications/issues/324); the MIR epic [opentide#4526](https://github.com/opentidehq/opentide/issues/4526)
- Microsoft: [datatable](https://learn.microsoft.com/en-us/kusto/query/datatable-operator), [restrict](https://learn.microsoft.com/en-us/kusto/query/restrict-statement)
- Splunk: [makeresults](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.3/search-commands/makeresults)
- CrowdStrike: [createEvents](https://library.humio.com/crowdstrike-query-language/functions-createevents.html), [correlate](https://library.humio.com/crowdstrike-query-language/functions-correlate.html)
- Datadog: [test a rule](https://docs.datadoghq.com/api/latest/security-monitoring/test-a-rule.md)
- Google: [event simulation](https://docs.cloud.google.com/chronicle/docs/secops/event-simulation), [legacyRunTestRule](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.legacy/legacyRunTestRule)
- SentinelOne: [its public detection skills](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills)
- Panther: [tests with sample logs](https://docs.panther.com/detections/testing)
- [Loghub](https://github.com/logpai/loghub): its OpenSSH log showed why a sample is a row as the platform stores it, and which cases need a test ([specifications#442](https://github.com/opentidehq/specifications/issues/442)). Paper: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448), ISSRE 2023
