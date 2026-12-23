# RFC 0046: Rule unit tests on sample logs

- **RFC:** 0046
- **Title:** Rule unit tests: a rule lists sample logs and the alerts they must raise, and opentide checks them offline and live
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Spec:** on acceptance: `specs/rule-tests.md` (new), [`specs/objects/rule-2.0.md`](../specs/objects/rule-2.0.md), [`specs/validation.md`](../specs/validation.md), and the platform specs of [section 5](#5-live-tests-by-platform)
- **Issue:** [specifications#324](https://github.com/opentidehq/specifications/issues/324)
- **Builds on:** [RFC 0012](0012-rule-document-shape.md) (`rule::2.0`), [RFC 0045](0045-detection-mir.md) (the detection MIR), [RFC 0023](0023-backtesting-and-alert-budgets.md) (what counts as an alert)
- **Related:** [RFC 0040](0040-query-contracts.md) (query contracts), [RFC 0013](0013-visibility-logsource-is-a-dataset.md) (visibility), RFC 0048 (linting, draft), RFC 0050 (objective model 2.0, draft) and RFC 0051 (visibility 2.0, draft), both in [specifications#340](https://github.com/opentidehq/specifications/pull/340)

## Summary

A rule MAY carry **tests**. A test is a name, a few logs and the number of alerts those logs must raise.
`opentide test` checks them in two ways:

- **Offline, the default.** opentide lowers the query to the MIR and evaluates it on the test's logs. It
  needs no tenant, no credentials and no network. It is a confidence check: it says what opentide expects
  the platform to answer, and never says "pass".
- **Live, with `--live`.** The platform runs the rule's own query on the test's logs, apart from real
  data. Seven platforms can do this. Only a live test says "pass" or "fail".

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
| `logs` | map[dataset, list[row]] | yes | — | Each dataset or table named as the query reads it, with its rows. It is one the workspace's visibility configuration declares, or one opentide ships, such as `DeviceProcessEvents`. A dataset the query reads and the test does not name is empty. |
| `alerts` | integer ≥ 0 | yes | — | The alerts one run of the rule MUST raise when it sees all of the logs. `0` means silence. |
| `contains` | map[column, value] | no | null | Values that one of the alerts MUST carry. Not allowed with `alerts: 0`. |
| `entities` | map[entity, identifiers] | no | null | The entities one of the alerts MUST carry, in the words of RFC 0050: `Host: { name: ws-01 }`. It reads the same on every platform, because the block's `entities` map says which column holds each. Not allowed with `alerts: 0`. |
| `starts` | datetime (UTC) | no | a fixed time | When the test begins, for a rule that depends on the hour or the weekday. |
| `lookups` | map[name, list[row]] | no | null | Rows of a watchlist, lookup or reference list the query uses. |
| `recorded` | object | no | null | Written by opentide when the logs come from a real run: `procedure` (UUID) and `on` (date). |

A row holds columns of the dataset and these keys:

| Key | Type | Required | Default | Description |
|-----|------|----------|---------|-------------|
| `at` | duration | yes | — | When the log happened, counted from the start of the test: `0s`, `40s`, `61m`. |
| `repeat` | integer ≥ 1 | no | `1` | Writes the row this many times. |
| `every` | duration | no | `0s` | The time between two copies. |

`{n}` in a string value is the number of the copy, from 1. A column of the platform that is named like one
of these keys is written in quotes with a leading backslash (`"\\at"`).

- A row MAY leave out any column. A column that is left out is missing in the log, not empty.
- A plugin or a platform MUST NOT define a payload field named `tests`.
- `tests` MUST NOT change what a deploy sends, a rule's fingerprint, or its drift result.

### 2. What a test compares

- A test MUST run the query the deploy would send, with its modifiers and exclusions applied.
- The answer MUST be counted as [What counts as an alert](../specs/backtest.md#what-counts-as-an-alert)
  counts it, for one run of the rule. A threshold or grouping set beside the query therefore applies, and
  the comparison is between alerts, never rows.
- `now()`, `ago()` and their equivalents MUST be bound to the end of the test, so that the same test gives
  the same answer on any day.

### 3. Results

| Result | JSON | Mode | Meaning |
|--------|------|------|---------|
| Pass | `pass` | live | The platform gave the expected number of alerts, with the expected values. |
| Fail | `fail` | live | The platform gave another answer. The report shows both. |
| Looks right | `looks_right` | offline | opentide expects the platform to give the right answer. |
| Looks wrong | `looks_wrong` | offline | opentide expects another answer. The report names the condition that stopped the logs. |
| Cannot say | `cannot_say` | offline | The answer depends on something the vendor does not document (an [open value](../specs/mir.md#open-values) or a box). |
| Not run | `not_run` | both | No credentials, no live test on this platform, a language that does not lower yet, or a query opentide refuses to send. The report gives the reason. |

- An offline result MUST NOT be reported as `pass` or `fail`, in any output.
- Every offline result MUST carry its `basis`: `measured` when everything the query uses has been compared
  with the vendor's engine, else `documented`.
- Every report MUST end with what no platform has confirmed.
- `not_run` MUST NOT be counted as a success.
- **Late logs.** Where the visibility configuration gives a dataset a `delay`, the clock check MUST also
  evaluate the runs around the logs with the rows that had not arrived yet left out. That finds a rule that
  joins a fast dataset with a slow one and misses the pair. It is not tried yet.
- **Clock check.** The offline evaluator MUST also move the test across the window edges it finds in the
  query. When the answer changes, the result carries `clock: sensitive` and a
  warning, else `clock: stable`, or `partial` when there are too many edges to try them all. Microsoft's
  public password spray rule, which the example above shortens, alerts for 18 of 20 start minutes and stays
  silent for 2, because `bin()` cuts the burst in half.

Exit codes: `0` when nothing failed, `1` for a `fail`, or a `looks_wrong` whose basis is `measured`, `2`
when the run cannot start. A `looks_wrong` whose basis is `documented` is a warning, because the mistake
may be opentide's. With `--live`, missing credentials for a platform the command names exit `2`.

### 4. Where the logs of a live test go

A live test MUST use the first of these that the platform supports:

1. **In the query.** The language can hold rows in the query's text. Nothing is stored.
2. **In isolated storage.** The query cannot hold rows, and the platform has a place that no deployed rule
   reads.
3. **Nowhere.** The platform has no live test, and its tests are offline only.

For the first way:

- opentide MUST list every source the query reads and MUST replace each with the test's rows, or with no
  rows. If it cannot list them all, it MUST NOT send the query.
- Where the language can forbid other sources (`restrict access to` in KQL), opentide MUST use it.
- A query that names another workspace, writes (`collect`, `outputlookup`, `sendemail`) or downloads
  (`externaldata` without rows in `lookups`) MUST be refused.

For the second way, in addition:

- The platform's spec MUST show that no deployed rule can read the place, and say what is stored, where,
  and for how long. The user documentation MUST say the same.
- The place MUST be named `opentide-test-<random id>`, and the credential SHOULD reach nothing else to
  write.
- opentide MUST delete it when the test ends, also when the test fails, and MUST delete places older than
  one hour that an interrupted run left behind. Where that would need an administrator's credential in CI,
  the place is set up once, its own retention removes the logs, and the documentation says after how long.
- Logs in a store that rules can also search MUST carry times far in the past, so that no rule's window
  reaches them.
- opentide MUST check that every log in the answer lies in the test's place and nowhere else. If one does
  not, the result is `not_run`, with the reason.
- A platform where test logs can reach a stream, index or rule that is not the test's MUST NOT use this
  way.

### 5. Live tests by platform

| Platform | Live test | Stored | Evidence |
|----------|-----------|--------|----------|
| `sentinel`, `microsoft_defender` | `let <Table> = view () { datatable(...) [...] }`, then `restrict access to` | nothing | Ran on Microsoft's Kusto emulator. Not tried on a tenant. |
| `splunk` | `makeresults format=json`, in pieces of at most 30,000 characters. `tstats` is rewritten as `search` and `stats` | nothing | Ran on Splunk 10.6. |
| `crowdstrike` | `createEvents()` and `parseJson()`. A query with `correlate()` has no live test | nothing | Documentation only. |
| `datadog` | The rule test endpoint. It checks the query, and opentide counts the case | nothing, as far as documented | Documentation only. |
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
   `opentide-test` takes it out of the default stream and into its own index set.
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
--live` MUST check that the pipeline processor runs after the stream rules, which is Graylog's default, and
that no stream added since takes the envelope.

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
| `rule_test_source_unread` | error | `logs` names a dataset the query does not read |
| `rule_test_column_unknown` | error; warning on `splunk` | A column the dataset does not have. The message names the nearest one |
| `rule_test_value_type` | error | A value of the wrong type for its column |
| `rule_test_span_too_long` | error | The logs cover more time than one run looks back |
| `rule_test_contains_silent` | error | `contains` or `entities` with `alerts: 0` |
| `rule_test_entity_unmapped` | error | `entities` names an entity or an identifier that the block's map does not hold |
| `rule_test_kind_absent` | warning | A row's kind of record is one that the visibility configuration says is not collected. A test MAY describe a log that is planned, so it is never an error. Reported once for each rule |
| `rule_test_column_unset` | info | The query reads a column that no row sets |

A dataset that nothing declares gets the finding a query gets for it today. A finding about a column says
which source it comes from, and a check that needs the tenant's snapshot says so when there is none, as in
a pull request from a fork. Where
opentide knows no columns for a dataset, it checks none and says so.

### 7. Lint: missing tests

`opentide lint` gets a check `tests`, in the group `tests`, with two codes:

| Code | Level | When |
|------|-------|------|
| `rule_tests_missing` | `advisory` | A block with a query has no tests |
| `rule_tests_one_sided` | `advisory` | A block has only tests that alert, or only tests that stay silent |

A block without a query, such as an Elastic machine learning job, is never reported.

`advisory` is shown as a warning and never fails a run, `--strict` included. The level, the groups and
`[[overrides]]` are the lint design's, RFC 0048 (draft,
[specifications#293](https://github.com/opentidehq/specifications/pull/293)). A team makes tests mandatory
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
- The live step uses the credentials of the live query check. Elastic needs a role for
  `opentide-test-*`, and Graylog the objects of section 5 and an account that reads only that stream. Setup
  prints both.
- A pull request MUST NOT choose the tenant: the live step reads its configuration from the default
  branch.
- A changed macro, watchlist or exclusion also runs the tests of the rules that use it.

### 9. What Verus proves

The evaluator is part of the MIR crate ([opentide#4516](https://github.com/opentidehq/opentide/issues/4516)).
The rest is a new crate, `opentide-test`, which does no input or output: it takes the rule, the test and
the platform's answer as values. Both are `verified` crates from their first pull request, in the house
style (`verus_spec` on the code, ghost items in `verus!`). The contracts below are normative for the
implementation: a name may change, a guarantee may not.

| # | Guarantee | Function | Trial |
|---|-----------|----------|-------|
| 1 | The evaluator gives the number of alerts the MIR defines, always ends and never panics | `evaluate` | One part: a threshold over a sliding window |
| 2 | `repeat` and `every` write exactly the logs they say, or are refused | `expand` | Proved |
| 3 | A live query is sent only when every source it reads was replaced | `may_send` | Proved |
| 4 | A value written into a query comes back unchanged and cannot end its literal | `literal` | Open. The escape kernel it needs is proved in opentide |
| 5 | A live answer counts only when every log in it lies in the test's place alone | `confined` | Proved |
| 6 | A clean-up deletes nothing but a test's place | `may_delete` | Proved |
| 7 | "Pass" needs the platform's own, right answer, and an unknown answer never looks right | `word` | Proved |
| 8 | The exit code is 1 exactly when a result fails | `exit_code` | Proved |
| 9 | No start time gives an answer that the clock check did not try | `start_times` | Proved for one block length |

```rust
// 1. `meaning` is the MIR's definition; a reading picks one candidate for every open value.
fn evaluate(m: &Module, logs: &Trace, env: &Env) -> (r: Answer)
    requires well_formed(m@), sorted(logs@),
    ensures r matches Answer::Alerts(n) ==>
        forall|c: Reading| reading_of(c, m@) ==> #[trigger] meaning(m@, logs@, env@, c).len() == n;
    // Answer::Unknown is always allowed, and carries the open value or box that caused it.

// 2.
fn expand(at: u64, repeat: u64, every: u64, max: u64) -> (r: Option<Vec<u64>>)
    ensures
        r is Some <==> 1 <= repeat <= max && at + (repeat - 1) * every <= u64::MAX,
        r is Some ==> r->Some_0.len() == repeat
            && forall|k: int| 0 <= k < repeat ==> #[trigger] r->Some_0@[k] == at + k * every;

// 3. `None`: the sources could not all be listed.
fn may_send(reads: &Option<Vec<SourceId>>, supplied: &Vec<SourceId>) -> (r: bool)
    ensures r == (reads.is_some()
        && forall|i: int| 0 <= i < reads.unwrap().len() ==> supplied@.contains(#[trigger] reads.unwrap()@[i]));

// 4. `read` and `no_bare` are the escape kernel's. SPL nests two tables, JSON inside a quoted string.
fn literal(t: &Escapes, value: &str) -> (r: String)
    requires well_formed(*t),
    ensures read(*t, r@) == Some(value@), no_bare(*t, r@);

// 5. One list of places for each log of the answer.
fn confined(seen: &Vec<Vec<PlaceId>>, own: PlaceId) -> (r: bool)
    ensures r == forall|i: int| 0 <= i < seen.len() ==> (#[trigger] seen@[i])@ == seq![own];

// 6. The prefix `opentide-test-`, then twelve lowercase hex digits, and nothing else.
fn may_delete(name: &Vec<u8>, prefix: &Vec<u8>) -> (r: bool)
    ensures r == test_place(name@, prefix@);

// 7.
fn word(asked: Asked, answer: Answer, expected: u64) -> (w: Word)
    ensures
        w == Word::Pass <==> asked is Platform && answer == Answer::Alerts(expected),
        w == Word::LooksRight <==> asked is Opentide && answer == Answer::Alerts(expected),
        asked is Nobody ==> w == Word::NotRun,
        answer is Unknown ==> w == Word::CannotSay || w == Word::NotRun;

// 8. The flag is true when the basis is `measured`. Exit code 2 is decided before any test runs.
fn exit_code(results: &Vec<(Word, bool)>) -> (code: u8)
    ensures
        code == 0 || code == 1,
        code == 1 <==> exists|i: int| 0 <= i < results.len() && fails(#[trigger] results@[i]);

// 9. `ats` are the logs' times, `widths` the block lengths in the query. Two starts are alike when every
// log falls in the same block for each width. `None`: more than `max` starts, reported as `partial`.
fn start_times(ats: &Vec<u64>, widths: &Vec<u64>, max: usize) -> (r: Option<Vec<u64>>)
    requires forall|j: int| 0 <= j < widths.len() ==> #[trigger] widths@[j] > 0,
    ensures r is Some ==> r->Some_0.len() <= max && forall|t: int| 0 <= t < cycle(widths@) ==>
        exists|k: int| 0 <= k < r->Some_0.len() && #[trigger] alike(r->Some_0@[k] as int, t, ats@, widths@);
```

`contains` and `entities` are part of `word`'s input: an answer whose values are missing is not the expected answer.
`cycle` is the least common multiple of the widths, after which the blocks repeat. Edges that are times of
day in the query (a rule for nights) count as widths of a day with an offset.

**Trial.** Verus accepts the trial's 34 proof obligations, and refused eight versions with a planted
mistake, such as an offline test that says "Pass", a clean-up that accepts a longer name, or start times
taken on the wrong side of the block. The trial is not product code. Open are the whole evaluator,
`literal`, and `start_times` for several widths.

**Not proved, and how it is held:**

- **The list of sources a query reads** comes from a parser, which is tested and not proved. So where the
  language can refuse other sources, the query says so as well (section 4).
- **That a vendor's engine means what the MIR says.** This is measured, by running the vendor's engine or a
  tenant of our own in opentide's development, once for each language feature. Seven rules lowered by hand
  gave the same alerts as Kusto, Elasticsearch and Splunk on 2,100 of 2,100 random logs, after one
  correction: EQL reads a condition on a missing field as false.
- **That a platform keeps the test's place apart.** This is shown by a trial on the platform, repeated in
  opentide's nightly platform tests for Elastic and Graylog.

### 10. Affected files on acceptance

- `specs/rule-tests.md`: sections 1 to 5, 8 and 9 as normative text.
- `specs/objects/rule-2.0.md`: `tests` in the platform block's envelope; pins and fixtures.
- `specs/validation.md`: the codes of sections 6 and 7.
- `specs/platforms/`: a "Unit tests" section in each platform spec, with how a live test works or why
  there is none.
- `fixtures/`: valid and invalid rules with tests, and one case for each result.
- No vocabulary changes.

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
- **Live only.** Leaves seven platforms and every fork without tests.
- **Tests in files of their own.** Keeps rules short, but a query and its tests then drift apart.
- **A `rule::1.2`.** Tests would arrive sooner, and every user would migrate twice.
- **Fail a rule without tests.** Existing workspaces would break on upgrade. A team can choose it.

## Unresolved questions

1. **CrowdStrike.** Whether `createEvents()` can set a tag field such as `#event_simpleName`.
2. **YARA.** A test for `bitdefender` or a HarfangLab YARA rule needs the bytes of a file, not a log. The
   field for it is not designed here, and depends on whether YARA-X is small enough to include.
3. **Sentinel parsers.** A stored function read the replaced table on the emulator. A tenant has to
   confirm it.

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
