# RFC 0046: Rule unit tests on sample logs

- **RFC:** 0046
- **Title:** Rule unit tests: a rule lists sample logs and the alerts they must raise, and opentide checks them offline and live
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Spec:** on acceptance: `specs/rule-tests.md` (new), [`specs/objects/rule-2.0.md`](../specs/objects/rule-2.0.md), [`specs/validation.md`](../specs/validation.md), and the platform specs of [section 5](#5-live-tests-by-platform)
- **Issue:** [specifications#324](https://github.com/opentidehq/specifications/issues/324)
- **Builds on:** [RFC 0012](0012-rule-document-shape.md) (`rule::2.0`), [RFC 0045](0045-detection-mir.md) (the detection MIR), [RFC 0023](0023-backtesting-and-alert-budgets.md) (what counts as an alert)
- **Related:** [RFC 0040](0040-query-contracts.md) (query contracts), [RFC 0013](0013-visibility-logsource-is-a-dataset.md) (visibility)

## Summary

A rule MAY carry **tests**. A test is a name, a few logs and the number of alerts those logs must raise.
`opentide test` checks them in two ways:

- **Offline, the default.** opentide lowers the query to the MIR and evaluates it on the test's logs. It
  needs no tenant, no credentials and no network. It is a confidence check: it says what opentide expects
  the platform to answer, and never says "pass".
- **Live, with `--live`.** The platform runs the rule's own query on the test's logs, apart from real
  data. Six platforms can do this today. Only a live test says "pass" or "fail".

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
- **Clock check.** The offline evaluator MUST also move the test across the window edges it finds in the
  query. When the answer changes, the result carries `clock_sensitive: true` and a warning. Microsoft's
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
  one hour that an interrupted run left behind.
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

Elastic cannot take rows with an EQL or KQL query. ES|QL's `ROW` can hold them, but `KQL()` is refused
after it and `MATCH()` returns nothing without an error. The measured key could create, write, read and
delete `opentide-test-*` and read the field types of `logs-*`. Reading or writing `logs-*` was refused, and
searches over `logs-*` and `*` did not return the test's logs.

**Possible later.** These two meet the rule of section 4 on paper. Neither has a live test until a trial
on a tenant confirms it:

| Platform | How | What the trial has to show |
|----------|-----|----------------------------|
| `google_secops` | Event simulation (preview): events stored with a `SIMULATION` label, hidden by default, their detections kept out of cases and playbooks | That a rule can be tested on the simulated events alone, and how long they stay. Google documents neither, nor how to delete them. |
| `sentinel_one` | A data table, read by a PowerQuery that holds the rule's S1QL filter. opentide counts a correlation | That a table is never read by a rule, and that the filter means the same in a PowerQuery as in a rule. |

**Offline only.** `graylog`, `sysdig`, `bitdefender`, `harfanglab`, `exabeam` and `carbon_black_cloud`.
Graylog was tried: on 7.2.2, with a stream and an index set of the test's own, all five test messages also
reached an existing stream whose routing rule matched them, and stayed there after the clean-up. For the
other five we found no place that test logs could go without its rules reading them.
HarfangLab was also checked on a 6.3.25 tenant and in its 6.3 documentation: a rule can be compiled
without storing it (`dry_run`, Sigma only), but no way was found to run it on supplied logs. A compile
check says that a rule is accepted, not that it matches, so it belongs to `validate query --live` and not
to a test.

A platform moves between these groups by an amendment of its platform spec.

### 6. Validation

`opentide validate` and the editor check the logs offline, with the shipped schemas and `visibility.toml`:

| Code | Level | When |
|------|-------|------|
| `rule_test_name_duplicate` | error | Two tests of a block have the same `name` |
| `rule_test_source_unread` | error | `logs` names a dataset the query does not read |
| `rule_test_column_unknown` | error; warning on `splunk` | A column the dataset does not have. The message names the nearest one |
| `rule_test_value_type` | error | A value of the wrong type for its column |
| `rule_test_span_too_long` | error | The logs cover more time than one run looks back |
| `rule_test_contains_silent` | error | `contains` with `alerts: 0` |
| `rule_test_column_unset` | info | The query reads a column that no row sets |

A dataset that `visibility.toml` does not declare gets the finding a query gets for it today. Where
opentide knows no columns for a dataset, it checks none and says so.

### 7. Lint: missing tests

`opentide lint` gets a check `tests` with two codes: `rule_tests_missing` (a block with a query and no
tests) and `rule_tests_one_sided` (only tests that alert, or only tests that stay silent). A block without
a query, such as an Elastic machine learning job, is never reported.

Generated pipelines run `lint --strict`, where a warning fails. So lint gets a level `advisory`: shown as a
warning, and never a failure, `--strict` included. Both codes are `advisory` by default.

`lint.toml` gets `[[overrides]]`, for every lint code:

```toml
[[overrides]]
name = "Severe rules are tested before production"
when = { alert_severity = ["High", "Critical"], status = ["PRODUCTION"] }
codes = { rule_tests_missing = "error", rule_tests_one_sided = "error" }

[[overrides]]
name = "Rules that count, join or order events are tested"
when = { uses = ["threshold", "join", "sequence"] }
codes = { rule_tests_missing = "error" }
```

- `name` is optional and says why the entry exists. `codes` gives a level to a code.
- The keys of `when` are `kind`, `alert_severity`, `status`, `platform`, `uses`, `objective_priority` and
  `path`. All that are set MUST hold; one value of a list is enough. An entry with a key that the object
  does not have, such as `alert_severity` for a threat, does not match.
- A finding on a platform block is matched against that block alone.
- Entries apply top to bottom, and the last match decides.

### 8. CI

- `opentide setup ci` adds `opentide test --changed` after `validate` and before the backtest. `--no-test`
  leaves it out. A pull request from a fork gets the offline tests.
- `--test-live <platform>`, repeatable, adds a live step for that platform, and `--no-test-live` removes
  it. The wizard offers the platforms that have a live test, already ticked. A script MUST name them, so
  that no pipeline starts to query a tenant unasked.
- The live step uses the credentials of the live query check. Elastic needs a role for
  `opentide-test-*`, which setup prints.
- A pull request MUST NOT choose the tenant: the live step reads its configuration from the default
  branch.
- A changed macro, watchlist or exclusion also runs the tests of the rules that use it.

### 9. The evaluator, and what is proved

The offline test runs on the MIR evaluator
([opentide#4516](https://github.com/opentidehq/opentide/issues/4516)), in a crate that is proved in Verus
from its first version. To be proved:

1. The evaluator gives the answer the MIR defines, ends, and does not panic.
2. A live query is sent only when every source it reads was replaced.
3. `pass` is reported only when the platform was asked and gave the expected answer.
4. Values written into a query come back unchanged and cannot become part of it.
5. The start times the clock check tries are enough.

A trial proved a threshold over a sliding window for 1, and all of 2 and 3; Verus refused four versions
with a planted mistake. Items 4 and 5 are open. A proof says nothing about whether the vendor's engine
means what the MIR says. That is measured, by running the vendor's engine or a tenant of our own in
opentide's development, once for each language feature. Seven rules lowered by hand gave the same alerts as
Kusto, Elasticsearch and Splunk on 2,100 of 2,100 random logs, after one correction: EQL reads a condition
on a missing field as false.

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
- On Elastic a test writes to the cluster, and a recorded log can hold personal data. Recorded logs have to
  be reduced and anonymised, and reviewed, before they are committed.

## Alternatives

- **Ingest test logs as normal events.** Real rules would read them. Graylog's trial showed it.
- **Run vendor engines in the user's CI.** Too heavy, and possible for only a few platforms. Rejected; they
  stay in opentide's own development.
- **Offline only.** Simpler, but nobody learns whether the platform agrees where it could be asked.
- **Live only.** Leaves eight platforms and every fork without tests.
- **Tests in files of their own.** Keeps rules short, but a query and its tests then drift apart.
- **A `rule::1.2`.** Tests would arrive sooner, and every user would migrate twice.
- **Fail a rule without tests.** Existing workspaces would break on upgrade. A team can choose it.

## Unresolved questions

1. **`entities`.** The objective 2.0 work ([#312](https://github.com/opentidehq/specifications/issues/312))
   may map each block's columns to entities. A test could then name the host or account an alert must carry
   in the same way on every platform. Position: add it with that RFC, not before.
2. **Late logs.** If `visibility.toml` learns how late a dataset can arrive, the clock check can cover it.
   Position: the same.
3. **CrowdStrike.** Whether `createEvents()` can set a tag field such as `#event_simpleName`.
4. **YARA.** A test for `bitdefender` or a HarfangLab YARA rule needs the bytes of a file, not a log. The
   field for it is not designed here, and depends on whether YARA-X is small enough to include.
5. **Sentinel parsers.** A stored function read the replaced table on the emulator. A tenant has to
   confirm it.
6. **Names.** `advisory`, and the keys of `when`.

## References

- Issue: [specifications#324](https://github.com/opentidehq/specifications/issues/324); the MIR epic [opentide#4526](https://github.com/opentidehq/opentide/issues/4526)
- Microsoft: [datatable](https://learn.microsoft.com/en-us/kusto/query/datatable-operator), [restrict](https://learn.microsoft.com/en-us/kusto/query/restrict-statement)
- Splunk: [makeresults](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.3/search-commands/makeresults)
- CrowdStrike: [createEvents](https://library.humio.com/crowdstrike-query-language/functions-createevents.html), [correlate](https://library.humio.com/crowdstrike-query-language/functions-correlate.html)
- Datadog: [test a rule](https://docs.datadoghq.com/api/latest/security-monitoring/test-a-rule.md)
- Google: [event simulation](https://docs.cloud.google.com/chronicle/docs/secops/event-simulation), [legacyRunTestRule](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.legacy/legacyRunTestRule)
- SentinelOne: [its public detection skills](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills)
- Panther: [tests with sample logs](https://docs.panther.com/detections/testing)
