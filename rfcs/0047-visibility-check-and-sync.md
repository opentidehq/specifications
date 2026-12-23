# RFC 0047: Visibility check and dataset sync

- **RFC:** 0047
- **Title:** Visibility check and dataset sync: find the rules that went blind because a log stopped or changed, and keep the workspace in step with the tenant
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-24
- **Spec:** on acceptance: `specs/visibility-check.md` (new), and the files of [section 9](#9-affected-files-on-acceptance)
- **Issue:** [specifications#329](https://github.com/opentidehq/specifications/issues/329)
- **Depends on:** the next revision of the visibility configuration, which has no RFC yet ([section 1](#1-what-this-rfc-takes-from-the-next-visibility-revision)). This RFC cannot be accepted before it.
- **Builds on:** [RFC 0013](0013-visibility-logsource-is-a-dataset.md) (a log source is a dataset), [RFC 0045](0045-detection-mir.md) (the detection MIR)
- **Related:** [RFC 0024](0024-drift-detection.md) (drift), [RFC 0028](0028-sysdig-live-tenant-corrections.md) and [RFC 0033](0033-splunk-search-macros.md) (tenant snapshots)

## Summary

`opentide visibility` compares what rules and approaches read with what a tenant receives. It reports a
log that is silent, a column that is gone, empty or of another type, and data that arrives late, and it
names the rules that are blind because of it. It only reads.

`opentide sync` also writes what the tenant holds to `datasets.json`: columns, kinds of records, their
usual pause and the usual delay. A scheduled CI job runs both. Each team chooses whether that job commits
`datasets.json` or opens a pull request. Files that people write change only through a pull request.

## Motivation

A rule whose log stopped returns zero rows, which looks the same as a night without attacks. We changed
an invented Windows log in nine ways on Elasticsearch 9.2. In four of the nine, a rule that depends on the
log returned zero rows without an error: the log stopped, one event id stopped, a field was empty, and a
field had a new name. Asking whether the log still arrives noticed one of the nine. The check proposed
here noticed all nine. We wrote both the faults and the check, so this shows that it can work, not how
often it will be right.

A platform's own monitoring can say that a table is silent. It cannot say which detections went blind,
because it does not know what they read. opentide does.

[Drift](../specs/drift.md) does not cover this. It compares what opentide deployed, and there the
repository is right. Here the platform is.

## Detailed design

### 1. What this RFC takes from the next visibility revision

The revision is being designed. This RFC uses these parts of it and adds no key to the files people write:

| Part | Meaning |
|------|---------|
| dataset | A table, sourcetype or index pattern, declared for a platform |
| `records` | Which logs and kinds of records the dataset holds: `true`, `false`, or a list of assets |
| `kind` | The column, or two, whose value tells the kinds of records apart, such as `EventID` |
| `delay` | How late the data may be |

If the revision changes one of them, this RFC changes with it.

### 2. What is checked

- The check MUST cover only what an enabled rule or an approach reads: datasets, kinds of records, and
  columns.
- The reads of a rule MUST come from its lowered query. Where a language does not lower yet, the check
  uses the datasets the query names and reports the rule's kinds and columns as `not_checked`.
- A dataset, kind or column that `records` sets to `false` MUST NOT be a finding here. The rule that reads
  it is reported by `opentide validate`, which needs no tenant.
- The check MUST send only read requests, with the credentials `opentide query` uses.

Knowing the kinds and columns a query reads is new work in every language. opentide knows only the
datasets today.

### 3. Results

| Result | Meaning |
|--------|---------|
| `silent` | A dataset, a kind of record, or at least a quarter of the machines behind a dataset stopped arriving |
| `empty` | A column is gone, or was filled and is now almost always empty. A renamed column shows up as this |
| `type_changed` | A column has a type of another family |
| `late` | Data arrives later than `delay` allows, or, without `delay`, much later than usual |
| `new` | A dataset nobody declared, or a kind set to `false` that now arrives |
| `cannot_say` | The kind is too rare to judge |
| `not_checked` | The platform, the tenant or the language gave no answer, with the reason |
| `healthy` | Everything that was checked is as expected |

- `silent`, `empty`, `type_changed` and `late` are **findings**. Each MUST name every rule and approach
  that reads the thing, the most severe rule first.
- `new` MUST NOT fail a run.
- `cannot_say` and `not_checked` MUST NOT be reported or counted as `healthy`. `cannot_say` MUST add
  whether the rest of the dataset still arrives.
- When a whole dataset is silent, its kinds, columns and machines MUST NOT be reported one by one.
- Types MUST be compared by family. Elasticsearch, for example, reports a `wildcard` field as `keyword`.

### 4. When silence counts

The **usual pause** of a kind is its longest pause in the 30 days before its last record.

- A kind is `silent` when its current pause is longer than twice the usual pause, and longer than two hours.
- A kind is `cannot_say` when those 30 days hold fewer than 10 records, when its history is shorter than
  7 days, or when twice the usual pause is more than 14 days.
- While a finding is open, the usual pause and usual delay of what it concerns MUST NOT be learned again.
  Otherwise silence would become normal.

We replayed nightly checks over five public log archives of 28 to 1,004 days (Loghub: Linux, SSH, Apache
and two computing clusters), with a minimum of one hour in place of two. A false finding is a silence that
ended on its own.

| A kind is silent when | False findings per 100 kinds a month | Cannot say | Median days to notice |
|-----------------------|-----:|-----:|-----:|
| nothing came for 24 hours | 170 | 0% | 1.2 |
| the pause is longer than the usual one | 18.6 | 70% | 5.4 |
| it is twice as long | 6.2 | 79% | 7.0 |
| it is three times as long | 3.9 | 87% | 6.6 |

Four kinds in five are too rare to judge. For those, a real or simulated event is the only proof. No
security platform's logs were in the archives, and some false findings may have been real outages.

The other limits start as follows. They come from the one live test and need tuning on real tenants:

| Result | Limit |
|--------|-------|
| `empty` | The column was filled in at least 20% of the kind's records, and now in less than a quarter of that share, over at least 20 records of the last day |
| `late` | The 95th percentile of the delay is above `delay`, or, without `delay`, above 10 minutes and twice the usual delay |

### 5. The snapshot, `datasets.json`

`opentide sync <platform>` writes `.opentide/catalogs/<platform>/<tenant>/datasets.json` for each tenant:

```json
{
  "SecurityEvent": {
    "delay": "PT5M",
    "kinds": {
      "1102": {},
      "4624": { "quiet": "PT1H" },
      "4769": { "quiet": "PT2H" }
    }
  },
  "OnePasswordEventLogs_CL": {
    "columns": { "action": "string", "object_type": "string" },
    "delay": "PT5M",
    "kinds": { "vault export": { "quiet": "P3D" } }
  }
}
```

| Key | Content |
|-----|---------|
| `columns` | Column to type. For a dataset opentide ships, only the columns that differ |
| `kinds` | The values of the `kind` column. `quiet` is the usual pause; a kind that is too rare to judge has none |
| `delay` | The usual delay |

- `quiet` MUST be rounded up to one of `PT1H`, `PT2H`, `PT6H`, `PT12H`, `P1D`, `P2D`, `P3D`, `P7D`, and
  `delay` to one of `PT1M`, `PT5M`, `PT10M`, `PT15M`, `PT30M`, `PT1H`, `PT2H`, `PT6H`, `PT12H`, `P1D`, so
  that the file changes rarely. The check applies the limits of section 4 to the rounded value.
- The file MUST NOT hold volumes, times of last records, machine names or any other value from a log. Those
  that help belong in the report.
- A `kind` column with more than 1,000 values does not tell kinds apart, and may hold personal data.
  `sync` MUST then write no `kinds` for the dataset, and say so.
- The rules of existing snapshots apply: the same tenant gives the same bytes, a failed read changes
  nothing, `meta.json` says when it last changed, and `--check` writes nothing.
- The file is meant to be committed. `validate`, `lint`, the language server and unit tests MAY read it
  offline. A finding that rests on it MUST name it as the source, and a check that needs it and does not
  find it MUST say that it was skipped.

`opentide visibility` MUST work without a committed snapshot, and on kinds the snapshot does not hold yet:
it then learns the usual pause and delay from the tenant in the same run, leaving out the last day. A team
that merges the snapshot late therefore loses no findings.

### 6. What sync changes

| The tenant | Change | Where |
|------------|--------|-------|
| has a new column or kind, or another usual pause or delay | add it | `datasets.json` |
| lost something that no rule or approach reads | remove it | `datasets.json` |
| lost something that a rule or approach reads | none; it is a finding | — |
| has a new dataset, or a kind set to `false` that now arrives | propose it | the visibility files |

- `sync` MUST NOT remove or change the type of anything that a rule or approach reads and the tenant no
  longer holds in that form. It MUST print what it kept, and why. If it removed a broken column, the
  repository would look right again while the rule stayed blind.
- A finding closes when the platform recovers, or when a person changes the rule or the visibility files.
  To accept a loss, a person sets the kind to `false`.
- `sync` writes only the snapshot. `opentide visibility --propose` writes the last row's changes to the
  visibility files in the working tree. It MUST leave every other line as it is, and write nothing unless
  `opentide validate` passes on the result.

### 7. The CI job

`opentide setup ci --visibility` adds a scheduled job, `visibility`. It follows the
[drift job](../specs/workspace.md#drift-job): it runs on a schedule or by hand, on the default branch only,
with the production environment's credentials, and keeps one issue, here labelled `opentide-visibility`.
The issue closes itself when no finding is left and every tenant answered.

| Option | Default | Effect |
|--------|---------|--------|
| `--visibility-sync pull-request` | yes | The job opens or updates one pull request with the changed `datasets.json` files |
| `--visibility-sync commit` | | The job commits them to the default branch |
| `--visibility-sync off` | | The job only reports |
| `--visibility-platform` | every enabled platform | Limits the reads and the credentials, repeatable |
| `--visibility-schedule` | `47 3 * * *` UTC | The cron |
| `--visibility-issue`, `--no-visibility-issue` | on | Whether the job keeps an issue |

**How facts reach the default branch is the team's choice.** The setup wizard MUST ask it, and the
generated file's header records it like every other option. Pull requests are the default because they work
on a protected branch and nothing lands unseen.

With `pull-request`:

- The job MUST use one branch, `opentide/visibility-sync`, and one pull request, labelled
  `opentide-visibility-sync`. It updates them on each run, and closes the pull request when nothing is left
  to change.
- It MUST NOT overwrite a commit that somebody else pushed to that branch. It leaves the branch and says so.
- When a person closed the pull request without merging it, the job MUST NOT open it again with the same
  content.

With `commit`:

- The commit MUST contain only `datasets.json` and `meta.json` files under `.opentide/catalogs/`, and MUST
  NOT start a pipeline or a deploy.
- It uses the credentials and the retry of the
  [production write-back](../specs/workspace.md#production-deployment-state). Where the branch refuses the
  push, the job MUST fail with `visibility_sync_refused`, and the message names `--visibility-sync
  pull-request`. It MUST NOT switch to a pull request by itself.

In every mode:

- The job MUST NOT commit a change to the visibility files. It proposes them in a pull request: the one
  above with `pull-request`, one that holds only them with `commit`, and none with `off`.
- A finding MUST NOT stop the sync of what it does not concern.
- Kinds and column names come from logs, and an attacker may have chosen them. The issue, the pull request
  and the summary MUST print them as escaped code, and the job MUST NOT pass them to a shell.

### 8. The command, and what each platform can answer

```bash
opentide visibility
opentide visibility --platform sentinel --tenant production
opentide visibility --rule <uuid>
opentide visibility --format markdown --output opentide-reports/visibility.md
```

| Exit | Code | When |
|-----:|------|------|
| `0` | | No finding, and every tenant in scope answered |
| `1` | `visibility_found` | At least one finding |
| `1` | `visibility_incomplete` | No finding, but a tenant or dataset could not be read |
| `2` | `usage_*` and configuration codes | The run could not start |

A platform without an event search is `not_checked` and does not change the exit code. `cannot_say` does not
either. `--rule` limits the check to what one rule reads. The MCP server offers the same check.

| Platform | Checked | Arrival time |
|----------|---------|--------------|
| `elastic` | all results; tried on a live server | `event.ingested`, if the pipeline sets it |
| `sentinel`, `microsoft_defender` | all | `ingestion_time()` |
| `splunk` | all; columns from a sample | `_indextime` |
| `crowdstrike` | all | `@ingesttimestamp` |
| `google_secops` | all | `ingested_timestamp` |
| `sentinel_one` | all; columns from a sample | `sca:ingestTime` |
| `exabeam` | all | `ingest_time` |
| `carbon_black_cloud` | all | `backend_timestamp` |
| `datadog`, `graylog`, `harfanglab` | all except `late` | no documented field found |
| `sysdig`, `bitdefender` | `not_checked` | no event search |

Only Elastic was tried. The rest comes from the vendors' documentation and opentide's catalogues. A
platform's row becomes normative in its platform spec, after a test against the platform or, where no
tenant is available, its public documentation, and the spec says which.

- Where arrival time is not available, `late` MUST be `not_checked`, never `healthy`.
- A usual run SHOULD read one day of data, and learn from 30 days at most once a week.
- A dataset whose searches are billed one by one, such as Sentinel's Basic and Auxiliary tables, MUST be
  `not_checked` unless the user names it.
- The code that reads arrival times SHOULD also return the arrival time of a single record, so that other
  commands can tell a missed event from a late one.

### 9. Affected files on acceptance

- `specs/visibility-check.md`: sections 2 to 8 as normative text, with the JSON report and every code.
- `specs/workspace.md`: the job, and `datasets.json` in the `.opentide/` layout.
- `specs/configuration.md`: the options of section 7.
- `specs/visibility.md`, or the spec that replaces it: a link, and the order of the sources of columns.
- `specs/platforms/`: a "Visibility check" section in each platform spec.
- `fixtures/`: snapshots, valid and invalid, and a tenant answer for each result and platform.
- No object schema and no vocabulary changes.

The proposed order is Sentinel, Defender and Elastic, then the others one by one.

## Drawbacks

- Each platform needs its own queries, and each language must report the kinds and columns it reads.
- Most kinds of records are too rare to judge.
- A kind that comes rarely, but often enough to judge, can be silent for days before it is reported.
- The first long holiday can look like a fault in logs that people cause.
- With `pull-request`, `datasets.json` is out of date until somebody merges. With `commit`, a bot can push
  to the default branch.

## Alternatives

- **One fixed behaviour for the sync.** Committing directly keeps the file current and needs no work, but
  some teams allow no bot on their default branch. The team decides.
- **Extend `opentide drift`.** There the repository is right, here the platform is. One command with two
  meanings of "wrong" would confuse both.
- **`opentide health`.** Too close to `opentide doctor`, which checks opentide's own setup.
- **Alerts on volume.** A busy day is not a fault, and platforms chart volume already.
- **A limit that people write for each log.** They would have to know how often each event comes.
- **Check every table and column.** Most are read by no rule, and the findings that matter would be lost.
- **A list of muted findings.** Setting the kind to `false` says the same thing to the rules and the editor.

## Unresolved questions

1. **Limits.** The numbers of section 4 have not met a security platform's logs. Position: keep them out of
   the configuration until real tenants show that one set does not fit all.
2. **Holidays.** Position: accept the false finding. 30 days of history cannot contain a yearly holiday.
3. **Machines.** Whether a quarter is the right share, and which column names the machine on a dataset that
   people declared. Position: a quarter, and the column whose `entity` is a host, if the next visibility
   revision has it.
4. **Simulated attacks.** A trace that was seen could settle a `cannot_say` for that machine and date.
   Position: leave it to the RFC for simulation.
5. **Several production tenants.** Whether a dataset missing in one of them is a finding. Position: yes,
   for the tenants the dataset names.

## References

- Issue: [specifications#329](https://github.com/opentidehq/specifications/issues/329)
- [`opentide sync`](https://github.com/opentidehq/opentide/blob/development/docs/cli/sync.md) and [`opentide drift`](https://github.com/opentidehq/opentide/blob/development/docs/cli/drift.md)
- [Loghub archives](https://zenodo.org/records/8196385)
- Microsoft: [data connector health](https://learn.microsoft.com/en-us/azure/sentinel/monitor-data-connector-health), [ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay), [table plans](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-platform-logs)
- CrowdStrike: [`@ingesttimestamp`](https://library.humio.com/logscale-gdi/ingesttimestamp-field.html); Google: [timestamps](https://docs.cloud.google.com/chronicle/docs/detection/timestamp-definitions)
