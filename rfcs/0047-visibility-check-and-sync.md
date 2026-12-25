# RFC 0047: Visibility check and dataset sync

- **RFC:** 0047
- **Title:** Visibility check and dataset sync: find the rules that went blind because a log stopped or changed, and keep the workspace in step with the tenant
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Extends:** question 1, adds `specs/visibility-check.md`
- **Spec:** on acceptance: `specs/visibility-check.md` (new), and the files of [section 11](#11-affected-files-on-acceptance)
- **Issue:** [specifications#329](https://github.com/opentidehq/specifications/issues/329)
- **Updated:** 2026-12-25
- **Depends on:** the drafts [RFC 0051](0051-visibility-2.0.md) (kinds of records, `delay`, the machine column), [RFC 0050](0050-objective-model-2.0.md) (approaches) and [RFC 0052](0052-threat-simulation.md) (test machines); see [section 1](#1-what-this-rfc-takes-from-rfc-0051). This RFC cannot be accepted before RFC 0051.
- **Builds on:** [RFC 0013](0013-visibility-logsource-is-a-dataset.md) (a log source is a dataset), [RFC 0045](0045-detection-mir.md) (the detection MIR)
- **Related:** [RFC 0024](0024-drift-detection.md) (drift), [RFC 0028](0028-sysdig-live-tenant-corrections.md) and [RFC 0033](0033-splunk-search-macros.md) (tenant snapshots), [RFC 0048](0048-linting.md) (linting); and the drafts [RFC 0046](0046-rule-unit-tests.md) (rule unit tests) and [RFC 0052](0052-threat-simulation.md) (threat simulation)

## Summary

`opentide visibility` compares what rules and approaches read with what a tenant receives. It reports a
log that is silent, a column that is gone, empty or of another type, and data that arrives late, and it
names the rules that are blind because of it. It only reads.

`opentide sync` also writes what the tenant holds to `datasets.json`: columns, kinds of records, their
usual pause, delay and share of filled columns. A scheduled CI job runs both. Each team chooses whether that job commits
`datasets.json` or opens a pull request. Files that people write change only through a pull request.

The decisions behind this have to be proved in Verus: when a silence counts, what a sync may drop, what a job may
commit, and what decides a rule's alerts.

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

### 1. What this RFC takes from RFC 0051

RFC 0051 revises the visibility configuration. This RFC uses these parts of it and adds
no key to the files people write. It also uses its four answers, and its functions `locate` (which dataset, kind
and column hold a record) and `settle` (what they add up to for an approach):

| Part | Meaning |
|------|---------|
| dataset | A table, sourcetype or index pattern, declared for a platform |
| `records` | Which logs and kinds of records the dataset holds: `true`, `false`, or a list of assets |
| `kind` | The column, or two, whose value tells the kinds of records apart, such as `EventID` |
| `delay` | How late the data may be |

If RFC 0051 changes one of them, this RFC changes with it. The visibility configuration of today has no kinds of
records, no `delay` and no machine column, so without RFC 0051 the check could not notice that one event id stopped.
Approaches wait for RFC 0050, and test machines for RFC 0052. Until each is accepted, what needs it is `not_checked`.

### 2. What is checked

- The check MUST cover only what an enabled rule or an approach reads: datasets, kinds of records, and
  columns. `new` ([section 3](#3-results)) is the one exception.
- A rule counts on a tenant when its status deploys it to that tenant. A dataset that names its `tenants` is
  checked on those alone.
- A rule **reads** what decides its alerts: the datasets, kinds and columns that change whether, when or on how
  many rows it alerts. A column that the rule only shows is not one of them. A query without a projection shows
  every column, and would otherwise look blind whenever any column is lost.
- A lost column that rules only show is not a finding by itself. Where it is a finding because another rule reads
  it, the finding lists the rules that show it apart from the blind ones.
- Some rules depend on the whole row: a search that names no field, and for now every sequence, session or
  other step for which [`specs/mir.md`](../specs/mir.md) asks for the whole row. Such a rule MUST NOT make every
  column of the dataset count as read, because any lost column would then be a finding. Its datasets and kinds are
  checked, and its columns are `not_checked` with the reason `whole_row`. When a column is a finding because of
  another rule, the whole-row rule is listed too, with `"whole_row": true`: it may be blind.
- The reads of a rule MUST come from its lowered query. Where a language does not lower yet, the check
  uses the datasets the query names and reports the rule's kinds and columns as `not_checked`.
- An approach names records. RFC 0051's `locate` finds the datasets that hold them. An approach reads every
  dataset of the tenant whose answer for one of its records is `yes`.
- RFC 0051 answers for one asset at a time. A dataset, kind or column whose answer is `no` for at least one
  asset, and `yes` or `cannot_say` for none, MUST NOT be a finding here. `opentide validate` reports the rule that
  reads it, and needs no tenant for that. `not_declared` and `cannot_say` are checked.
- The check MUST send only read requests, with the credentials `opentide query` uses.

**Test machines do not count.** Attacks run there on purpose (RFC 0052), so their logs say nothing about
the real ones:

- A record that names a machine of `simulation.toml` MUST NOT count for a pause, a delay, a share, a
  silence or a usual day. Where a dataset has no column to filter them by, a silence is still a finding. Only a `healthy`
  pause becomes `not_checked`, with the reason `test_machines_mixed_in`, and only for a dataset in which a
  simulation has seen a trace.
- A dataset, index or table whose name starts with `opentide-test-` MUST NOT be read, reported or synced.

Knowing the kinds and columns a query reads is new work in every language. opentide knows only the
datasets today.

### 3. Results

| Result | Meaning |
|--------|---------|
| `silent` | A dataset or a kind of record stopped arriving, or a quarter of a dataset's machines did. A dataset that the platform says does not exist is `silent` too, with the exception below |
| `empty` | A column is gone, or was filled and is now almost always empty. A renamed column shows up as this |
| `type_changed` | A column has a type of another family |
| `late` | Data arrives later than `delay` allows, or, without a written `delay`, much later than usual |
| `less` | A note: far fewer records than on the same weekday, or a column filled much less than usual |
| `new` | A dataset nobody declared, or a kind set to `false` that now arrives |
| `cannot_say` | There are too few records, machines or days of history to judge |
| `not_checked` | The platform, the tenant or the language gave no answer, with the reason |
| `healthy` | Everything that was checked is as expected. It says nothing about the values in a column |

- `silent`, `empty`, `type_changed` and `late` are **findings**. Each MUST name every rule that reads the
  thing, the most severe first. It says whether that is all the rule reads. If so, the rule is **blind**. If not, as
  for a rule that looks for 4624 or 4769 when only 4769 is silent, it is **partly blind**, and the report says so.
  A finding MUST also name each approach that is blind: with the thing answered `no`, RFC 0051's `settle` gives `no`
  for it. An approach that another dataset still serves is not blind.
- Many queries name several datasets of which a company has only some. A dataset that does not exist, and that the
  snapshot never held, is a finding only when every dataset the rule reads at that place is missing. Otherwise it is
  `cannot_say`.
- `new` MUST NOT fail a run. It needs only the platform's list of datasets, and names those with a record in
  the last day that no visibility file declares and opentide does not ship. A kind is `new` only when its own
  entry is `false`, not when an entry for the whole log or a set says so. `--rule` gives no `new`.
- `less` MUST NOT fail a run, open an issue or make a rule blind. It says how many records came and how many are
  usual, and names the rules that read the thing.
- Where a record's own time is used, a record dated after the run's real time MUST NOT be read. One machine with its
  clock in 2036 would otherwise keep a dead log healthy for years.
- `cannot_say` and `not_checked` MUST NOT be reported or counted as `healthy`. `cannot_say` MUST add
  whether the rest of the dataset still arrives, and the last date on which a simulated attack was seen in
  it, with the machine (RFC 0052). That date proves the log for that machine and day. It MUST NOT turn
  `cannot_say` into `healthy`.
- When a whole dataset is silent, the report MUST NOT list its kinds, columns and machines one by one, and
  when a kind is silent, not its columns.
- Types MUST be compared by family. Elasticsearch, for example, reports a `wildcard` field as `keyword`.

### 4. When silence counts

Times are times of arrival where [section 8](#8-the-command-and-what-each-platform-can-answer) lists one.
Elsewhere they are the records' own times, and the check counts from `now` minus the written `delay`, or minus
one day where none is written. Otherwise a log that is always a few hours late would look silent every night.
"The last day" is the 24 hours before that point.

The **usual pause** of a kind is its longest pause in the 30 days before its last record, or in as many of them as
the platform still holds. One pause is left
out: when the snapshot already holds a usual pause, and exactly one pause of the 30 days is longer than the
limit it gives, that pause was a fault. A second one counts, because the log has become rarer.

- A kind is `silent` when its current pause is longer than its **limit**: twice the usual pause, and at least two
  hours.
- A usual pause cannot be learned from fewer than 10 records, from less than 7 days between the first and the last, or
  when twice the pause is more than 14 days. A kind is `cannot_say` when neither the snapshot nor this run gives it
  a usual pause. So is a pause longer than the platform keeps its records, when the limit is longer still.
- A platform that keeps its records for 7 days gives no usual pause, and everything about silence is then `cannot_say`.
- The same rules hold for a dataset as a whole.
- A usual delay or share that the snapshot holds is learned again only when its own check is `healthy`, on the newest
  of the last 7 days that has enough records to be judged. A finding, a note, `cannot_say` or no check keeps the
  value. Otherwise a fault would become normal on a Monday, when the last day is a Sunday with few records.
- The usual pause is learned while a kind is silent too. It ends at the last record, so the present silence is
  never part of it, and a log that became rarer finds its new rhythm. A usual pause MUST NOT be removed while the
  kind is silent by the committed value or by the one the run starts from, and it can then only grow. Otherwise a silence
  that lasts long enough would end as `cannot_say`.

We replayed nightly checks over five public log archives of 28 to 1,004 days (Loghub: Linux, SSH, Apache
and two computing clusters). A false finding is a silence that ended on its own. The first replay compared
simpler rules, which learned each night and used a minimum of one hour:

| A kind is silent when | False findings per 100 kinds a month | Cannot say | Median days to notice |
|-----------------------|-----:|-----:|-----:|
| nothing came for 24 hours | 170 | 0% | 1.2 |
| the pause is longer than the usual one | 18.6 | 70% | 5.4 |
| it is twice as long | 6.2 | 79% | 7.0 |
| it is three times as long | 3.9 | 87% | 6.6 |

The second replayed the rule as written here, with the rounded values of section 5 and learning once a week:

| The usual pause | False findings per 100 kinds a month | Cannot say | Median days to notice |
|-----------------|-----:|-----:|-----:|
| takes in every past pause | 3.5 | 81% | 11.9 |
| leaves out the one past fault, as above | 4.4 | 81% | 7.1 |

Where the platform keeps only 30 days, the last line becomes 5.8, 79% and 6.9.

Four kinds in five are too rare to judge. For those, a real or simulated event is the only proof. No
security platform's logs were in the archives, and some false findings may have been real outages.

The other limits start as follows. They come from the one live test and from judgement, and need tuning on
real tenants:

| Result | Limit |
|--------|-------|
| `silent`, machines | A quarter or more of the machines are missing: 3/4 or fewer of the **usual day's** number sent something in the last day. The usual day has at least 8 |
| `empty` | A column with a usual share now holds a value in less than a quarter of that share, over at least 40 records of the kind in the last day. Or the platform returns a schema, and the column is no longer in it |
| `late` | The 95th percentile of the delay in the last day is above the written `delay`. Without one, it is above 10 minutes and above twice the usual delay |
| `less`, records | Fewer than a tenth of the usual day's records came in the last day. The usual day has at least 50 |
| `less`, a column | Its usual share is 60 or more, and it now holds a value in less than half of that share, over at least 40 records |

- The **usual day** compares the last day with the same 24 hours 7, 14, 21 and 28 days before, and takes the second
  lowest of the four. One bad week or holiday is left out, and weekends are compared with weekends. A platform
  that holds only three of them is judged on those. With fewer it is `cannot_say`, as with 14 days of retention.
- A column **holds a value** when it is neither null nor an empty string.
- The **usual delay** is the 95th percentile over 30 days, without the last day. The **usual share** of a
  column is how many of a kind's records had it filled, over the same days, but never above
  its share on the day that the check above judged. A share that was accepted as lower therefore stays lower.
- Fewer than 40 records in the last day, for a share as for a delay, no usual share, no usual delay when the delay is above 10
  minutes, or fewer than 8 machines on a usual day are `cannot_say`. So is the check
  `volume` when a usual day has fewer than 50 records. The Markdown report does not list those.
- Names of machines MUST NOT be stored, and need not be: the check counts them. Machines that are replaced by as
  many others are therefore no finding. Machines that are gone for good stay one for about two weeks.
- `less` is a note because it is often wrong. On four of the archives it spoke once in 12 nights for each kind it
  could judge. It is still the only thing that shows a log that has almost dried up, and it shows a stopped
  office-hours log days before `silent` does.
- A dataset without a column known to name the machine (an `entity` of kind `Host`) has no result for
  machines. The report says so once, as `not_checked` with `no_machine_column`.

### 5. The snapshot, `datasets.json`

`opentide sync <platform> --datasets` writes `.opentide/catalogs/<platform>/<tenant>/datasets.json` for each
tenant:

```json
{
  "OnePasswordEventLogs_CL": {
    "columns": { "action": "string", "object_type": "string" },
    "delay": "PT5M",
    "kinds": { "vault export": { "quiet": "P3D" } },
    "quiet": "PT6H"
  },
  "SecurityEvent": {
    "delay": "PT5M",
    "kinds": {
      "1102": {},
      "4624": { "filled": { "TargetUserName": 100 }, "quiet": "PT1H" },
      "4769": { "quiet": "PT2H" }
    },
    "quiet": "PT1H"
  }
}
```

| Key | Content |
|-----|---------|
| `columns` | Column to type. For a dataset opentide ships, only the columns that differ |
| `delay` | The usual delay. A usual delay above `P1D` is not written |
| `quiet` | The usual pause of the dataset as a whole. Written whenever it can be judged |
| `kinds` | The values of the `kind` column that a rule or approach names and that came in the last 30 days |
| `kinds.<kind>.quiet` | The usual pause of the kind. A kind that is too rare to judge has none |
| `kinds.<kind>.filled` | The usual share of records with the column filled, in percent, only for columns that a rule reads. Under 20 it is left out. For a rule that reads the column without a condition on the kind, `filled` stands beside `columns` |

- `quiet` MUST be rounded up to one of `PT1H`, `PT2H`, `PT6H`, `PT12H`, `P1D`, `P2D`, `P3D`, `P7D`, and
  `delay` to one of `PT1M`, `PT5M`, `PT10M`, `PT15M`, `PT30M`, `PT1H`, `PT2H`, `PT6H`, `PT12H`, `P1D`.
  `filled` MUST be rounded down to 20, 40, 60, 80 or 100. The file then changes rarely. The check applies the
  limits of section 4 to the rounded values.
- The key of a dataset is the `name` of its entry in the visibility files, else of the entry opentide
  ships, else the name the rule's query uses. A name with `*` stands for everything it matches, and what a rule
  reads belongs to every entry whose name matches it.
- The file MUST NOT hold volumes, times of last records, machine names or any other value from a log. Those
  that help belong in the report.
- Names that differ only in a date, such as `app-2026.12.25`, are one dataset, written with `*` for the date.
- Two `kind` columns give one name, their values joined by a space. A value that contains `::` cannot be
  named (RFC 0051): `sync` MUST leave it out and say so.
- `kinds` holds only names that stand in the workspace already. A log can hold any text, chosen by an attacker or
  about a person, and none of it may reach the repository this way. A rule that reads every kind adds none.
- The file is UTF-8 JSON with sorted keys, two spaces of indentation, every object expanded and one newline at the end. The
  example above is shortened.
- The same tenant, rules, starting file and day give the same bytes, a failed read changes nothing, and `--check`
  writes nothing.

**The file stands alone.** For Sysdig and Splunk, `meta.json` marks a complete snapshot of another kind in
the same folder. Writing `datasets.json` MUST NOT create or change `meta.json` or any other file there, and a
folder that holds only `datasets.json` is not a Sysdig or Splunk snapshot. `sync sysdig` and `sync splunk`
without `--datasets` stay as they are, and MUST keep a `datasets.json` when they replace the folder.

**It never blocks a pull request.** The file is meant to be committed. `validate`, `lint`, the language
server and unit tests MAY read it offline. A finding that rests on it MUST name it as the source, and a
check that needs it and does not find it MUST say that it was skipped. The file changes at night, and a
changed tenant must not block somebody's pull request, the job's own included. So a finding whose only source
for a dataset, kind, column or type is `datasets.json` MUST have RFC 0048's level `advisory`, or `info`,
whatever level its code has otherwise:

| Code | From |
|------|------|
| `rule_test_column_unknown`, `rule_test_value_type` | RFC 0046 |
| `kql_unknown_column`, `kql_type_mismatch`, `ecs_unknown_field`, `ecs_type_mismatch`, `cql_unknown_field`, `cbc_unknown_field`, `exabeam_unknown_field`, `graylog_unknown_field` | The platform and language specs |
| `visibility_schema_differs` | RFC 0051, section 5: the snapshot and the standard disagree on a type |
| `rule_record_unseen` (`info`) | RFC 0051 |

A later code for an unknown column, a type or a kind follows the same rule. The usual delay of the snapshot
MUST NOT feed RFC 0048's `schedule_gap`, which reads only a written `delay`.

**What a run remembers.** The committed snapshot, and the open pull request of the job. Earlier reports are never
read back.

- `sync` starts from the file on the branch of the job's open pull request ([section 7](#7-the-ci-job)), else
  from the committed one. `opentide sync --from <ref>` names it. Without this, a value learned on Monday would be
  gone on Tuesday, when nothing is learned, unless somebody had merged it the same day.
- `opentide visibility` always compares with the committed snapshot.
- A finding is **open** when this run's check of the tenant against the committed snapshot gives it. `sync`
  MUST make that check itself, from the answers it writes from.
- Columns and new kinds are read at each sync, and a night that learns nothing keeps the learned values as they
  are. `quiet`, `delay`, `filled` and removals need 30 days of
  data. They are worked out when the snapshot has no entry for the dataset, and otherwise only on a Monday (UTC) or
  with `opentide sync --learn`. After a failed Monday run, `--learn` saves waiting a week. A kind is lost when those 30 days hold no record of it.
- The job runs `opentide visibility` first, on the checked-out snapshot, and then `opentide sync`.

`opentide visibility` MUST work without a committed snapshot, and on kinds the snapshot does not hold yet or
holds without `quiet`. It then learns from the tenant in the same run: the usual pause from all records up to the last one, the usual
delay and share from the days before the last. A team that merges the snapshot late loses only
findings older than the tenant's own history.

### 6. What sync changes

| The tenant | Change | Where |
|------------|--------|-------|
| has a new column or kind, or another usual pause, delay or share | write it | `datasets.json` |
| lost something that no rule or approach reads | remove it | `datasets.json` |
| lost something that a rule or approach reads | none; it is a finding | — |
| was not read, for whatever reason | none | — |
| has a new dataset, or a kind set to `false` that now arrives | propose it | the visibility files |

- "Reads" is what section 2 says, for approaches too. Where it is not known what a rule reads of a dataset (`language_not_lowered`,
  `query_not_lowered`, `whole_row`), every column and kind that the snapshot holds of it counts as read.
- `sync` MUST NOT remove or change the type of anything that a rule or approach reads and the tenant no
  longer holds in that form. It MUST print what it kept, and why. If it removed a broken column, the
  repository would look right again while the rule stayed blind.
- A finding closes when the platform recovers, or when a person changes the rule or the visibility files. The one
  exception is a fleet that became smaller: after two weeks its new size is the usual one. The job's closing
  comment MUST then say that the machines did not come back.
- `opentide sync --accept '<dataset>[::<kind>]::<column>'` accepts a lower share. It writes the share of the last day,
  from at least 40 records.
- When a usual pause grows to a day or more and at least doubles, `sync` MUST say so, and the pull request lists
  it first. Two outages in 30 days look like a log that became rarer, and the check is then loose for a month.
- What a person writes settles it: the `type` of a column, the `delay` of a dataset, `false` for a kind. The
  check then compares with the written value, and the snapshot follows the tenant again. A lost column or dataset
  is accepted by changing the rule.
- A dataset that nobody wants is declared with every record `false`, and is then never `new` again.

`sync` writes only the snapshot. `opentide visibility --propose` writes the last row's changes to the
visibility files in the working tree:

- For a dataset: `name`, `description = "Found on <tenant> by opentide. Describe it."`, and `tenants` when
  not every tenant has it. RFC 0051 answers `cannot_say` for it until a person adds `records`.
- For a kind: its own entry goes from `false` to `true`.
- It MUST leave every other line as it is, and write nothing when the result has an error or a warning that the
  workspace did not have before.
- It MUST NOT add the first dataset of a platform. The check of table names starts with the first entry, and every
  other table that a rule reads would then be undeclared. The report still names what it found.

### 7. The CI job

`opentide setup ci --visibility` adds a scheduled job, `visibility`. It follows the
[drift job](../specs/workspace.md#drift-job): it runs on a schedule or by hand, on the default branch only,
with the production environment's credentials, and keeps one issue, here labelled `opentide-visibility`.
It runs both commands with `--strategy RELEASE`, because it holds no credentials for staging tenants.

| Option | Default | Effect |
|--------|---------|--------|
| `--visibility-sync pull-request` | yes | The job opens or updates one pull request with the changed `datasets.json` files |
| `--visibility-sync commit` | | The job commits them to the default branch |
| `--visibility-sync off` | | The job only reports |
| `--visibility-platform` | every enabled platform | Limits the reads and the credentials, repeatable |
| `--visibility-schedule` | `47 3 * * *` UTC | The cron. When it never runs on a Monday (UTC), the job passes `--learn` on each run |
| `--visibility-issue`, `--no-visibility-issue` | on | Whether the job keeps an issue |

**How facts reach the default branch is the team's choice.** The setup wizard MUST ask it, and the
generated file's header records it like every other option. Pull requests are the default because they work
on a protected branch and nothing lands unseen.

With `pull-request`:

- The job MUST use one branch, `opentide/visibility-sync`, and one pull request, labelled
  `opentide-visibility-sync`. It updates them on each run, and closes the pull request when nothing is left
  to change.
- The body starts with `<!-- opentide-visibility-sync commit=<sha> content=<sha256> -->`: the commit the job
  pushed, and a digest over the paths and bytes of the changed files. The job MUST check that both are plain hexadecimal
  before it uses them.
- The job reads the tip of the branch, decides, and pushes with
  `--force-with-lease=opentide/visibility-sync:<tip it read>`, with an empty value when there is no branch. A forge may
  delete the branch after a merge.

  | The branch | The job |
  |------------|---------|
  | does not exist, or belongs to no open pull request | pushes |
  | is at the commit of the marker | pushes |
  | holds later commits that leave the job's files as they were, such as a merge of the default branch | pushes |
  | holds a later change to the job's files | leaves it, and says so in the issue and the summary |

- Before that, the job looks for a pull request that a person closed without merging, and reads the commit of its
  marker. It MUST NOT open another one while every change it would make was already in that commit. A change is an
  entry, its key and its new value or its removal, not a line of text. When the commit cannot be read any more, the
  job compares the digest.
- The text of the pull request and of the issue MUST fit the forge (65,536 characters on GitHub). It lists the most
  severe first and says how many it left out. The full list is in the job's report. The issue starts with a marker that holds a
  short digest of every open finding, also of those left out, and the job recognises them by it.
- Each push is one commit on the current tip of the default branch. Where that branch changed an entry after the pull
  request was opened, its value wins.
- Two runs of the job MUST NOT overlap.
- On GitHub, a pull request opened with the job's own token starts no checks. With `--app-token` the job
  uses the App's token, which then also needs `pull-requests: write`. Without it, the body MUST say that checks
  start only once a person closes and reopens the pull request.

With `commit`:

- The commit MUST contain only `datasets.json` files under `.opentide/catalogs/`. It MUST NOT start a
  pipeline or a deploy: its message carries `[skip ci]`, which the pull request's commits MUST NOT.
- It uses the credentials of the [production write-back](../specs/workspace.md#production-deployment-state).
- When the push is refused because the branch moved, the job MUST check out the new tip and run the merge again
  on the answers it already has, at most five times. A plain rebase is not enough: a rule that landed
  meanwhile may read a column that the first merge dropped.
- When the push is refused and the branch had not moved, the job MUST fail with `visibility_sync_refused`, and
  the message names `--visibility-sync pull-request`. It MUST NOT switch to a pull request by itself.

In every mode:

- The job MUST NOT commit a change to the visibility files. It proposes them in a pull request: the one
  above with `pull-request`, one that holds only them with `commit`, and none with `off`.
- A finding MUST NOT stop the sync of what it does not concern.
- Only a run that ends `passed` closes the issue. A finding of the issue that is now `not_checked` or
  `cannot_say` keeps it open. The job reads the issue's marker for this alone, never to judge.
- Without an issue, which is always so on Azure DevOps, the job fails on a finding.
- The job neither waits for a deploy nor holds its lock. It reads logs, not rules.
- On GitLab it runs only with `OPENTIDE_VISIBILITY == "true"`, and every other job MUST exclude that.
- Kinds and column names come from logs, and an attacker may have chosen them. The issue, the pull request
  and the summary MUST print them as escaped code, and the job MUST NOT pass them to a shell.

### 8. The command, and what each platform can answer

```bash
opentide visibility
opentide visibility --platform sentinel --tenant production
opentide visibility --strategy RELEASE
opentide visibility --rule <uuid>
opentide visibility --format markdown --output opentide-reports/visibility.md
```

`--strategy PREVIEW|RELEASE|all` selects tenants as [`opentide drift`](../specs/drift.md) does. Without it,
every tenant is in scope. `opentide sync <platform> --datasets` takes it too.

| Exit | `status` | Code | When |
|-----:|----------|------|------|
| `0` | `passed` | | No finding, every tenant in scope answered, and something could be judged |
| `0` | `skipped` | | Nothing could be judged, also when every answer is `cannot_say` |
| `1` | `issues` | `visibility_found` | At least one finding, also when something else could not be read |
| `1` | `failed` | `visibility_incomplete` | No finding, but a tenant or dataset could not be read |
| `1` | `failed` | `visibility_propose_invalid` | `--propose` wrote nothing, because the result had a new error |
| `2` | `failed` | `usage_*` and configuration codes | The run could not start |

`--json` prints:

```json
{
  "command": "visibility",
  "status": "issues",
  "failure": { "code": "visibility_found" },
  "summary": { "healthy": 112, "findings": 1, "less": 2, "new": 0, "cannot_say": 9, "not_checked": 1,
    "rules": { "judged": 61, "partly": 12, "not_judged": 4 } },
  "results": [
    {
      "result": "silent",
      "check": "pause",
      "platform": "sentinel",
      "tenant": "production",
      "dataset": "SecurityEvent",
      "kind": "4769",
      "column": null,
      "since": "2026-12-21T20:28:00Z",
      "expected": { "quiet": "PT2H", "source": "snapshot" },
      "observed": null,
      "machines": null,
      "records": null,
      "affected": [
        { "kind": "rule", "id": "8c0c4a0e-6f0e-4a39-9d6e-0f3a1d1b7c55", "severity": "High", "all": true, "whole_row": false }
      ],
      "shown_by": []
    }
  ]
}
```

- `results` holds everything that is not `healthy`; `summary` counts all of it. `rules` counts the rules in scope:
  `judged` when the pause of every dataset and kind they read was, `not_judged` when none was. The report opens
  with these numbers, so that a pass that judged little shows.
- `check` is `pause`, `volume`, `machines`, `filled`, `type` or `delay`, and `null` for `new`. One thing can be healthy in
  one check and unanswered in another.
- `since` is the time of the last record, or `null` when none was found or the dataset does not exist.
- `source` is `written` (the visibility files), `snapshot`, `standard`, `shipped` or `measured` (learned in this run).
- `observed` holds `type`, `filled` or `delay`, for the check of that name.
- `machines` and `records` are `{"usual": 40, "now": 28}` for the checks `machines` and `volume`.
- `not_checked` has a `reason`: `no_event_search`, `no_arrival_time`, `no_machine_column`,
  `test_machines_mixed_in`, `language_not_lowered`, `query_not_lowered`, `whole_row`, `costs_extra`, `not_reached` or
  `refused`. The last two make the run `visibility_incomplete`.
- `shown_by` lists the rules that only show the column. They still work, and MUST NOT stand in `affected`.
- `affected` lists rules and approaches. An approach has the `kind` `approach`, its UUID as `id`, and the severity of its
  objective. `all` is `false` for a rule that is only partly blind.
- `expected` holds `quiet`, `delay`, `filled` or `type`, for the check, and its `source`. What a silent dataset or kind
  covers is neither in `results` nor in `summary`.
- `--propose` adds `proposed`, a list of `{file, dataset, kind}`.

A platform without an event search is `not_checked` and does not change the exit code. `cannot_say` does not
either. `--rule` limits the check to what one rule reads. The MCP server offers the same check.

`opentide sync <platform> --datasets` uses the exit codes of `opentide sync sysdig`, with
`<platform>_sync_failed`, and `datasets_snapshot_drift` for `--check`. None of these lists in a tenant's row changes them:

| Key | Content |
|-----|---------|
| `kept` | `{dataset, kind, column, why}`, with `why` one of `lost`, `type_changed`, `open_finding`, `not_read` |
| `left_out` | `{dataset, why}`, with `why` `name_has_separator` |
| `loosened` | `{dataset, kind, from, to}`, for a usual pause that grew to a day or more and at least doubled |

| Platform | Checked | Arrival time |
|----------|---------|--------------|
| `elastic` | all; tried on a live server | `event.ingested`, if the pipeline sets it |
| `sentinel`, `microsoft_defender` | all | `ingestion_time()` |
| `splunk` | all; columns from a sample; tried on a live server | `_indextime` |
| `crowdstrike` | all | `@ingesttimestamp` |
| `google_secops` | all | `ingested_timestamp` |
| `sentinel_one` | all; columns from a sample | `sca:ingestTime` |
| `exabeam` | all | `ingest_time` |
| `carbon_black_cloud` | all | `backend_timestamp` |
| `graylog` | all; a change between text and number does not show, because it stores both as text; the delay from a sample, because a search cannot subtract two times; tried on a live server | `gl2_receive_timestamp` |
| `datadog`, `harfanglab` | all except `late` | no documented field found |
| `sysdig`, `bitdefender` | `not_checked` | no event search |

Elasticsearch 9.2, Splunk and Graylog 7.2 were tried with these rules, the same invented log and the same faults.
They gave the same answers, except for that change of type. A month was loaded in seconds, so the time of arrival
was a field of our own and not the server's. The rest comes from the vendors' documentation and
opentide's catalogues. A platform's row becomes normative in
its platform spec, after a test against the platform or, where no tenant is available, its public
documentation, and the spec says which.

- A column can be gone only where the platform returns a schema: known for `elastic`, `sentinel`, `microsoft_defender`
  and `graylog`. Elsewhere, columns come from a sample, where a rare field is often absent. There a column is
  judged by its share alone.
- A column that is gone gets no question about its type.
- A time of arrival that not every record of the last day holds, such as `event.ingested` without its pipeline, counts
  as not available for that dataset.
- Where arrival time is not available, `late` MUST be `not_checked`, never `healthy`.
- A run reads one day, and for the usual day the numbers of records and machines of the same 24 hours in the four
  weeks before. For what the rules read and the last day does not hold, it MUST then ask for the newest record,
  reaching back 30 days or as far as the platform keeps data. So `since` stays known while a silence lasts.
- Loading old data again gives a whole history the same time of arrival. A run without a snapshot then answers
  `cannot_say` for 7 days. With one, the next learning removes the usual pauses, and they return a week later.
- For the usual pause, a platform MAY return only the first and the last record of each clock hour, with the
  number of all records. That gives the same answer ([section 9](#9-what-has-to-be-proved)).
- A dataset whose searches are billed one by one, such as Sentinel's Basic and Auxiliary tables, MUST be
  `not_checked` unless the user names it.
- The code that reads arrival times SHOULD also return the arrival time of a single record, so that other
  commands can tell a missed event from a late one.
- `opentide simulate` (RFC 0052) runs this check itself, in the same run, for the datasets its rules read.

### 9. What has to be proved

The decisions live in a new pure crate, `opentide-visibility`, which reads and writes nothing: it takes what
the tenant answered and returns results and changes. The layer check keeps it free of files and network, so
**a finding cannot edit a file**. RFC 0051's `answer`, `settle` and `locate` live there too. The functions below
MUST be proved in [Verus](https://github.com/verus-lang/verus) and land with their contracts. A wrong answer
in any of them looks right, which is the kind of failure this RFC is about.

| | Function | Guarantee |
|-|----------|-----------|
| P1 | `usual_pause` | The usual pause is the smallest step that covers every pause that counts, and only the one past fault of section 4 does not count. A kind that is too rare has none |
| P2 | `judge`, `silence`, `counts_until` | A kind without a usual pause is never `silent`. A silent kind has paused for more than twice as long as any pause that was learned from. A kind with a usual pause is always `silent` after 14 days, where the platform keeps its records that long. A record that is no later than the written delay, or a day, is never missed by a silence |
| P3 | `usual_day`, `volume`, `machines`, `emptied`, `delayed` | The limits of section 4 are compared exactly, for any counts, and too little data is "cannot say", never healthy. The usual day leaves out one week, and every other had at least as much. `volume` never gives a finding |
| P4 | `settle`, `merge` | The new snapshot is the tenant's, except for what a rule reads and the tenant lost or changed, and what was not read. Everything kept is reported, and nothing else. A night that learns nothing changes no learned value, so a value stays in the open pull request until it is merged or replaced. A silence never removes the usual pause it is judged by. A share or delay that was not found healthy is never replaced |
| P5 | `route` | The job commits only snapshot files. With `pull-request` or `commit`, each change goes to exactly one place. With `off`, none goes anywhere |
| P6 | `results`, `outcome`, `new` | Each question gets the one result that its answer gives. What a silent dataset covers is left out only while that dataset is itself a finding. The run ends as section 8 says |
| P7 | `decides_by_kind` | A column or kind that `decides_by_kind` leaves out cannot change whether, when or on how many rows the rule alerts |
| P8 | `affected`, `is_wholly` | A finding names every rule that reads the thing on that tenant, once each, the most severe first, and no other. Reporting a silent dataset once loses no rule. `all` is true only when nothing the rule reads is outside the finding |

**Contracts.** Times and durations are seconds. `sorted` means in ascending order. Names stand for the
integers they are interned to.

```rust
/// is_step: one of the values section 5 allows for `quiet`. step(p): the smallest of them that is not below p.
pub open spec fn limit(q: u64) -> int { max(2 * q, 2 * HOUR) }
/// The longest pause between two neighbours that is not above `cap`; 0 for none.
pub open spec fn longest(t: Seq<u64>, cap: int) -> int decreases t.len() {
    if t.len() < 2 { 0 } else {
        let d = t.last() - t[t.len() - 2];
        max(longest(t.drop_last(), cap), if d <= cap { d } else { 0 })
    }
}
/// How many pauses are above `cap`.
pub open spec fn above(t: Seq<u64>, cap: int) -> nat decreases t.len() {
    if t.len() < 2 { 0 } else {
        above(t.drop_last(), cap) + if t.last() - t[t.len() - 2] > cap { 1nat } else { 0 }
    }
}
/// old: the usual pause in the snapshot. The one pause that it would have called a fault does not count.
pub open spec fn cap(t: Seq<u64>, old: Option<u64>) -> int {
    if old is Some && above(t, limit(old->0)) == 1 { limit(old->0) } else { u64::MAX as int }
}
/// t: times of a kind's records in the 30 days before its last one. n: how many records there were.
pub open spec fn rare(t: Seq<u64>, n: u64, old: Option<u64>) -> bool {
    n < 10 || t.len() == 0 || t.last() - t[0] < 7 * DAY || longest(t, cap(t, old)) > 7 * DAY
}
pub open spec fn usual(t: Seq<u64>, n: u64, old: Option<u64>) -> Option<int> {
    if rare(t, n, old) { None } else { Some(step(longest(t, cap(t, old)))) }
}

/// P1.
fn usual_pause(t: &Vec<u64>, n: u64, old: Option<u64>) -> (r: Option<u64>)
    requires sorted(t@), old is Some ==> is_step(old->0),
    ensures r is None <==> usual(t@, n, old) is None, r is Some ==> r->0 == usual(t@, n, old)->0;

/// Leaving out a record between two others of the same hour changes nothing.
proof fn thinning_is_safe(t: Seq<u64>, i: int, n: u64, old: Option<u64>)
    requires sorted(t), 0 < i < t.len() - 1, t[i + 1] - t[i - 1] <= HOUR, old is Some ==> is_step(old->0),
    ensures usual(t.remove(i), n, old) == usual(t, n, old), t.remove(i).last() == t.last();

/// P2. The one definition for `judge`, `silence` and `results`. from: the start of what the platform holds and the
/// run read. last: None for no record since then.
pub open spec fn judged(quiet: Option<u64>, last: Option<u64>, from: int, now: int) -> Verdict {
    match (quiet, last) {
        (None, _) => Verdict::CannotSay,
        (Some(q), Some(x)) => if now - x > limit(q) { Verdict::Silent } else { Verdict::Healthy },
        (Some(q), None) => if now - from > limit(q) { Verdict::Silent } else { Verdict::CannotSay },
    }
}
fn judge(quiet: Option<u64>, last: Option<u64>, from: u64, now: u64) -> (r: Verdict)
    requires quiet is Some ==> is_step(quiet->0), from <= now,
    ensures r == judged(quiet, last, from as int, now as int);

/// The `now` of every check. arrival: the platform gives a time of arrival.
pub open spec fn until(now: int, arrival: bool, declared: Option<u64>) -> int {
    if arrival { now } else if declared is Some { now - declared->0 } else { now - DAY }
}
fn counts_until(now: u64, arrival: bool, declared: Option<u64>) -> (r: u64)
    requires now >= DAY, declared is Some ==> declared->0 <= now,
    ensures r == until(now as int, arrival, declared);
/// A record still on its way is no silence.
proof fn a_late_record_is_no_silence(q: u64, made: u64, lag: u64, from: int, now: u64, declared: Option<u64>)
    requires is_step(q), lag <= (if declared is Some { declared->0 } else { DAY }), made + lag > now,
    ensures judged(Some(q), Some(made), from, until(now as int, false, declared)) == Verdict::Healthy;

/// Without a snapshot: learned and judged in one run.
fn silence(t: &Vec<u64>, n: u64, now: u64) -> (r: Verdict)
    requires sorted(t@), t.len() > 0,
    ensures r == match usual(t@, n, None) {
        None => Verdict::CannotSay,
        Some(q) => judged(Some(q as u64), Some(t@.last()), 0, now as int),
    };

/// P3. share: the snapshot's `filled`. is: records of the last day with the column filled, of is_all.
pub open spec fn emptied_spec(share: Option<u8>, is: int, is_all: int) -> Fault {
    if share is None || is_all < 40 { Fault::CannotSay }
    else if 400 * is < share->0 * is_all { Fault::Yes }
    else if share->0 >= 60 && 200 * is < share->0 * is_all { Fault::Less }
    else { Fault::No }
}
/// The two lowest of the same 24 hours in the weeks before.
pub open spec fn low2(w: Seq<u64>) -> (int, int) decreases w.len() {
    if w.len() == 0 { (u64::MAX as int, u64::MAX as int) } else {
        let (a, b) = low2(w.drop_last());
        let x = w.last() as int;
        if x < a { (x, a) } else if x < b { (a, x) } else { (a, b) }
    }
}
/// w: one number for each of the four weeks that the platform still holds.
pub open spec fn usual_day_spec(w: Seq<u64>) -> Option<int> {
    if w.len() < 3 { None } else { Some(low2(w).1) }
}
pub open spec fn machines_spec(usual: Option<u64>, is: int) -> Fault {
    if usual is None || usual->0 < 8 { Fault::CannotSay }
    else if 4 * is <= 3 * usual->0 { Fault::Yes } else { Fault::No }
}
pub open spec fn volume_spec(usual: Option<u64>, is: int) -> Fault {
    if usual is None || usual->0 < 50 { Fault::CannotSay }
    else if 10 * is < usual->0 { Fault::Less } else { Fault::No }
}
/// What `low2` means: one week is left out, and every other had at least as much.
proof fn low2_is(w: Seq<u64>)
    requires w.len() >= 2,
    ensures exists|i: int, j: int| 0 <= i < w.len() && 0 <= j < w.len() && i != j
        && #[trigger] w[i] == low2(w).0 && #[trigger] w[j] == low2(w).1
        && forall|k: int| 0 <= k < w.len() && k != i ==> #[trigger] w[k] >= w[j];
/// n: the records of the last day.
pub open spec fn delayed_spec(p95: int, n: int, declared: Option<u64>, usual: Option<u64>) -> Fault {
    if n < 40 { Fault::CannotSay } else { match (declared, usual) {
        (Some(d), _) => if p95 > d { Fault::Yes } else { Fault::No },
        (None, Some(u)) => if p95 > 10 * MINUTE && p95 > 2 * u { Fault::Yes } else { Fault::No },
        (None, None) => if p95 > 10 * MINUTE { Fault::CannotSay } else { Fault::No },
    } }
}
fn emptied(share: Option<u8>, is: u64, is_all: u64) -> (r: Fault)
    requires share is Some ==> 20 <= share->0 <= 100, is <= is_all,
    ensures r == emptied_spec(share, is as int, is_all as int);
fn usual_day(w: &Vec<u64>) -> (r: Option<u64>)
    ensures
        r is None <==> usual_day_spec(w@) is None,
        r is Some ==> r->0 == usual_day_spec(w@)->0;
fn machines(usual: Option<u64>, is: u64) -> (r: Fault)
    ensures r == machines_spec(usual, is as int);
fn volume(usual: Option<u64>, is: u64) -> (r: Fault)
    ensures r == volume_spec(usual, is as int), r != Fault::Yes;
fn delayed(p95: u64, n: u64, declared: Option<u64>, usual: Option<u64>) -> (r: Fault)
    ensures r == delayed_spec(p95 as int, n as int, declared, usual);

/// P4. quiet: the usual pause. rest: the usual delay or share.
pub struct Fact { family: Family, quiet: Option<u64>, rest: Option<u64> }
/// What one run found. learned: this night worked the usual values out.
pub struct Found { family: Family, learned: bool, quiet: Option<u64>, rest: Option<u64> }
/// a would judge a silence sooner than b, or not at all.
pub open spec fn shorter(a: Option<u64>, b: Option<u64>) -> bool { b is Some && (a is None || a->0 < b->0) }
/// held(o): the values of the entry the run starts from, and None for each without an entry.
/// silent: its pause is a finding. sound: the check of its delay or share came out healthy.
pub open spec fn settled(o: Option<Fact>, silent: bool, sound: bool, f: Found) -> Fact {
    Fact {
        family: f.family,
        quiet: if !f.learned || (silent && shorter(f.quiet, held(o).quiet)) { held(o).quiet } else { f.quiet },
        rest: if !f.learned || (held(o).rest is Some && !sound) { held(o).rest } else { f.rest },
    }
}
fn settle(o: Option<Fact>, silent: bool, sound: bool, f: Found) -> (r: Fact)
    ensures r == settled(o, silent, sound, f);
/// The file a run starts from: the open pull request's, else the committed one.
pub open spec fn basis<T>(committed: T, pending: Option<T>) -> T {
    if pending is Some { pending->0 } else { committed }
}
proof fn a_learned_value_stays(committed: Fact, pending: Fact, silent: bool, sound: bool, f: Found)
    requires !f.learned, f.family == pending.family,
    ensures settled(Some(basis(committed, Some(pending))), silent, sound, f) == pending;
proof fn a_silence_only_loosens(q: u64, o: Fact, f: Found, sound: bool)
    requires o.quiet == Some(q),
    ensures ({ let r = settled(Some(o), true, sound, f).quiet; r is Some && r->0 >= q });
proof fn a_fault_is_never_learned(o: Fact, silent: bool, f: Found)
    requires o.rest is Some,
    ensures settled(Some(o), silent, false, f).rest == o.rest;
proof fn a_silence_stays(q: u64, o: Fact, last: Option<u64>, from: int, now: int, later: int, f: Found, sound: bool)
    requires
        o.quiet == Some(q), judged(Some(q), last, from, now) == Verdict::Silent, later >= now,
        !f.learned || f.quiet is None,
    ensures judged(settled(Some(o), true, sound, f).quiet, last, from, later) == Verdict::Silent;

/// One entry of the snapshot: o is in the `basis`, t is what the tenant holds, after `settle`.
/// read: a rule or approach reads it, or it is not known what one reads there, and no written value settles it. unread: its dataset was not read in this run.
pub open spec fn next(o: Option<Old>, t: Option<Fact>) -> Option<Fact> {
    match o {
        None => t,
        Some(o) => if o.unread || (o.read && (t is None || t->0.family != o.fact.family)) {
            Some(o.fact)
        } else { t },
    }
}
/// The new snapshot, and the keys to report as kept.
fn merge(old: &Vec<Old>, tenant: &Vec<Entry>) -> (r: (Vec<Entry>, Vec<Key>))
    requires ascending(old@), ascending(tenant@),
    ensures
        ascending(r.0@),
        forall|k: Key| #[trigger] at(r.0@, k) == next(old_at(old@, k), at(tenant@, k)),
        forall|k: Key| #[trigger] r.1@.contains(k) <==> at(r.0@, k) != at(tenant@, k);

/// P5. (what the job commits, what it puts in the pull request)
fn route(mode: Mode, changes: &Vec<Change>) -> (r: (Vec<Change>, Vec<Change>))
    ensures
        r.0@ == changes@.filter(|c: Change| mode == Mode::Commit && c is Snapshot),
        r.1@ == changes@.filter(|c: Change|
            mode == Mode::PullRequest || (mode == Mode::Commit && c is Written));

/// P6. One question is one thing and one check. kind, column None: the whole dataset.
pub enum Check { Pause, Volume, Machines, Filled, Type, Delay }
pub struct Ask { tenant: Name, dataset: Name, kind: Option<Name>, column: Option<Name>, check: Check }
pub enum Answer {
    Unread,      // `not_reached` or `refused`
    Skipped,     // any other reason of `not_checked`
    Gone,        // the platform says that the dataset or column does not exist
    Pause { quiet: Option<u64>, last: Option<u64>, from: u64, now: u64 },
    Volume { usual: Option<u64>, is: u64 },
    Machines { usual: Option<u64>, is: u64 },
    Filled { share: Option<u8>, is: u64, is_all: u64 },
    Type { was: Family, is: Family },
    Delay { p95: u64, n: u64, declared: Option<u64>, usual: Option<u64> },
}
pub enum Is { Healthy, Note, Finding, CannotSay, Skipped, Unread, Covered }

/// of_fault: No is Healthy, Less is Note, Yes is Finding, CannotSay is CannotSay. of_verdict: the same, Silent is Finding.
pub open spec fn says(c: Check, a: Answer) -> Is {
    match (c, a) {
        (_, Answer::Skipped) => Is::Skipped,
        (Check::Pause, Answer::Pause { quiet, last, from, now }) => 
            of_verdict(judged(quiet, last, from as int, now as int)),
        (Check::Volume, Answer::Volume { usual, is }) => of_fault(volume_spec(usual, is as int)),
        (Check::Machines, Answer::Machines { usual, is }) => of_fault(machines_spec(usual, is as int)),
        (Check::Filled, Answer::Filled { share, is, is_all }) => of_fault(emptied_spec(share, is as int, is_all as int)),
        (Check::Pause, Answer::Gone) | (Check::Filled, Answer::Gone) => Is::Finding,
        (Check::Type, Answer::Type { was, is }) => if was == is { Is::Healthy } else { Is::Finding },
        (Check::Delay, Answer::Delay { p95, n, declared, usual }) =>
            of_fault(delayed_spec(p95 as int, n as int, declared, usual)),
        _ => Is::Unread,      // an answer to another check is no answer
    }
}
/// p asks whether a whole dataset or kind is silent, and a is another question about it or a part of it.
pub open spec fn covers(p: Ask, a: Ask) -> bool {
    p.check == Check::Pause && p.column is None && p.tenant == a.tenant && p.dataset == a.dataset
        && (p.kind is None || p.kind == a.kind)
        && !(a.check == Check::Pause && a.column is None && a.kind == p.kind)
}
/// Question i is about a dataset or kind that is itself silent.
pub open spec fn under_silent(asked: Seq<Ask>, answers: Seq<Answer>, i: int) -> bool {
    exists|j: int| 0 <= j < asked.len() && covers(#[trigger] asked[j], asked[i])
        && says(asked[j].check, answers[j]) == Is::Finding
}
/// sane: what `judge` and `emptied` require of their numbers.
fn results(asked: &Vec<Ask>, answers: &Vec<Answer>) -> (r: Vec<Is>)
    requires asked.len() == answers.len(), forall|i: int| 0 <= i < answers.len() ==> sane(#[trigger] answers@[i]),
    ensures
        r.len() == asked.len(),
        forall|i: int| 0 <= i < asked.len() ==> #[trigger] r@[i] ==
            if under_silent(asked@, answers@, i) { Is::Covered } else { says(asked@[i].check, answers@[i]) };

pub open spec fn outcome_of(rs: Seq<Is>) -> Outcome {
    if rs.contains(Is::Finding) { Outcome::Found }                 // exit 1, visibility_found
    else if rs.contains(Is::Unread) { Outcome::Incomplete }        // exit 1, visibility_incomplete
    else if rs.contains(Is::Healthy) || rs.contains(Is::Note) { Outcome::Passed }
    else { Outcome::Skipped }
}
fn outcome(rs: &Vec<Is>) -> (r: Outcome)
    ensures r == outcome_of(rs@);
fn new(tenant: &Vec<Name>, declared: &Vec<Name>) -> (r: Vec<Name>)
    ensures r@ == tenant@.filter(|n: Name| !declared@.contains(n));

/// P8. The parts come from `decides_by_kind` (P7). None: every one, as for a query without a condition on the kind.
pub struct Part { dataset: Name, kinds: Option<Vec<Name>>, columns: Option<Vec<Name>> }
pub struct Reader { tenants: Vec<Name>, parts: Vec<Part>, rank: u8 }      // the most severe has the highest rank
pub open spec fn among(s: Option<Vec<Name>>, x: Option<Name>) -> bool {
    s is None || x is None || s->0@.contains(x->0)
}
pub open spec fn touches(f: Finding, p: Part) -> bool {
    p.dataset == f.dataset && among(p.kinds, f.kind) && among(p.columns, f.column)
}
pub open spec fn blinded(f: Finding, r: Reader) -> bool {
    r.tenants@.contains(f.tenant) && exists|p: int| 0 <= p < r.parts.len() && touches(f, #[trigger] r.parts@[p])
}
/// The finding is about all that this part reads. A search for one of two kinds may still alert on the other.
pub open spec fn all_of(f: Finding, p: Part) -> bool {
    touches(f, p) && (f.kind is None || (p.kinds is Some
        && forall|k: int| 0 <= k < p.kinds->0.len() ==> #[trigger] p.kinds->0@[k] == f.kind->0))
}
pub open spec fn wholly(f: Finding, r: Reader) -> bool {
    forall|p: int| 0 <= p < r.parts.len() ==> all_of(f, #[trigger] r.parts@[p])
}
fn is_wholly(f: &Finding, r: &Reader) -> (b: bool)
    ensures b == wholly(*f, *r);
/// ahead: a higher rank, and the workspace's order between equals.
fn affected(f: &Finding, rs: &Vec<Reader>) -> (r: Vec<usize>)
    ensures
        forall|i: usize| #[trigger] r@.contains(i) <==> i < rs.len() && blinded(*f, rs@[i as int]),
        forall|a: int, b: int| 0 <= a < b < r.len() ==>
            ahead(rs@, #[trigger] r@[a] as int, #[trigger] r@[b] as int);
```

- `Change::Snapshot` holds a platform and a tenant, never a path. There is one file name, and the path is
  built in one place, so a change cannot name another file and still count as a snapshot.
- `new` is a function of its own, because nobody asked about what it finds.
- Names with `*` are resolved before these functions run: every dataset is replaced by the entry it belongs to
  (section 5). `results` answers only what it is asked. Both steps are in the table of what is not proved.

**P7 is a requirement, not a proof yet.** `decides_by_kind` belongs to `opentide-mir`. What a query means is
defined once, in [`specs/mir.md`](../specs/mir.md) under "Verification", and this RFC uses its names:
`well_formed`, `admits`, `meaning`, `decides` and `reads`. That spec defines `decides` as a set: for each source,
that its events are there, one column, or the whole row. It does not say which events a filter leaves out, so the
kinds are what `decides_by_kind` adds. `reads` also holds what an alert only shows. P8's `Reader` MUST therefore
be built from `decides_by_kind`, and `shown_by` from what `reads` adds to `decides`. This RFC needs the following,
`Part` being the one of P8:

```rust
/// kind_of: the `kind` column of each dataset, from the visibility files.
fn decides_by_kind(m: &Module, kind_of: &Map<Name, Name>) -> (r: Option<Vec<Part>>)
    requires well_formed(m@),
    ensures
        r is None <==> decides(m@) is None,      // a box reads `outside`
        r is Some ==> forall|a: Trace, b: Trace, e: Env| admits(m@, e) && agree_on(r->0@, a, b)
            ==> outline(#[trigger] meaning(m@, a, e)) == outline(#[trigger] meaning(m@, b, e)),
        r is Some ==> forall|a: Trace, e: Env| admits(m@, e)
            ==> outline(#[trigger] meaning(m@, a, e)) == outline(meaning(m@, only_kinds(a, r->0@), e));
```

- `agree_on`: the same events, with the same id, source and both times, and the same value read under each
  name that a part lists for their dataset and kind. `only_kinds` leaves out events of kinds no part lists.
- `outline` keeps of each alert the time of its run and its number of rows, and drops the values it shows. For
  `reads`, `meaning` itself is equal, which RFC 0045 requires as M6.
- A part has no list of columns (`None`) where `decides` holds the whole row, and every column must then agree.
  Section 2 says what the check makes of that.
- The columns of the time filter, of joins, of keys and of what groups or suppresses alerts decide too, and a
  search over the whole row reads every column.
- For a query that looks for something missing, the kinds of the missing side decide as well. "Logon
  without logoff" reads 4624 and 4634. `decides_by_kind` returns every kind only where no filter on the `kind` column
  stands directly over a source, where that filter holds a box or a conversion that can fail the run, or where it
  allows more than a finite list, such as `EventID != 4688`.
- Where `decides_by_kind` gives `None`, the rule is `not_checked`.

**What was tried.** Every contract above except P7 was written in Verus on simplified types, with a function
that meets it, and verifies: 86 items, no errors, on the release opentide pins. Two lemmas on folding
are among them: what is left out of a report always has a finding of its own dataset in it, and that finding
names the same rules. Thirty-three planted mistakes were all refused, among them learning an outage as normal,
dropping a dataset that was not read, a night that wipes what Monday learned, a `results` that skips everything, and
committing a written file. P7
was tried only on a language with nothing but filters, in an earlier form.

**What is not proved, and how it is held:**

| What | Held by |
|------|---------|
| The generated job commits exactly the list `route` gives it | End-to-end tests that run the job against a Git repository, in all three modes, with a refused push, a branch that moved, a branch deleted after a merge, a merge of the default branch into it, a commit by somebody else and a closed pull request |
| Every dataset, kind and column that a rule reads gets its questions | The count of judged rules in the report, and a test that compares the questions with the parts of each rule in a workspace that uses every kind of part |
| Names with `*`, and names with a date | Fixtures: `new` and `affected` for a declared pattern, a read pattern and a dated index |
| Records dated in the future are left out | Fixtures for each platform without a time of arrival |
| Nothing else in the workspace changes | A test that compares every file before and after a run with findings, on workspaces with and without a Splunk or Sysdig snapshot |
| `--propose` leaves the other lines alone | The splice that `opentide-spec` already proves, and tests |
| `decides_by_kind` answers often enough. A contract cannot stop it from always giving `None` | A count over the public rules, per language, that may only rise |
| Test machines are filtered out | Fixtures per platform, with a test machine that is the only one still sending |
| Names from logs stay inside their code span | The writer `opentide drift` uses, and tests with backticks, pipes and line breaks |
| The queries per platform return what is meant | Fixtures, and a test on the platform. A proof cannot say what a vendor's engine does |
| The limits themselves are good ones | Nothing yet. They need real tenants |

### 10. Order of implementation

This is planned for opentide 2.0.0, with RFC 0051. Each step can ship on its own.

1. `opentide-visibility` with P1 to P6 and P8, on fixtures.
2. `opentide sync --datasets` for Sentinel, Defender and Elastic, and offline use of the snapshot by `validate`.
3. `opentide visibility` for the same three, at the level of datasets, with the JSON report.
4. `decides_by_kind` on the MIR (P7), language by language. Kinds and columns are checked from then on.
5. `setup ci --visibility`.
6. The other platforms, one by one.

### 11. Affected files on acceptance

- `specs/visibility-check.md`: sections 2 to 8 as normative text, with the JSON report and every code.
- `specs/workspace.md`: the job, and `datasets.json` in the `.opentide/` layout.
- `specs/validation.md`: a finding that rests only on `datasets.json` is `advisory` or `info`.
- `specs/platforms/sysdig-1.1.md`, `specs/platforms/splunk-macros-1.0.md`: their `sync` keeps a `datasets.json`.
- `specs/configuration.md`: the options of section 7.
- `specs/visibility.md`, or the spec that replaces it: a link, and the order of the sources of columns.
- `specs/platforms/`: a "Visibility check" section in each platform spec.
- `fixtures/`: snapshots, valid and invalid, and a tenant answer for each result and platform.
- No object schema and no vocabulary changes.

## Drawbacks

- Each platform needs its own queries, and each language must report the kinds and columns it reads.
- Most kinds of records are too rare to judge.
- A kind that comes rarely, but often enough to judge, can be silent for days before it is reported.
- The first long holiday can look like a fault in logs that people cause.
- A log that follows office hours is `silent` only after about six days. `less` shows it sooner.
- A rule can go blind while its log is `healthy`, when the values in a column change their format.
- With `pull-request`, `datasets.json` is out of date until somebody merges. With `commit`, a bot can push
  to the default branch.

## Alternatives

- **One fixed behaviour for the sync.** Committing directly keeps the file current and needs no work, but
  some teams allow no bot on their default branch. The team decides.
- **Extend `opentide drift`.** There the repository is right, here the platform is. One command with two
  meanings of "wrong" would confuse both.
- **`opentide health`.** Too close to `opentide doctor`, which checks opentide's own setup.
- **Findings on volume.** Compared with the same weekday, they were wrong too often on real archives (section 4),
  so a large drop is only a note. More records than usual are not a fault.
- **A limit that people write for each log.** They would have to know how often each event comes.
- **Check every table and column.** Most are read by no rule, and the findings that matter would be lost.
- **A list of muted findings.** Setting the kind to `false` says the same thing to the rules and the editor.

## Unresolved questions

1. **Limits.** The numbers of section 4 have not met a security platform's logs. Position: keep them out of
   the configuration until real tenants show that one set does not fit all.
2. **Holidays.** Position: accept the false finding. 30 days of history cannot contain a yearly holiday.
3. **Machines.** Whether a quarter and 8 machines are right, and how a team names machines that matter by themselves:
   all 10 domain controllers can stop among 1,000 machines without a finding. Position: start with the numbers, and
   add a list to the visibility files when a team asks for it.
4. **Columns that are only shown.** A lost column that fills an entity makes an alert harder to work with.
   Position: do not report it alone at first, and ask teams once the check runs.
5. **Several production tenants.** Whether a dataset missing in one of them is a finding. Position: yes,
   for the tenants the dataset names.

6. **Values that change their format.** When `0x17` becomes `RC4`, a rule that compares the column finds nothing. The
   shape of the values, such as digit, letter, digit, would show it. Position: not in this RFC, because it was tried
   only on one invented column. `healthy` says that it does not cover this.

## References

- Issue: [specifications#329](https://github.com/opentidehq/specifications/issues/329)
- [`opentide sync`](https://github.com/opentidehq/opentide/blob/development/docs/cli/sync.md) and [`opentide drift`](https://github.com/opentidehq/opentide/blob/development/docs/cli/drift.md)
- Loghub: [repository](https://github.com/logpai/loghub), [archives](https://zenodo.org/records/8196385), and the paper: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448), ISSRE 2023
- Microsoft: [data connector health](https://learn.microsoft.com/en-us/azure/sentinel/monitor-data-connector-health), [ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay), [table plans](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-platform-logs)
- CrowdStrike: [`@ingesttimestamp`](https://library.humio.com/logscale-gdi/ingesttimestamp-field.html); Google: [timestamps](https://docs.cloud.google.com/chronicle/docs/detection/timestamp-definitions)
