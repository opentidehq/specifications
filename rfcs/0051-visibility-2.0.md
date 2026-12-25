# RFC 0051: Visibility 2.0

- **RFC:** 0051
- **Title:** Visibility 2.0: a folder of short files, and datasets that say which records they hold
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-24
- **Extends:** question 2, opens `visibility::2.0`
- **Spec:** on acceptance: [`specs/visibility.md`](../specs/visibility.md) (`visibility::2.0`), [`specs/configuration.md`](../specs/configuration.md), [`specs/workspace.md`](../specs/workspace.md), [`specs/validation.md`](../specs/validation.md)
- **Issue:** [specifications#335](https://github.com/opentidehq/specifications/issues/335)
- **Builds on:** [RFC 0013](0013-visibility-logsource-is-a-dataset.md) (a log source is a dataset)
- **Accepted together with:** the fields of [RFC 0046](0046-rule-unit-tests.md), [RFC 0049](0049-threat-model-2.0.md), [RFC 0050](0050-objective-model-2.0.md) and [RFC 0052](0052-threat-simulation.md), registered in one release. What opentide does with the fields ships later, under each RFC
- **Related:** [RFC 0047](0047-visibility-check-and-sync.md) (health check and dataset sync), [RFC 0048](0048-linting.md) (linting: levels and groups), [RFC 0045](0045-detection-mir.md) (what a query means)

## Summary

`visibility.toml` becomes a folder with one short file for each platform. A `[[logsources]]` entry becomes
a `[[datasets]]` entry, and says which records it holds: which logs, which kinds of events, and from which
assets. An EDR, or any other product with a schema of its own, is one `[[detectors]]` entry, and its
tables, kinds of records and alert names ship with opentide. One line marks a dataset as ECS, ASIM, CIM or
OCSF.

opentide then answers "do we have this record?" with yes, no, not declared or cannot say. It answers no
only when an entry says no.

## Motivation

A rule that looks for an event nobody collects deploys without an error and never alerts. Of Microsoft's
public Sentinel rules, 100 look for Windows events by number. A company that collects Microsoft's Minimal
event set has none of the events that 38 of them need. With the Common set it is seven, and one of those
looks for Kerberoasting. `visibility.toml` cannot say which events a table holds, so opentide cannot warn.

The file is also long where it does not have to be. Microsoft's public Sentinel rules read 311 tables, and
212 of them are custom. Listing them with columns takes about 8,000 lines, and without columns about 2,000.
An EDR's tables are the same for every customer, and still have to be listed.

Objectives have the same gap from the other side. None of the 40 signals of the public library uses
`data.logsources`, because it names datasets of one workspace and a shared objective cannot know those. 27
of them list their log sources in prose.

## Detailed design

### 1. The folder

```
.opentide/configurations/visibility/
├── assets.toml       # what you protect
├── detectors.toml    # products that raise their own alerts, EDRs included
├── sentinel.toml     # the datasets on one platform
└── splunk.toml
```

| File | Holds only | What you say there |
|------|------------|--------------------|
| `assets.toml` | `[[assets]]`, unchanged from 1.0 | What you protect: domain controllers, a web shop, AWS accounts |
| `detectors.toml` | `[[detectors]]` | Which products raise alerts of their own, and which of their plans you do not have |
| `<platform>.toml` | `[[datasets]]` | What a rule on this platform can query, and what is in it |

**Files**

- The name of a platform's file MUST be its identifier, as in `platforms/<id>.toml`. It replaces the key
  `system`. No platform may be called `assets` or `detectors`.
- opentide MUST read the `.toml` files that lie directly in the folder. One with another name, or in a
  subfolder, is `visibility_platform_unknown`. Files that do not end in `.toml` are ignored.
- A key at the top of a file other than its one array is `unknown_key`.
- Every file is optional, and one without entries counts as absent. A platform without a file is checked as
  if nothing were declared. An EDR in `detectors.toml` does not change that.
- The layers of [configuration](../specs/configuration.md) merge file by file: the workspace's
  `sentinel.toml` replaces the array of the `sentinel.toml` below it, and leaves `splunk.toml` alone. A layer
  that still has a `visibility.toml` is read as its rewrite ([section 10](#10-rewriting-the-file)) before the
  layers merge. opentide's own default moves to the folder.
- Entries refer to each other by name, across files. The order of files and of entries MUST NOT matter.
- Each kind of file has a JSON schema of its own, so that an editor offers only the keys that belong there.

**Where an entry goes**

| You want to say | Where |
|-----------------|-------|
| Servers send Sysmon to Sentinel | `sentinel.toml`: `records` of the table it arrives in |
| We run CrowdStrike on the workstations | `detectors.toml`: one entry. Its tables need none |
| CrowdStrike's events also go to Elastic | `elastic.toml`: a dataset for their index pattern |
| We do not pay for GuardDuty's Runtime Monitoring | `detectors.toml`: `records` of GuardDuty |
| Both Sentinel and Splunk hold the firewall's log | One dataset in each of the two files |
| Only the production tenant has a table | `<platform>.toml`: `tenants` of the dataset |
| Our own table, and which column holds the user | `<platform>.toml`: a dataset with `description`, `kind` and `columns` |

**Who writes**

- People and their agents write these files. The quick fix appends an entry, `opentide migrate` writes the
  folder once, and RFC 0047 proposes changes in a pull request.
- What a tenant says about its datasets is not configuration. It is in
  `.opentide/catalogs/<platform>/<tenant>/datasets.json`, which RFC 0047 defines. This RFC calls it the
  **snapshot**. `opentide sync` MUST NOT write in the folder.

### 2. `[[datasets]]`

```toml
# visibility/sentinel.toml
[[datasets]]
name = "SecurityEvent"
assets = ["Domain controllers"]
delay = "PT10M"

[datasets.records]
"Windows Security" = false
"Windows Security::Common" = true            # one of Microsoft's event sets
"Windows Security::4688::CommandLine" = false

[[datasets]]
name = "OnePasswordEventLogs_CL"
description = "Who changed or exported what in 1Password"
assets = ["1Password"]
records = { "1Password" = true }
kind = ["object_type", "action"]             # "vault export", "account create", ...

[datasets.columns]
"actor_details.email" = { entity = "Account.upn" }
"session.ip" = { entity = "Source::IP" }
```

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | The dataset, as today: a KQL table, a sourcetype, an index pattern. `*` matches any run of characters. Two entries of a file may share a name only when both set `tenants` and no tenant is in both: the same table can hold other records on another tenant. |
| `description` | string | for a dataset opentide does not know | null | What it records |
| `assets` | list[string] | no | every asset | The assets that send it |
| `tenants` | list[string] | no | every tenant | Tenants of the platform that hold it |
| `references` | list[string] | no | `[]` | Links |
| `records` | map[record name, value] | no | what opentide ships | Which records it holds ([section 3](#3-records)) |
| `kind` | string or list of two | no | what opentide ships | The column, or the two columns, whose value is the kind of a record |
| `delay` | duration | no | null | How long after an event its record can arrive: weeks to seconds, as in rule 2.0's `window`. The delay that the snapshot measured does not fill it in, and is used only for the time a simulation waits (RFC 0052) |
| `schema` | string or list | no | null | The standard its columns follow ([section 5](#5-schema)) |
| `columns` | map[column, table] | no | `{}` | What opentide and the tenant cannot know about a column ([section 4](#4-columns)) |

**When several entries match a dataset** on one tenant, the closest one is read and the others are not. A
name without `*` comes before any with one, and among those with `*` the one with the most other characters.
Entries that tie are all read. A query that reads a pattern reads the closest entry that covers it, and
every entry that it covers. Where two patterns overlap and neither covers the other, the answer is
`cannot_say`.

### 3. Records

A **record name** is `<log>`, `<log>::<kind>` or `<log>::<kind>::<field>`, with the names the product
itself uses: `Sysmon`, `Sysmon::13`, `Windows Security::4624::RestrictedAdminMode`. Threats and objectives use
the same names. A **set** is a name for several kinds that the vendor defines, such as
`Windows Security::Common`. opentide ships the sets. A set takes no field, and in a threat or an approach it
means any one of its kinds.

The value of an entry is `true`, `false`, or a list of the assets that send the record.

- **What you write comes first.** What opentide ships about a dataset counts only for what no written entry
  covers.
- **The closest name decides.** For one kind, an entry for the kind comes before one for a set that holds
  it, and that before one for the whole log.
- **An entry settles every asset.** With `"Sysmon" = ["Windows servers"]`, every other asset does not send
  Sysmon.
- **Sets add up.** When two sets hold the kind, one that says yes is enough.
- **A field can only take away.** An entry for a field that says no makes the answer no for whoever needs
  that field. One that says yes only overrules a gap that opentide ships. The kind still decides.
- **A whole log** is held when any of its kinds is held. It is missing only when the entry for the log says
  so and no set or kind says otherwise.
- The order of the entries MUST NOT matter.

`kind` names one column, or two whose values are joined by a space. Rules work this way already. Among the
public Sentinel rules that read a single table, on tables with at least eight rules, 712 of 855 pick their
rows through one column. For tables opentide knows, `kind` ships with it. For others one line is enough,
and `opentide sync` lists the values that occur.

**From a value to a record name.** For a dataset that opentide knows, it ships a table from each value of
`kind` to `<log>::<kind>`, and from each column to `<field>`: in Sentinel's `SecurityEvent` the value `4688`
is `Windows Security::4688`, and in `Event` the value depends on the channel too. For any other dataset:

- The value stands for the kind of the same name, in the one log that `records` names. When `records` names
  several logs, the value has a name only if exactly one of them has an entry for that kind.
- A column stands for the field of the same name, compared exactly.
- A dataset that is its own log, like most tables of an EDR, needs no value.
- A value that contains `::` cannot be named. `sync` leaves it out and says so.
- What has no name is `cannot_say` in every check that needs one.

**And back.** `locate` gives, for a record name, each dataset that holds it, the value to look for and the
column of its field. RFC 0047 and RFC 0052 use it and MUST NOT keep a table of their own.

A name is **known** when opentide ships it, or when a `records` entry or a detector of the workspace has it.
For a log whose kinds opentide ships, the kind has to be known too. A name that is not known never blocks:
it is `trace_log_unknown` on a threat (RFC 0049) and `approach_log_unknown` on an approach (RFC 0050), both
`info`.

### 4. Columns

`columns` keeps its shape. `type` becomes optional, and `entity` is new.

| Key | Type | Description |
|-----|------|-------------|
| `type` | string | A type of the platform's type set. The type sets of today stay. `crowdstrike`, `sentinel_one`, `datadog`, `exabeam` and `google_secops` get `string`, `number`, `boolean` and `datetime`. `carbon_black_cloud` still takes no columns. |
| `description` | string | What the column holds |
| `entity` | string | The entity it holds, for every rule that returns it: `Account.upn`, `Source::IP`. The kinds and their identifiers are those of RFC 0050. |

What is known about a column comes from four sources: what is written, the snapshot, the standard of
`schema`, and what opentide ships. They merge key by key, and an earlier one wins. A finding about a column
MUST name the source it rests on.

`entity` fills in the `entities` map of a rule. 154 of the 162 columns that at least two of Microsoft's
public rules map always hold the same kind of entity.

### 5. `schema`

`schema` names a standard, and the class where the standard has classes: `ECS`, `ASIM::Authentication`,
`CIM::Endpoint.Processes`, `OCSF::Authentication`. It gives the dataset that standard's columns, types and
entities. opentide already ships all four.

- `schema` describes columns. It MUST NOT count as a statement that a record arrives.
- Google SecOps and Exabeam have one model of their own. `schema` on them is `visibility_schema_unknown`.
- When the snapshot has a column with another type than the standard, the snapshot wins, and
  `visibility_schema_differs` says so.

### 6. `[[detectors]]`

```toml
# visibility/detectors.toml
[[detectors]]
name = "Defender for Endpoint"
assets = ["Workstations", "Domain controllers"]

[[detectors]]
name = "GuardDuty"
assets = ["AWS accounts"]
records = { "Runtime Monitoring" = false }   # a plan we do not pay for

[[detectors]]
name = "Card fraud engine"                   # our own
description = "Scores every payment in the web shop"
assets = ["Web shop"]
records = { "Card testing" = true, "Account takeover" = true }
```

- `name` is a product opentide knows, or one of your own. `description` is required only for the second.
- `records` works as in a dataset, one level down: a name is an alert, or a plan that stands for its
  alerts. Every alert on opentide's list for the product counts as present unless `records` says otherwise. An
  alert that is not on the list is `cannot_say`, unless `records` has an entry for it.
- An alert is named `<product>::<alert>`, for example `GuardDuty::Impact:IAMUser/CostHarvesting`.
- A product with a schema of its own, such as an EDR, brings its tables and kinds of records. They count as
  declared on the platform that holds them, once that platform has a file. A user MUST NOT have to list them.
- The same data in a SIEM is a dataset of that platform, `logs-crowdstrike.fdr-*` in `elastic.toml`. The
  records keep their names.
- Of 17 EDR schemas we read, nearly all tell their kinds apart by one or two fields, and the others by the
  table.

### 7. What opentide ships

| List | Content |
|------|---------|
| Known datasets | The logs a known table, sourcetype or index pattern holds, its `kind`, and the event sets |
| Equal records | Records of different logs that say the same, and the fields that one of them lacks. A process start is `Windows Security::4688`, `Sysmon::1`, `DeviceProcessEvents` and `CrowdStrike::ProcessRollup2` |
| Products | Tables, kinds of records, plans, and alert names |

- For each alert opentide ships the name, the id, the plan, a link, and a description of one sentence where
  the vendor publishes one:

| The vendor | opentide ships |
|------------|----------------|
| Publishes a description, under a licence that allows copying | The sentence that says what the alert detects, with the licence and the source |
| Publishes a description, and its terms do not allow copying | One sentence in opentide's own words, written from what the alert detects and not by rewording the vendor's text |
| Publishes no description | None. opentide MUST NOT make one up from the name |

- Each description MUST say whose it is, the vendor's or opentide's. Hover, completion and the MCP server
  show that and the link.
- Text under a share-alike licence MUST stay in a data file of its own, under that licence.
- `opentide sync` MAY store the description that comes with an alert in the customer's own tenant. It then
  comes before the shipped one.
- A list that is not the vendor's own, or is known to be incomplete, MUST be marked so. A name that is not
  in a list MUST NOT be reported as wrong.
- Where a vendor publishes no list, `opentide sync` MAY read it from the tenant.

Lists for more than 30 products were read for this RFC. These come first, because their names or ids arrive
in a log, or because they are open source:

| Products | Alerts | Vendor's text | Our words | None |
|----------|-------:|--------------:|----------:|-----:|
| GuardDuty, Macie | 222 | 222, CC BY-SA 4.0 | | |
| Entra ID Protection, Defender for Cloud, Defender for Identity, Defender for Cloud Apps, Sentinel anomalies and Fusion, Microsoft 365 alert policies | 664 | 413, CC BY 4.0 | 251 | |
| Google Security Command Center, Google Workspace | 256 | 226, CC BY 4.0 | | 30 |
| Falco, Sublime Security | 1,551 | 1,551, Apache-2.0 and MIT | | |
| Vectra, Okta, Slack, Salesforce | 221 | | 221 | |
| Auth0, Box Shield | 13 | | | 13 |
| **Together** | **2,927** | **2,412** | **472** | **43** |

- Microsoft's 251 are newer than the last public, openly licensed copy of their page. Most are the new
  names of Defender for Identity (154), and the 48 alert policies have no such copy at all.
- For Defender for Endpoint, 621 names were collected from Microsoft's blog and documentation, about half of
  what exists. The blog gives no description for an alert, so these have none.
- CrowdStrike and SentinelOne publish no list. Cortex XDR and Elastic Defend publish one that opentide may
  not pass on ([question 2](#unresolved-questions)).

### 8. The four answers

For one record name, one platform, one tenant and one asset, a dataset or detector gives one of these:

| Answer | When | What it may cause |
|--------|------|-------------------|
| `yes` | The entry that decides says yes | |
| `no` | The entry that decides says no, for the kind or for a field that is needed | A finding on a rule |
| `not_declared` | The dataset says what it holds, and nothing in it is about this record | An approach waits for data |
| `cannot_say` | The dataset does not say what it holds, or neither opentide nor the workspace knows the name | "Not checked", never a finding |

- An asset that a dataset's `assets` leaves out is `not_declared` there.
- A workspace that declares no asset has a single unnamed one, and every dataset and detector covers it.
- Over several datasets, the first of `yes`, `cannot_say`, `no`, `not_declared` that occurs is the answer.
  For an approach the same holds over equal records. For a rule they do not count, because it reads the
  record it names.

An approach needs one record of each of its `data` entries. It has its data when that is certain on one
platform, tenant and asset, it waits for data when it is impossible, and otherwise opentide says that it
cannot say.

- A `data` entry without `logs` is `cannot_say`.
- When no single asset has every entry, opentide asks once more with the answers of all assets of the tenant
  together. The approach waits only when that is impossible too. Otherwise it is `cannot_say`: a process start
  on workstations and a Kerberos event on domain controllers are both there, but not from one asset.

We tested this with 38 approaches and four imaginary companies, against right answers written by hand
first from the vendors' documentation. 222 answers could be settled:

| What opentide compares | Wrongly "no data" | Wrongly "you have it" | Wrong |
|---|---|---|---|
| Exact names only | 42 | 3 | 45 |
| Also equal records | 2 | 15 | 17 |
| Also the field | 2 | 4 | 6 |
| Also `records`, as proposed | 2 | 1 | 3 |

We wrote both the list of equal records and the right answers, so this compares four designs. It does not
say how accurate opentide will be.

### 9. Checks

The [query checks](../specs/visibility.md#query-checks) of `visibility::1.0` stay, with their codes. They
read `name` and `columns` from the platform's file, and are still opt-in: a platform with no file is checked
as if nothing were declared. In a platform with a file, the tables of a declared detector count as declared.
The quick fix appends a `[[datasets]]` entry to the platform's file.

| Code | Level | When |
|------|-------|------|
| `visibility_two_layouts` | error | `visibility.toml` exists beside the folder, in one layer |
| `visibility_platform_unknown` | error | A `.toml` file is named after no platform, or lies in a subfolder |
| `unknown_key` | error | A key that its file or entry does not take, `[[datasets]]` in `detectors.toml` included |
| `visibility_dataset_duplicate` | error | Two entries of one file have the same name and can apply to the same tenant |
| `visibility_asset_unknown` | error | `assets`, or a list in `records`, names an asset that is not declared |
| `visibility_record_name` | error | A record name has an empty part, more than three parts, or a field after a set |
| `visibility_record_unknown` | info | opentide ships the log and does not know the kind |
| `visibility_schema_unknown` | error | `schema` names no standard or class, or the platform takes none |
| `visibility_entity_unknown` | error | `entity` names no entity or identifier |

The rest are lints of RFC 0048. The hook and the pipelines that opentide generates run `--strict`, where a
warning fails, and an `advisory` does not. A change to a visibility file, or a new opentide, must not break
the pull request of a rule that nobody touched. The first two are judged once for the workspace, in the
check `filenames`, and the others are in the check `queries`. A finding that rests on the snapshot alone is
never above `advisory`, whatever the level of its code ([RFC 0047](0047-visibility-check-and-sync.md)).

| Code | Group | Level | When |
|------|-------|-------|------|
| `visibility_legacy_file` | `hygiene` | `advisory` | A layer of the workspace has `visibility.toml` and not the folder. The message names the command that rewrites it |
| `visibility_schema_differs` | `hygiene` | `advisory` | The snapshot has a column with another type than the standard of `schema` |
| `rule_record_not_collected` | `reliability` | `advisory` | The answer is `no` for every kind the rule can match, over all assets and datasets it reads |
| `rule_record_unknown` | `reliability` | `advisory` | The rule compares the `kind` column with a value that is a near miss of a known kind |
| `rule_record_unseen` | `reliability` | `info` | The value is in no list and the snapshot has not seen it. Rare events look like this too |

A team that wants no blind rule in production writes this in `lint.toml`:

```toml
[[overrides]]
name = "no blind rules in production"
conditions = { status = ["PRODUCTION"] }
codes = { rule_record_not_collected = "error" }
```

- `rule_record_not_collected` is judged for each tenant the block deploys to, and reported once for each
  rule and platform. It MUST name the tenants where the rule is blind and the entry of `records` that says
  so. `not_declared` alone MUST NOT cause it.
- A rule **can match** a kind unless taking every event of that kind out of a trace never changes whether,
  when or on how many rows it alerts. A kind that an alert only shows does not count. opentide may count a
  kind too many, never one too few.
- A rule **needs** a field of a kind when taking out the events of that kind that lack the field never
  changes that either. In `CommandLine has "x" or NewProcessName endswith "y"` both fields are read and
  neither is needed. opentide MUST count a field as needed only where the query shows it: a comparison that
  an absent field fails, and that every match has to pass. Each needed field is asked for, and one `no`
  makes the answer `no`.
- A rule that alerts because events are missing is not blind. The lint judges only a rule that raises no
  alert on an empty trace. It does not find a rule that joins two kinds and lacks one of them.
- These are statements about `meaning` in [RFC 0045](0045-detection-mir.md), for every environment that
  `admits` allows. `decides` of `opentide-mir` answers them, as in RFC 0047. Its definition is
  by source and column, and does not say which kinds a filter leaves out, so they are requirements on it
  here, and not proved. When it gives no answer, the query does not limit
  the kinds, or the language does not lower yet, the lint says "not checked".
- `delay` feeds `schedule_gap` of RFC 0048, which finds a rule that looks back too little for late records.
  1,897 of 2,558 public scheduled Sentinel rules look back exactly as far as the time between two runs, so
  any record later than Sentinel's own five minutes can fall between them. `schedule_gap` MUST read only a
  written `delay`: the one in the snapshot is measured each night, and must not fail anyone's pull request.

### 10. Rewriting the file

`opentide migrate` rewrites `visibility.toml` into the folder, on request only. It is the first step of the
one migration that [RFC 0050](0050-objective-model-2.0.md#12-migration) describes, which writes all files or
none.

| `visibility::1.0` | `visibility::2.0` |
|---|---|
| `[[assets]]` | `assets.toml`, unchanged |
| `[[logsources]]` | `[[datasets]]` in `<system>.toml`, in the same order, without `system` |
| `[[detectors]]` | `detectors.toml`, unchanged. An entry whose name is close to a known product is listed for review |
| A log source on an EDR's own table | Stays, and is listed as no longer needed |

- The command MUST read its result back and compare it with the old file before it removes that file: the
  same assets, detectors, datasets, columns and links. It SHOULD keep comments.
- opentide keeps reading `visibility.toml` while the folder does not exist. The new keys work only in the
  folder.
- `data.logsources` of `objective::1.x` names a dataset: `<name>`, `<platform>::<name>` or
  `<platform>::<tenant>::<name>`, as today.

### 11. What must be proved

A wrong "no" sends people to look for a log they have, and a wrong "yes" hides a blind rule. Neither shows
in the output. The functions below pass the
[five rules](https://github.com/opentidehq/opentide/blob/development/.agents/skills/verus/SKILL.md) for a
proof in Verus, belong in the crate `opentide-visibility`, and MUST land with these contracts. They are written
against integers: names, sets and assets are interned before the call. Quantifier triggers are left out here.

**1. `records::answer`: an answer of `no` always has an entry behind it that says so.** For one dataset and
one asset. `says` is `true` for `true` and for a list that holds the asset. `known` is what
[section 3](#3-records) calls known.

```rust
pub enum Part { Whole, Set(u32), Kind(u32) }
pub struct Entry { log: u32, part: Part, field: Option<u32>, written: bool, says: bool }
pub struct Asked { log: u32, kind: u32, field: Option<u32> }

spec fn covers(sets: Seq<(u32, u32)>, e: Entry, q: Asked) -> bool {
    e.log == q.log && e.field is None && match e.part {
        Part::Whole => true,
        Part::Set(s) => sets.contains((s, q.kind)),
        Part::Kind(k) => k == q.kind,
    }
}
spec fn close(e: Entry) -> int {
    (match e.part { Part::Whole => 0int, Part::Set(_) => 1, Part::Kind(_) => 2 })
        + (if e.written { 3int } else { 0 })
}
spec fn closest(sets: Seq<(u32, u32)>, es: Seq<Entry>, q: Asked, e: Entry) -> bool {
    es.contains(e) && covers(sets, e, q)
        && forall|o: Entry| es.contains(o) && covers(sets, o, q) ==> close(o) <= close(e)
}
spec fn on_field(e: Entry, q: Asked) -> bool {
    e.log == q.log && e.part == Part::Kind(q.kind) && q.field is Some && e.field == q.field
}
spec fn field_missing(es: Seq<Entry>, q: Asked, e: Entry) -> bool {
    es.contains(e) && on_field(e, q) && !e.says
        && (e.written || !exists|o: Entry| es.contains(o) && on_field(o, q) && o.written && o.says)
}
spec fn answer_spec(sets: Seq<(u32, u32)>, es: Seq<Entry>, known: bool, q: Asked) -> Answer {
    if exists|e: Entry| field_missing(es, q, e) { Answer::No }
    else if exists|e: Entry| closest(sets, es, q, e) && e.says { Answer::Yes }
    else if exists|e: Entry| closest(sets, es, q, e) { Answer::No }
    else if known && es.len() > 0 { Answer::NotDeclared }
    else { Answer::CannotSay }
}
fn answer(sets: &[(u32, u32)], es: &[Entry], known: bool, q: Asked) -> (r: Answer)
    ensures r == answer_spec(sets@, es@, known, q)
```

Two lemmas state what the definition is for: `No` implies an entry of the same log with `!says`, and two
lists with the same entries in another order give the same answer.

For a name without a kind, `records::answer_log`:

```rust
spec fn some(es: Seq<Entry>, log: u32, written: bool, whole: bool, says: bool) -> bool {
    exists|e: Entry| es.contains(e) && e.log == log && e.field is None && e.written == written && e.says == says
        && (whole ==> e.part == Part::Whole)
}
spec fn log_spec(es: Seq<Entry>, known: bool, log: u32) -> Answer {
    if some(es, log, true, false, true) { Answer::Yes }
    else if some(es, log, true, true, false) { Answer::No }
    else if some(es, log, false, false, true) { Answer::Yes }
    else if some(es, log, false, true, false) { Answer::No }
    else if known && es.len() > 0 { Answer::NotDeclared }
    else { Answer::CannotSay }
}
fn answer_log(es: &[Entry], known: bool, log: u32) -> (r: Answer)
    ensures r == log_spec(es@, known, log)
```

**2. `records::settle`: the answer for an approach holds however the unknown ones turn out.** `needs[i]`
holds the answers for the records that would satisfy the `i`-th `data` entry.

```rust
spec fn fits(needs: Seq<Vec<Answer>>, world: spec_fn(int, int) -> bool) -> bool   // world(i, j) is true
    // where needs[i][j] is Yes, false where it is No or NotDeclared, and free where it is CannotSay
spec fn met(needs: Seq<Vec<Answer>>, world: spec_fn(int, int) -> bool) -> bool
    // each i has a j with world(i, j)

fn settle(needs: &[Vec<Answer>]) -> (r: Answer)
    requires needs@.len() > 0, forall|i: int| 0 <= i < needs@.len() ==> needs@[i]@.len() > 0
    ensures
        r != Answer::NotDeclared,
        r == Answer::Yes ==> forall|w| fits(needs@, w) ==> met(needs@, w),
        r == Answer::No ==> forall|w| fits(needs@, w) ==> !met(needs@, w),
        r == Answer::CannotSay ==> exists|a, b|
            fits(needs@, a) && met(needs@, a) && fits(needs@, b) && !met(needs@, b)
```

An approach without a `data` entry has no answer here, so nothing can call it ready by accident.

**3. `records::blind`: a rule is called blind only when every kind it can match is answered `no`.**
`kinds[k]` holds the answers for the `k`-th kind, on every asset and dataset that the rule reads in one
tenant. `join` also gives the answer over several datasets of [section 8](#8-the-four-answers).

```rust
spec fn joined(a: Seq<Answer>) -> Answer {
    if a.contains(Answer::Yes) { Answer::Yes }
    else if a.contains(Answer::CannotSay) { Answer::CannotSay }
    else if a.contains(Answer::No) { Answer::No }
    else { Answer::NotDeclared }
}
fn join(a: &[Answer]) -> (r: Answer)
    ensures r == joined(a@)
fn blind(kinds: &[Vec<Answer>]) -> (r: bool)
    ensures r <==> kinds@.len() > 0
        && forall|k: int| 0 <= k < kinds@.len() ==> joined(kinds@[k]@) == Answer::No
```

**4. `places::name` and `places::locate`: a value that is read as a record is found again under that
record's name, and under no other.** So a rule, the health check and a simulation mean the same events. A
`Place` is one line of the table of [section 3](#3-records), shipped or made from `records`.

```rust
pub struct Place { dataset: u32, value: Option<u32>, log: u32, kind: Option<u32> }   // no value: all of it
pub struct Held { place: usize, field: u32, column: u32 }                            // where a field is
pub struct Record { log: u32, kind: Option<u32>, field: Option<u32> }
pub struct Found { place: usize, column: Option<u32> }

spec fn called(ps: Seq<Place>, dataset: u32, value: Option<u32>, log: u32, kind: Option<u32>) -> bool {
    (exists|p: Place| ps.contains(p) && p.dataset == dataset && p.value == value)
        && forall|p: Place| ps.contains(p) && p.dataset == dataset && p.value == value
            ==> p.log == log && p.kind == kind
}
spec fn holds(p: Place, q: Record) -> bool { p.log == q.log && (q.kind is None || p.kind == q.kind) }
spec fn in_column(held: Seq<Held>, i: int, q: Record, column: u32) -> bool {
    exists|h: Held| held.contains(h) && h.place == i && q.field == Some(h.field) && h.column == column
}
fn name(ps: &[Place], dataset: u32, value: Option<u32>) -> (r: Option<(u32, Option<u32>)>)
    ensures match r {
        Some((log, kind)) => called(ps@, dataset, value, log, kind),
        None => forall|log: u32, kind: Option<u32>| !called(ps@, dataset, value, log, kind),
    }
fn locate(ps: &[Place], held: &[Held], q: Record) -> (r: Vec<Found>)
    ensures
        forall|i: int| 0 <= i < ps@.len() && holds(ps@[i], q) ==>
            exists|n: int| 0 <= n < r@.len() && r@[n].place == i,
        forall|n: int| 0 <= n < r@.len() ==> r@[n].place < ps@.len() && holds(ps@[r@[n].place as int], q)
            && match r@[n].column {
                Some(c) => in_column(held@, r@[n].place as int, q, c),
                None => forall|c: u32| !in_column(held@, r@[n].place as int, q, c),
            }
```

Two lines that call one value two things give it no name. The lemma `there_and_back` states the guarantee in
full: when `called(ps, dataset, value, log, kind)` holds for a kind, `locate` finds that dataset and value for
`log::kind`, and finds them for no other `log::kind`.

A model of these functions was written and proved with the Verus release opentide pins. Verus refused 17
versions with a planted mistake, among them "undeclared means no", "a rule without a kind is blind" and "the
first of two lines wins". Reading the files, and whether a shipped table is right, are not part of it.

Not to be proved, and why:

| Part | Reason |
|------|--------|
| Whether a rule looks back far enough | RFC 0048 proves `schedule_gap`. This RFC only gives it `delay` |
| Merging the four sources of a column | The merge of configuration layers is already proved. This MUST use it, not a copy. In `merge_layers` the later layer wins, so it gets the four in reverse order |
| Asking all assets together, and several needed fields | Both combine answers that are proved, by one short rule each. Tested row by row |
| `*` in a dataset's name | `glob_matches` is proved for a pattern and a text. For two patterns opentide tries both directions, and an overlap that neither finds is `cannot_say` |
| The rewrite of the old file | It reads and writes TOML through a library, which Verus cannot reach. The command compares its result with the old file at run time |
| Shipped lists, near misses, standards | They follow vendors or are a guess. Tests and samples hold them |

### 12. Affected files on acceptance

- `specs/visibility.md`: `visibility::2.0`, sections 1 to 10. The text of 1.0 stays for `visibility.toml`.
- `specs/configuration.md` and `specs/workspace.md`: the folder, and three schema files, one for each kind
  of file.
- opentide's `NOTICE`: each list of alerts, with its licence. AWS's descriptions get a data file and a
  licence file of their own.
- `specs/validation.md`: the codes of section 9. `lints/`: a catalogue entry and a page for each lint, and
  `schedule_gap` reads the folder.
- `specs/objects/objective-1.0.md` and `objective-1.1.md`: `data.logsources` names a dataset.
- `fixtures/`: a valid folder, one invalid file for each error, and one rewrite with its result.
- opentide: a new crate, `opentide-visibility`, for the functions of section 11 and those of RFC 0047. A
  host that passes the text of `visibility.toml` to the engine (the language server in a browser) passes the
  folder's files. The explorer, the VS Code extension and the skills name `logsources` and follow.

## Drawbacks

- opentide has to keep lists of logs, kinds and alerts up to date. A list that is behind gives "cannot say"
  or a missing completion, never a wrong "no".
- Every workspace rewrites one file.
- The vendors' descriptions add 330 KB of text, 80 KB compressed. 472 sentences have to be written by hand,
  and kept up to date.
- Vectra's, Okta's, Slack's, Salesforce's and some of Microsoft's lists are not openly licensed. opentide
  ships facts from them: names, ids and links. That is our reading of the terms and not legal advice.
- The right answer needs `records`, and nobody has to write it. A dataset that opentide does not know and
  that says nothing leaves its approaches at "cannot say".
- The checks on kinds wait for each language's lowering.

## Alternatives

- **One file.** A company with the tables of Microsoft's public rules would have about 2,000 lines in it,
  and opentide could not tell where an entry belongs.
- **One file for each dataset.** `WinEventLog:Security` and `logs-endpoint.events.*` are not valid file names
  on Windows.
- **Datasets in `platforms/<id>.toml`.** That file holds connections and credentials, and RFC 0047 opens pull
  requests on the visibility files.
- **One table for records and columns.** A column does not say which event fills it, and one column serves
  many events.
- **Listing what is missing.** It goes stale the day somebody adds a log.
- **MITRE's evaluations as a list of what a product catches.** They are results from a lab. For each of the
  four vendors we compared, 60 to 68 techniques were recognised in one step and not in another. MITRE has
  published no results by vendor since 2026.
- **Matching alerts by ATT&CK technique.** Many approaches share one technique. It may suggest an alert, and
  never counts as coverage.

## Unresolved questions

The folder, the form of its files, and the use of vendors' descriptions were open in the first draft. The
maintainer has agreed to them, so they are no longer listed.

1. **The 472 sentences of our own.** Position: a list ships as soon as its names are right, and a missing
   sentence does not hold it back.
2. **Cortex XDR and Elastic Defend.** Both lists are complete. The first site's terms forbid passing it on,
   and the second is under the Elastic licence. Position: ship neither until the vendor agrees.
3. **Names from MITRE's evaluations.** 37 alert names of Defender for Endpoint come only from there.
   Position: leave them out until MITRE's terms for that site have been read.
4. **Reading alert names from a tenant.** For CrowdStrike and SentinelOne this is known from the vendors'
   public examples and has not been tried. Position: try it before the spec promises it.

## References

- Issue: [specifications#335](https://github.com/opentidehq/specifications/issues/335)
- [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel): Microsoft's public rules, read on 23 December 2026
- Microsoft: [Windows security event sets](https://learn.microsoft.com/en-us/azure/sentinel/windows-security-event-id-reference), [ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- AWS: [GuardDuty finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html), [licence of its documentation](https://aws.amazon.com/terms/)
- Microsoft Learn: [terms of use](https://learn.microsoft.com/en-us/legal/termsofuse). Openly licensed copies: [entra-docs](https://github.com/MicrosoftDocs/entra-docs), [azure-docs](https://github.com/MicrosoftDocs/azure-docs), [ATADocs](https://github.com/MicrosoftDocs/ATADocs), [CloudAppSecurityDocs](https://github.com/MicrosoftDocs/CloudAppSecurityDocs)
- [ECS](https://www.elastic.co/docs/reference/ecs), [ASIM](https://learn.microsoft.com/en-us/azure/sentinel/normalization), [CIM](https://help.splunk.com/en/splunk-enterprise-security-8/common-information-model), [OCSF](https://schema.ocsf.io/)
- [Verus](https://github.com/verus-lang/verus)
- [Loghub](https://github.com/logpai/loghub): its OpenSSH log showed that `Facility` decides whether some rules on Sentinel's `Syslog` table see anything ([specifications#441](https://github.com/opentidehq/specifications/issues/441)). Paper: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448), ISSRE 2023
