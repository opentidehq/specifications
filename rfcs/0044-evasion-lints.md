# RFC 0044: Evasion lints

- **RFC:** 0044
- **Title:** Evasion lints: find the bypasses a detection query leaves open, in every query language
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-23
- **Accepted:** 2026-12-25
- **Extends:** question 1, adds `specs/evasion.md`
- **Spec:** [`specs/evasion.md`](../specs/evasion.md) 1.0 (new), with `fixtures/evasion/` and the pages of its lints. Where this RFC and the spec differ, the spec wins.
- **Related:** [RFC 0045](0045-detection-mir.md) (the detection MIR, which every lint here reads), [RFC 0040](0040-query-contracts.md) (contracts, the prover, and three of the codes used here)

## Summary

A detection rule can be correct, tested and still easy to walk around. The [Adversarial Detection
Engineering
framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework)
(ADE), by Nikolas Bielski and Daniel Koifman, sorts the ways into 17 classes. This RFC goes through all of them and says, for each, what opentide
reports, how it finds it, and at which level.

- **Each lint is written once, over the detection MIR.** No language has its own copy. The MIR is accepted and
  built ([RFC 0045](0045-detection-mir.md), in opentide 1.6.0), and all of opentide's query languages except YARA lower to it.
- **The level says how sure we are.** `error`: the rule cannot work. `warning`: the gap was real in most
  findings we read, and there is something to change. `info`: a question the query cannot answer, for the
  author or their coding agent to think through. It was worth asking in at least half of the findings we
  read.
- **A lint has to earn its place.** Five evasion patterns we looked for were right too rarely to report. They are
  not built, and the questions behind classes 3-02 and 3-05 go into the instructions for coding agents
  (section 4).
- **Proofs do not replace it.** A proof shows that a query matches its contract. For 8 of the 17 classes the
  contract would have the same gap, and a lint can ask about 5 of those. For the other 9, a proved contract
  can settle the question and silence the lint (section 5).
- **It is linting and nothing else.** No key of the rule model changes, and no ADE id or finding code enters
  a rule's fields.

| ADE | Class | Codes | Highest level |
|---|---|---|---|
| 1-01 | Substring manipulation | `command_text_exact_spacing` | info |
| 1-02 | Normalization asymmetry | `join_keys_cleaned_differently` | info |
| 2-01 | Other method or program | `alternative_missing`, `alternative_to_review` | info |
| 2-02 | Other version | `alternative_to_review` | info |
| 2-03 | Other location | `alternative_to_review` | info |
| 2-04 | Other file type | `alternative_to_review` | info |
| 3-01 | Process cloning | `program_name_only` | info |
| 3-02 | Aggregation hijacking | none | no lint |
| 3-03 | Timing and scheduling | `threshold_in_fixed_bins`, `schedule_gap` | warning |
| 3-04 | Event fragmentation | `one_event_needs_two_programs` | info |
| 3-05 | Lineage spoofing | none | no lint |
| 3-06 | Limit saturation | `limit_fillable`, `limit_not_written` | warning |
| 3-07 | Ambient execution context | none | no lint |
| 4-01 | Gate inversion | `exclusion_attacker_controlled`, `exclusion_to_review` | warning |
| 4-02 | Conjunction inversion | `count_has_upper_bound` | info |
| 4-03 | Incorrect expression | `query_never_matches`, `one_event_needs_two_programs` | error |
| 4-04 | Field mismapping and semantics | `kql_unknown_column`, `sigma_unknown_field`, both in opentide today | warning |

A companion page shows every class with its MIR and 104 examples: [Evasion lints for detection
rules](https://claude.ai/artifact/JBzEcf14cbZGPpPmspH5MJ).

## Motivation

### Why lint for this

Elastic's public rule *AWS EC2 Encryption Disabled* ends with this exclusion:

```text
and not user_agent.original: (*Terraform*)
```

The caller writes the user agent. Anyone who sends the word "Terraform" turns the rule off. The query is
valid, its tests pass and its results look right, so nothing tells the author. A reviewer who knows the
trick sees it in seconds, and nobody reviews thousands of rules that way.

A lint can, because the fault is in the shape of the query: an exclusion that every alert has to get past,
resting on a value the attacker chooses. The finding arrives while the rule is being written, in the editor,
in `opentide lint`, and through MCP for a coding agent.

### Is it useful?

The lints ran, as a prototype over the MIR, on every public corpus we have: 19,435 queries in 12 languages.
They come from Elastic, Sigma, Splunk, Microsoft Sentinel, CrowdStrike, Google SecOps, Falco, Datadog and five
smaller collections. Random samples of the findings were read for each language ([Evidence](#evidence)).

| Warning | Public queries it reports | Read last | Worth changing |
|---|---|---|---|
| `threshold_in_fixed_bins` | 326 | 47 | 43 (91%) |
| `exclusion_attacker_controlled` | 667 | 125 | 105 (84%) |

Warnings touch 12% of Elastic's rules, 8% of Splunk's, 7% of Sigma's and 5% of the KQL queries. A pull request
checks only the rules it changes, so an author sees one or two at a time.

`alternative_missing`, a rule that lists `powershell.exe` without `pwsh.exe`, is a note. It was worth changing in 47
of the last 65, or 72%, and a warning needs 80%.

`query_never_matches`, the one error, found six rules that can never alert, all in Google's archive of
deprecated rules. One of them, for renamed copies of PowerShell, asks that one field is `Windows PowerShell` and
also `Microsoft Corporation`. It raised no false alarm.

The other notes were worth asking in 73% to 86% of the findings we read last, except the looser lists of
alternatives and `limit_not_written`, where it was about half.

Five ideas for a note were worth it in 20% to 38% of the findings. They are not built.

A rule with no finding is not hard to evade. It has none of the faults these lints know.

### Why on the MIR

The alternative is to read each language's syntax tree. Exclusions, name lists and joins look different in
each, so every parser package would need code that finds them, and every lint would depend on all of it. The
MIR of RFC 0045 does that work once, for proofs and lints alike. It also records what a syntax tree does not
say:

| The MIR records | Classes that need it |
|---|---|
| Where a column came from: its lineage | 1-02, 3-03, 4-02 |
| Whether every alert has to pass a condition: its position | 1-01, 3-01, 4-01, 4-03 |
| What a test gives when the field is missing, and how it treats letter case | 1-01, 4-03 |
| Limits nobody wrote, with where they come from | 3-06 |
| The schedule and the query's own windows | 3-03 |
| Text the query compares with, in one form for every language | 2-01 to 2-04, 3-04 |

No class was found that needs the syntax tree. The MIR keeps the span of each part, so a finding still
points at the words the author wrote.

The cost was time: no lint could be built before the MIR was. It is built now, for every language of the table in
[Evidence](#evidence).

### Credit

The idea behind these lints is not ours. The [Adversarial Detection Engineering framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework)
describes how correct detection rules are evaded, sorts the bypasses into classes, and documents published rules
that have them. Nikolas Bielski wrote it, and maintains it with Daniel Koifman. It is Copyright (c) 2026 Nikolas
Bielski, under the MIT licence, and asks for attribution. We read it at commit `af5eb64` (2026-12-16).

From ADE we take the 17 classes with their numbers and names, some of them shortened, and the published bypasses that
we tested the lints on. The codes, levels, lists, measurements and the way each class is found on the MIR are opentide's.
The framework's authors have not reviewed them.

The credit stays with the lints: in [specs/evasion.md](../specs/evasion.md), on the page of each lint that comes from an
ADE class, and in the third-party notices of opentide.

## Detailed design

### 1. Affected specs

| Spec | Change |
|---|---|
| [`specs/evasion.md`](../specs/evasion.md) (new) | The 17 classes, how each lint is found, and how the lists are used |
| [`specs/linting.md`](../specs/linting.md) (RFC 0048) | Levels, groups, settings and the allow comment. The codes below are in its catalogue, in the group `evasion` |
| [`specs/validation.md`](../specs/validation.md) | The codes below, reported by the `queries` check of `opentide lint` |
| [`lints/catalogue.toml`](../lints/catalogue.toml) | Holds the codes. [`lints/pages/`](../lints/pages) has a page for each |

`query_never_matches`, `schedule_gap` and `limit_fillable` are RFC 0040's. This RFC changes one thing about
them: `query_never_matches` becomes an `error`, because a rule that can never alert is broken whatever its
author meant.

### 2. How a lint reads the MIR

A lint is a function to findings from a checked module, its profile, the catalogs and what its columns hold.
It MUST NOT read the query text or ask which language it came from. Every lint uses a few shared questions:

- **Does every alert have to pass this?** The position rules of [specs/mir.md](../specs/mir.md).
- **Can anything still pass if these comparisons fail?** Give each chosen test the outcome of a comparison
  that fails: `false`, or `true` when the test is `negated`. Give every other test all three outcomes: true,
  false and unknown. Then ask whether the filter can still be true. This is how the lint on program names
  works. A rule that only excludes names still passes, so it is not reported.
- **Can the attacker make this exclusion true alone?** Give each test on a field they write the outcome
  `true`, and every other test all three. Then ask whether the exclusion always holds.
- **Which field and which functions is this column made of?** Its lineage.

**An exclusion** is a condition that every alert has to get past and that says what must not be there: in the
outermost `all` of such a filter, a `not`, also around a `settle`, or a `negated` test; or the right side of an
`anti` join.

**What a column holds** comes with the module, from the same vendor schema the lowering used: `one` value or
`many`, and its type. A `$` column is `one`, and so is a count, a time or a number that a function returns.
`list` and `set` are `many`. Every other column is unknown. Tests are combined into "no value is left" only on a
`one` column, and by whole-number bounds only when its type is a whole number, a time or a duration. So
`event.type == "start" and event.type == "process"` is not reported on an ECS list, where both can be true.

**The system** of a filter is the one that a test every alert has to pass names, such as
`host.os.type == "windows"`. Otherwise it is the system of the source and of the fields it tests, when they agree.
When neither says, it is unknown, and a lint that is limited to a system stays silent.

**Which table a column comes from.** After a join, a column can be from either side, and the schemas decide.
When a column could be from either and no schema says, a lint that depends on it stays silent. It MUST NOT guess
the left side.

**A test on a computed column is the test it was computed from.** These three filters say the same, and a lint
MUST see the same exclusion in each:

```text
| where not(UserAgent contains "Terraform")
| extend tf = UserAgent contains "Terraform" | where tf == false
| extend tf = case(UserAgent contains "Terraform", 1, 0) | where tf == 0
```

Before any question is asked, a test that compares a column with a constant is replaced when the column is a
yes/no value, a `choose` between constants, or the position of one text in another. A `choose` goes on to the
next branch when its condition is unknown, so the third filter becomes `not settle(p)` and the second `not p`.
A threshold behind a label, such as `CASE(count > 10, "spray", "other")`, is found the same way.

**Filters in a row are one filter.** `where A | where B` is read as `A and B`, on where each column comes from, up to
the first node that changes which rows there are.

**A name in a pattern is tried, not compared.** Whether a test names `powershell.exe` is found by running it on
the name and on a full path that ends in it. So `/\\(powershell|cmd)\.exe$/i`, `powershell*` and `has "powershell"`
all count, and a missing member is only missing when no test of the filter accepts it.

**A value nobody chose is not a value.** A search parameter with a default, `null`, `-`, `unknown` and `n/a` are left out
of every question about text.

**A piece cut out of a text is not the text.** A host name taken from a command line by a pattern has the
command line in its lineage. A test that such a piece equals or ends in a value says nothing about what else the
attacker may write, so it is not a test on attacker text. A `contains` or `word` test on it still is.

A `box` gives no finding by itself, and a lint whose answer depends on one stays silent. A partly lowered query can
therefore miss findings and never invents one.

**An `open` condition is read every way.** The MIR writes one when the query's meaning hangs on something nobody gave,
such as whether an Elastic index keeps `user_agent.original` whole or cuts it into words. A lint MUST
count what every candidate can give, so a finding holds whichever one is true. Staying silent on every open condition would miss
*AWS EC2 Encryption Disabled* itself: 600 of Elastic's Kibana KQL rules hold one.

One exclusion in three languages gives the same test, up to `case` and `missing`:

```text
Kibana KQL   and not user_agent.original: (*Terraform*)
ES|QL        and not user_agent.original like "*Terraform*"
SPL          NOT user_agent.original="*Terraform*"
```

```json
{ "not": { "test": {"field": "user_agent.original"}, "op": "glob", "values": [{"const": "*Terraform*"}],
           "wildcards": "*", "case": "exact", "missing": false } }
```

### 3. The lists

What a query cannot say comes from five lists in opentide's `data/catalogs/robustness/`. Appendix A holds
all of them in full: 3,461 names, each set with a link to its source. A wrong row is fixed there for every
language.

| File | Holds | Size |
|---|---|---|
| `programs.toml` | programs that are one thing under several names, that start each other, or that do the same job | 184 sets, 938 names |
| `operations.toml` | audit events with the same effect: AWS, Entra, Azure, Microsoft 365, Google Cloud, Kubernetes, Okta, GitHub, Windows | 107 sets, 591 names |
| `places.toml` | folders, registry keys, file types and addresses that belong together | 42 sets, 494 names |
| `spellings.toml` | the ways to write one option or command: PowerShell's options and aliases, and the options of common tools | 517 forms |
| `fields.toml` | who writes each field: the attacker freely, by renaming, by taking over an account, or not at all | 921 fields, in 10 schemas |

#### How a set is used

A longer list does not make a better lint. When any member of a set was enough to ask about the others, the
lists spoke about 1,726 of 6,937 public rules, and much of it was noise: a rule on `rundll32.exe` is not a
rule about dumping LSASS. So a set has two columns and a relation.

- **`core`** holds the members a rule on this subject is expected to name. Only a missing `core` member
  gives a finding.
- **`also`** holds every other member we found. The finding lists them, and an agent can ask for them. They
  never cause one.

| Relation | Means | Speaks when the rule names |
|---|---|---|
| `same`, `swap` | one program under several names, or a drop-in replacement | one `core` member |
| `starts` | the first program starts the others, so a rule on the first misses a direct call | the first and none of the others |
| `link` | names that are links on Linux | one `core` member, in a field that holds the executable's path |
| `job` | different programs or calls for one job | at least two members and half of `core`, and at least 60% of the values in that condition belong to the set. Two names of one program count as one |

- A set applies only to the operating system or log it names.
- The PowerShell set gives `alternative_missing`, so that a team can raise it alone. Every other set gives
  `alternative_to_review`.
- The names of the program that starts and of its parent are compared apart. A list of parents gives `alternative_to_review` when it
  holds `powershell.exe` and another name, but not `pwsh.exe`, and no test fixes the parent's command.
- A name behind a longer fixed path, such as `TeamCity\jre\bin\java.exe`, is one product's own copy, and causes no finding.
- A condition on the original file name that covers a member counts as naming it.
- A set with `level = "lookup"` never gives a finding. An agent or the editor can ask for it, for example
  "which other shells does this system have?". 24 sets are of this kind.

`link` exists because of what Linux logs. On Debian, `sh`, `awk`, `vi` and `nc` point to `dash`, `mawk`,
`vim.basic` and `nc.openbsd`, and the path of the running file is the second name. In a log that holds the
resolved path, a rule that compares it with `/usr/bin/awk` never matches there.

#### How the lists were built, and how complete they are

1. **Imported** where a source is itself complete: PowerShell's option parser and alias table, the
   operations in the AWS SDK, and the Sysinternals downloads.
2. **Mined** from 7,024 public rules of Elastic, Sigma, Microsoft Sentinel and Splunk: which values do their
   authors list together? This is the check on the first step. Before it, our sets held 334 of the 546 most
   frequent pairs of program names. It showed us what we had forgotten, such as web servers, AI tools and
   `tshark`, and the sets now hold 488.
3. **Reviewed** one by one, with a source for each set, and measured on the same rules.

| List | Complete against | Not complete because |
|---|---|---|
| PowerShell options and aliases | PowerShell's source at `6460b24` | a profile can define more aliases |
| Sysinternals names | the download site on 2026-12-23 | |
| AWS operations | every AWS name exists in botocore at `c45cfef` | which calls have the same effect is our judgement |
| What a program can do | nothing of ours: LOLBAS, GTFOBins and LOOBins keep that list, and Appendix A.2 links to them | their licence does not let us ship a copy |
| Fields | 96% of the uses in exclusions of Elastic and Sigma rules, 72% of Splunk's, 27% of Sentinel's | most Sentinel and Splunk names are columns the query computes, which the lint follows to their source. The lists for CrowdStrike, Google, Falco, Datadog, SentinelOne and Exabeam hold the fields their public rules exclude on, and are shorter |
| Jobs, places, options of tools | nothing: there is no complete list of ways to do a job | an attacker can bring a program of their own |

No list can hold what an attacker brings or renames. A finding therefore says "these are known", never
"these are all".

**Keeping them current.** A nightly job compares the imported lists with their sources, repeats the mining,
and opens one pull request with the difference. A person or an agent decides on each new name. A row needs a
source, and a set that people allow more often than they fix moves to `lookup`.

**What a field is.** `fields.toml` gives each field two more columns. `role` says what it holds: a command line,
split arguments, a program's name or path, the parent's, the original file name, the creator, an operation, a
path, an extension, a host or a user. `system` is `windows`, `linux`, `macos` or empty. A list of sources gives
each source its system. Appendix A does not show these columns: they are filled in when the files are written.

**Licences.** LOLBAS, GTFOBins and LOOBins are GPL-3.0. opentide is EUPL-1.2 and this repository is CC BY
4.0, so neither can carry a copy of their lists. opentide links to them instead, and an agent that wants
"everything that can download a file" reads them there. 35 of our own sets are written by us and cite one of
the three as their source. Before the files ship, each of them gets the vendor's documentation as its
source, or goes. PowerShell (MIT) and botocore (Apache-2.0) allow the use made of them.

A field missing from `fields.toml` in an exclusion gives `exclusion_to_review`, which says that opentide
does not know who writes it.

### 4. The 17 classes

The names are ADE's, shortened. "Reports" and "Stays silent" name the fixtures each lint starts with. The
query text of each is on the companion page.

#### ADE1-01 Substring manipulation: info

The rule looks for a piece of text, and the attacker writes the same command differently. We ask for a
review when a Windows command-line literal has a space inside it. Windows keeps the text as typed, so a
second space breaks the match and the command still runs.

1. Find a text test on a raw command line that every alert has to pass.
2. Look for a space between two other characters in its value. A space inside quotes, a folder, a registry key
   or a fixed name such as `Remote Desktop Users` is part of the name, and is left out.
3. Stay silent when the text holds three spaces or more. It is then a whole command copied from one report.
4. Stay silent on `-k` with the name of a service group, and on `accepteula`: Windows and the tools write those themselves.
5. Stay silent when the same rule also tests the split arguments, or when the platform rebuilds the text
   from them, as Linux agents do.

**Reports:** Suspicious Child Process via Azure VM CustomScript Extension (EQL).
**Stays silent:** Suspicious Windows Powershell Arguments (EQL); Potential CVE-2025-32463 Sudo Chroot
Execution Attempt (EQL); Suspicious PowerShell Download (DLE-2026-00002) (Sigma).

**Limits.** It does not see string building, carets or encodings: every script-text rule would get the same
note. It speaks about 66 public queries, most of them Sigma's. 24 of the last 30 findings read were worth it.
The proofs of RFC 0040 can show one exact command that slips past, and that is a better finding than a
guess.

#### ADE1-02 Normalization asymmetry: info

Two halves of a query clean the same value in different ways, so equal values stop matching. We point at a
join whose two keys come from the same field but went through different functions, and list both.

1. Take each pair of keys in the join.
2. Follow each one back to the field it came from: its lineage.
3. Report when the field is the same and only one side was lower-cased, upper-cased or trimmed. Splitting
   and parsing give different values on purpose.
4. Stay silent on a field the source always writes in one case, such as a file hash in Defender.

**Reports:** Account Created and Deleted in Short Timeframe (KQL); Logon followed by a password reset (SPL);
The same mistake in ES|QL (ES|QL).
**Stays silent:** The same rule, as Microsoft ships it today (KQL).

**Limits.** It is rare. On 19,435 queries it finds one mistake, and that one is real, in a rule Microsoft
ships today: it lowers the address of an email link, joins it with a threat indicator that keeps its capitals,
and so misses that indicator. Before step 4 it also reported two file hashes.

#### ADE2-01 Other method or program: info

The rule names one tool, and another tool does the same job. We ask when a rule lists powershell.exe and
never pwsh.exe, because the two are the same shell. For looser pairs, such as wscript and cscript or curl
and wget, we only ask.

1. Collect every program name the query accepts, in any field that holds one. The parent's name does not count,
   nor does a full path that only one of the twins has, such as `...\WindowsPowerShell\v1.0\powershell.exe`, nor a rule
   on `-version 2`, which only the old one runs.
2. Compare them with the program lists. One name is enough for twins such as powershell.exe and pwsh.exe.
3. For tools that only share a job, ask when the rule already lists two or more of them and most of its list
   is about that job. One name alone says nothing about what the author wants covered.
4. Stay silent when the rule is limited to machines the author typed in, or that another query found. It is then a
   hunt on known machines.

**Reports:** Windows Script Executing PowerShell (EQL); Symbolic Link to Shadow Copy Created (EQL);
Suspicious Explorer Child Process (EQL); Suspicious Microsoft HTML Application Child Process (EQL).
**Stays silent:** Docker Socket Enumeration (EQL); Csc.EXE Execution Form Potentially Suspicious Parent
(Sigma).

**Limits.** PowerShell was worth changing in 47 of the last 65 findings, below the 80% a warning needs, and the other sets in 16 of 31.
Both are weakest on a rule that describes one known malware campaign or exploit: that malware runs what it runs, and
a wider list adds nothing. The MIR cannot see that, so the author answers with an allow comment. It only knows the names in its lists. Deleting shadow copies through COM instead of vssadmin leaves
no process at all, and no lint on the query can tell you that.

#### ADE2-02 Other version: info

The rule knows one version of an API, a path or a tool, and another version is in use. We ask when a rule
lists an old API call or a versioned path whose newer twin is in our sets.

1. Read the constants compared with an event name or a path.
2. Look them up in the versioned sets: old name, new name, since when.
3. Name the missing twin and link its documentation.

**Reports:** AWS RDS security group changes (DLE-2026-00004) (KQL); Persistence via PowerShell profile (EQL).
**Stays silent:** New access key, by name (SPL).

**Limits.** The names are complete against the AWS SDK. Which calls have the same effect is our judgement,
and new calls keep appearing.

#### ADE2-03 Other location: info

The rule watches one folder or registry key, and the same file works from another. We ask when a rule has
one half of a known pair of places: Program Files and its x86 twin, the machine and user Run keys, the
system and per-user cron folders.

1. Expand each path the query accepts into plain prefixes, so HKLM, HKEY_LOCAL_MACHINE and \REGISTRY\MACHINE
   are the same place.
2. Check whether the paired place is covered by any value.
3. Name the missing one.

**Reports:** Autostart through a Run key (KQL); New cron job (Sigma).
**Stays silent:** Startup or Run Key Registry Modification (EQL); Potential IIS Web Shell File Creation (EQL).

**Limits.** Low yield on a mature catalogue: four path checks hit between one and seven Elastic rules each,
and most of those were fine. It earns its place on new rules.

#### ADE2-04 Other file type: info

The rule lists some file extensions, and the attacker uses the next one. We ask when a list of extensions
has several members of a family and misses one that opens or runs the same way.

1. Collect the extensions a query accepts, from extension fields and from the end of file names.
2. Match them with families: archives, Office files with macros, scripts Windows runs on a double click.
3. Ask only when two or more of a family are present, since one alone is usually on purpose.

**Reports:** Ingress Transfer via Windows BITS (EQL); Sensitive File Access followed by Compression (EQL);
Macro document from the web (SPL).
**Stays silent:** Execution of a Downloaded Windows Script (EQL).

**Limits.** More members is not always better. A disk image or a shortcut may belong to another rule, and
only the author knows.

#### ADE3-01 Process cloning: info

The attacker copies a program, gives the copy a new name, and the rule stops seeing it. We ask when renaming
one program silences the whole rule, that program is one an attacker can bring or copy, and the event holds
something a rename doesn't change, such as the original file name on Windows.

1. Let every comparison with a program's name fail, and see whether anything can still pass.
2. Report only on the start of a process, and only when every name is in `programs.toml` as one a user can
   start. The system starts `lsass.exe`, `svchost.exe` and `spoolsv.exe`, and a renamed copy of those does
   nothing for an attacker.
3. Stay silent when the rule also requires a particular parent. The program's name is then one half of the
   pattern, and renaming the child is not the easy way out.
4. Stay silent when the name is part of a full path from the drive on, and when the rule is limited to given machines. In
   Defender, `InitiatingProcessFileName` in `DeviceProcessEvents` is the parent, and only that table records a start.
5. Look up which steadier field this log source has, and name it.

**Reports:** Disable Windows Firewall Rules via Netsh (EQL); Enumerating Domain Trusts via NLTEST.EXE (EQL);
Account Discovery Command via SYSTEM Account (EQL).
**Stays silent:** ETW Trace Evasion Activity (Sigma); Unusual Print Spooler Child Process (EQL); Potential
data transfer with cat (DLE-2026-00011) (EQL).

**Limits.** It speaks about 307 public queries, most of them Sigma's and Splunk's. 43 of the last 59 findings we read
were worth it. On Linux there is no original name to suggest, so it is limited to Windows.

#### ADE3-02 Aggregation hijacking: no lint

The attacker trains the rule first: one harmless run, and the real one is no longer new. A first-seen rule
that remembers only the host or the user has this gap. We looked for it and were right in 6 of 16: for most
of these rules, "first on this host" is exactly what the author wants to know.

The instructions for coding agents ask it when a first-seen rule is written: which harmless event would use
up the alert, and can the key also hold what was done?

**Examples:** AWS CLI Command with Custom Endpoint URL (Kibana KQL); Microsoft Build Engine Started by a
Script Process (Kibana KQL); AWS EC2 Instance Launched With User Data by Rare User (Kibana KQL).

**Limits.** A threshold that an attacker can stay under is not reported either. Every threshold can be
stayed under, and the right number is a decision, not a mistake.

#### ADE3-03 Timing and scheduling: warning

The attacker spreads the work out so that it falls between the rule's time windows. We warn when a threshold
counts inside fixed clock bins, where a burst across the edge is split in two, and when the look-back is too
short to hold the query's own window.

1. Find a group whose key is a time rounded down.
2. Check that a filter after it, or the alert's own trigger, compares a count with a minimum of 2 or more, also
   behind a label or an `if`. The size of a collected list counts too, such as `array_length(make_set(IP)) > 10`. A minimum of 1 loses nothing at the edge, and a count of the bins themselves is not one.
3. The group may be a `group` or the partition of a `window`: `arg_max(Timestamp, *)` lowers to the second.
4. Leave out a count that only builds an exclusion, on the right of an `anti` join.
5. For the schedule, compare its interval with its look-back and the query's own window.

**Reports:** Potential Password Spraying Attack via SSH (ES|QL); AWS Discovery API Calls via CLI from a
Single Resource (ES|QL); Privileged Accounts Brute Force (ES|QL); Password spray, from the Sentinel
repository (KQL); Runs hourly, looks back one hour (Rule file).
**Stays silent:** Outlook opened through COM (DLE-2026-00009) (EQL).

**Limits.** It speaks about 326 public queries, most of them a password spray
or a brute force. 43 of the last 47 read were real, with all 21 on the size of a list. A threshold behind a label is found too: of 12 read, 12 were
real, most of them brute-force and enumeration rules of Splunk and Elastic.

We say nothing about sequences with a short maxspan. 160 of
Elastic's 198 allow a minute or less, any of them can be outwaited, and the right length depends on what the
steps are.

#### ADE3-04 Event fragmentation: info

The rule wants the names of two programs in one event, but a pipe starts them as two events. We ask when one
event has to name two programs that normally run side by side, and suggest a sequence or an “or”.

1. Collect the words every alert needs in one command line.
2. Report when two of them are different known programs.
3. Stay silent when the process itself is a shell, or when one of the two takes a command as its argument, as
   `schtasks`, `wmic`, `sudo` and `powershell` do. One command line then holds both.

**Reports:** LSASS process reconnaissance (Sigma); Archive, then upload (SPL).
**Stays silent:** The same, asked of the shell (EQL); Web Server Spawned via Python (EQL).

**Limits.** It fires on none of the 19,435 queries. Without step 3 it fired on three, and was wrong each time. We
keep it because ADE documents a published rule with this mistake, and the note costs nothing until then.

#### ADE3-05 Lineage spoofing: no lint

On Windows a program can name any process as its parent, and the log believes it. A rule that stops working
once the parent is false rests on that. We looked for it on 94 Windows rules at Elastic, and 8 of the 25 we
read were worth the question. In the others the parent is the point of the rule and there is nothing to fix.

The instructions for coding agents ask it when a rule tests a parent: does this source record the process
that really started it, such as Elastic's `effective_parent`?

**Examples:** Conhost Spawned By Suspicious Parent Process (EQL); Bypass UAC via Event Viewer (EQL); Outlook
opened through COM (DLE-2026-00009) (EQL).

#### ADE3-06 Limit saturation: warning

A join or a group keeps only so many rows. The attacker floods it, and their own row is the one dropped. We
warn when the proofs of RFC 0040 show that one sender can fill a limit. Until then, and wherever they can't
tell, we note a cut the query never mentions.

1. Read the limits on joins, subsearches and groups.
2. Every limit in the MIR says where it came from: the rule, a default, or the engine.
3. Report the ones the author did not write, with the number. `arg_max` keeps one row because the author asked for
   the latest one, so it is not reported. A cut that only limits the result, with nothing but
   renaming and output after it, is not reported.
4. Three cuts matter: rows dropped before an inner join, one row kept per key when a later test reads a column
   of it, and a capped list when a later test could read what was cut. A list that is only shown, or that adds
   detail through a left join, loses no alert.

**Reports:** Rundll32 with no arguments and network traffic (SPL); Registry queries by reg.exe, from a
CrowdStrike sample (CQL); Failed logons, from a CrowdStrike sample (CQL); The same hunt, traffic outside
(SPL).
**Stays silent:** Sensors in reduced functionality (CQL).

**Limits.** This is the weakest note we keep. With step 4 it speaks about 40 Splunk rules and 28 CrowdStrike queries, and
8 of the 16 read were worth it. A subsearch over all processes or all traffic is cut at 50,000 rows, and an
author can narrow it. A lookup-sized one never gets there, and the query can't say which it is. A limit that only trims the output is not the problem here. ES|QL's 1,000 result rows are one, and the
note would sit on every ES|QL rule.

#### ADE3-07 Ambient execution context: no lint

The option the rule looks for sits in a config file or an environment variable, so the command line never
shows it. Nothing in the query says so. A lint would have to say “you read a command line” on every
command-line rule. This belongs in the instructions for your coding agent, as a question to ask when it
writes the rule.

1. There is no pattern to look for: the query is right about the event it reads.
2. ADE itself says the class is not settled.
3. What helps is a second rule on the effect: the connection, or the file.

**Examples:** Upload with curl (Sigma); Node.js with code injected by a variable (EQL); What to write next
to it (KQL).

**Limits.** If log sources start to record the environment, a lint could ask for that field by name.

#### ADE4-01 Gate inversion: warning

The rule has an exclusion, and the attacker can make it true. We warn when an exclusion rests only on text
or a path that the attacker writes. When it rests on a program's name, or on a field we can't place, we ask.

1. Take each exclusion that every alert has to get past.
2. Ask who writes the values it tests, from a catalog of fields. The table is part of the question:
   `InitiatingProcessFileName` is the parent in `DeviceProcessEvents` and the program itself in
   `DeviceNetworkEvents`.
3. Ask whether the test leaves the attacker room. A path does when the test does not fix its beginning:
   `has "\Symantec\"` accepts any folder of that name, `has "C:\Windows\"` does not. A host name does when the test
   does not fix its end: `has "microsoft.com"` accepts `microsoft.com.example.net`, and `endswith
   ".microsoft.com"` does not. A test on the whole command line leaves none.
4. A path under a folder that needs administrator rights, such as `:\Windows\System32\`, leaves no room, whatever the
   drive. Nor does the data of one fixed registry value.
5. An exclusion of an option alone, such as `--version` or `-verifystore`, is not reported. Who adds it runs a different
   command.
6. An exclusion of a program's name is not reported when the rule itself finds the program by its original name.
   "PowerShell, renamed" has to exclude `powershell.exe`. An import hash counts as an original name.
7. An exclusion that names what is acted on, such as a file, a registry key or an extension, is not reported as a program's
   name. Nor is one on a written file's path when the rule already fixes the program that writes, unless that program writes
   what someone else asks: a shell, a script host, or `svchost.exe`, which writes for BITS.
8. An exclusion that only corrects the match is not reported: `product` is searched and `csproduct` is left out. The
   excluded word contains the searched one inside a longer word, and holds no path.
9. A requested address that must equal or start with a value is not reported. Who changes it asks for something else.
10. Report when a combination the attacker controls is enough. One steady field in the same exclusion is
    enough to stay silent.

**Reports:** AWS EC2 Encryption Disabled (Kibana KQL); AWS RDS DB Snapshot Created (Kibana KQL); Ingress
Transfer via Windows BITS (EQL); Remote File Download via PowerShell (EQL); Potential Linux Tunneling and/or
Port Forwarding via SSH Option (EQL); At Job Created or Modified (EQL); Suspicious Lsass Process Access
(EQL); Creation of Hidden Shared Object File (EQL).
**Stays silent:** At Job Created or Modified (EQL).

**Limits.** The warning was right in 105 of the last 125 findings. The question about a program's name was right in 62 of 76,
up from 52 of 78 before steps 6 and 7 were complete. For
8 of the 20 true findings we read at Elastic, the event had no better field. The author can only accept the
gap. Exclusions on a parent or a single argument stay out: 256 rules have one, and using it takes another
trick first.

#### ADE4-02 Conjunction inversion: info

Every alert needs one more condition to hold, and the attacker can break it by adding noise. We ask when a
rule drops results whose count is too high, because the attacker can always add one more event.

1. Follow the tested column back to a count, a list or a set.
2. Report a condition that needs it to stay below or at a number. An exact number, and a count of the
   group's own key, are not reported. Nor is a count of different hosts: raising that one costs the attacker
   another host. Counting hosts instead of events is therefore the fix the note names.
3. Skip times and durations, which more events don't push the same way. Exclusions on raw fields are 4-01.

**Reports:** GKE Endpoint Permission Enumeration (ES|QL); GKE Anonymous Endpoint Permission Enumeration
(ES|QL); Web Server Potential Command Injection Request (ES|QL); Rare Connection to WebDAV Target (ES|QL).
**Stays silent:** Privileged Accounts Brute Force (ES|QL).

**Limits.** Rarity rules need an upper bound to work at all, so this stays a question. It speaks about 28
of Elastic's rules, 49 of its 174 hunting queries and 26 KQL queries. 65 of the 78 findings read were worth it.

#### ADE4-03 Incorrect expression: error

The logic is wrong before any attacker arrives: an “and” that should be an “or”, or a condition nothing can
meet. We report an error when no event can ever match. We ask when the logic is possible but unlikely.

1. Combine the tests every alert has to pass on one field, and see whether any value is left.
2. Only where the column holds one value (section 2). A list can equal two things at once.
3. Report the error only when no alert is possible at all. A rule that alerts when nothing arrives, such as a
   missing heartbeat, can alert without a row.
4. The prover of RFC 0040 later finds the harder cases, with the same code.

**Reports:** Logon success and failure (KQL); A filter that empties the rule (SPL); Exact match on mixed
case (ES|QL); Suspicious shell script download (DLE-2026-00016) (KQL).
**Stays silent:** PowerShell Suspicious Script with Screenshot Capabilities (Kibana KQL); Security Software
Discovery via Grep (EQL).

**Limits.** It finds six dead rules in 19,435 queries, and all six are real. They ask that one event has the
Sysmon ids 1 and 11, or that a command line equals `schtasks` and also equals `/change`. All six are in Google's archive of
deprecated rules. No rule in use had one: it is a mistake of drafts, and the one finding that should stop a merge. An exclusion of `root` or `SYSTEM` gets no
note: it was worth a change in 4 of 20.

#### ADE4-04 Field mismapping and semantics: warning

The field has another name, isn't filled, or doesn't mean what the author thought. No error, no alerts.
opentide already checks field names against each platform's schema, with `kql_unknown_column` and
`sigma_unknown_field`. We add nothing.

1. Every column a query reads is looked up in its table's schema.
2. A name the schema does not have is reported, with the nearest one it has.

**Reports:** A Sigma field with the wrong capital (Sigma); A column from another table (KQL).
**Stays silent:** AWS Access Token Used from Multiple Addresses (ES|QL); Potential REMCOS Trojan Execution
(EQL).

**Limits.** We tried two notes: a "not equal" that also drops events without the field, and an exact-case
match on a Windows name. Each was right to act on in 4 of 20, because the field is nearly always there and
its case nearly always the same. A contract catches both, with the event that was lost.

### 5. Lints and proofs

RFC 0040 will prove that a query does what its contract says. That does not make these lints obsolete, for
one reason: a proof compares the query with the contract, and the contract can have the same gap.

```text
spec      download(e): e is Process && e.process.name == "powershell.exe" && ...
ensures   exact(download)
```

A query for `powershell.exe` is proved against this, on every trace. An attacker who runs `pwsh.exe` passes
both. The 17 classes fall into three groups:

| Group | Classes | What a proof does |
|---|---|---|
| A proof settles it | 1-02, 3-03, 3-04, 3-06, 4-02, 4-03, 4-04 | The fault is in the query. Any contract that describes the behaviour is refuted, with a trace that shows the miss |
| A proof settles it if asked | 1-01, 3-01 | The contract has to name the evasion, with `robust_to(...)` |
| A proof cannot know | 2-01, 2-02, 2-03, 2-04, 3-02, 3-05, 3-07, 4-01 | The answer is not in the query or the contract: which programs do the same job, who writes a field, what an event leaves out |

Two of the most useful lints, on exclusions the attacker controls and on `pwsh.exe`, are in the last group.
So are 3-02, 3-05 and 3-07, which get no lint either: their questions go to the coding agent that writes the
rule.

So the two work together, under four rules:

1. **Lints read the contract too.** RFC 0040 lowers a contract's behaviours to the MIR. The lints MUST run
   on them as on a query, and point at the formula. This costs nothing extra to build.
2. **A proof silences the lint it settles.** When an obligation that answers a finding is `proved` or `refuted`
   at trust level `certified`, with no assumption, on that block and for every tenant of it, the finding is not
   reported. A refuted one is reported by the prover, with its trace, and the lint adds nothing.
3. **Anything less changes nothing.** `bounded`, `unknown` and `depends` leave the finding in place, also when
   they are `certified`. So does a proof that assumes something.
4. **A lint points at the missing question.** On a rule with a contract, `program_name_only` and
   `command_text_exact_spacing` give the `robust_to` obligation to add.

| Settled by | Codes |
|---|---|
| an `exact` or `catches` obligation of the block | `join_keys_cleaned_differently`, `threshold_in_fixed_bins`, `one_event_needs_two_programs`, `limit_fillable`, `limit_not_written`, `count_has_upper_bound`, `query_never_matches` |
| `robust_to(whitespace)` on the finding's field | `command_text_exact_spacing` |
| `robust_to(rename(...))` of the finding's field | `program_name_only` |
| nothing | every other code. `schedule_gap` is arithmetic and already exact |

| ADE | With a contract |
|---|---|
| 1-01 | A contract settles it only when it asks: `exact(B).robust_to(whitespace)`. The proof then finds a command that slips past, or shows there is none of that kind. |
| 1-02 | If the contract says the two events share a user, keys cleaned differently refute it, with a pair of events that should have joined. |
| 2-01 | A contract that names only `powershell.exe` is proved, gap included. The lint reads the contract as well, and asks the same question there. |
| 2-02 | The contract names the same old call as the query, so the two agree. Only the catalog knows there is a newer one. |
| 2-03 | A proof can cover two spellings of one path. It can't know that a second folder does the same job. |
| 2-04 | The contract lists the same extensions as the query, so the proof has nothing to object to. |
| 3-01 | A contract settles it only when it asks: `exact(B).robust_to(rename(process.executable))`. The note suggests that line on a rule that has a contract without it. |
| 3-02 | If the contract also says "first time on this host", an attacker who trained the rule is outside it, and the proof passes. |
| 3-03 | A burst across the edge of a bin refutes the contract, with the times. The strict form, `exact(B).strict()`, covers the schedule too. |
| 3-04 | A contract that describes the two processes refutes a query that wants both names in one event. |
| 3-05 | A proof takes the event as it was logged. It can't know that the parent in it was made up. |
| 3-06 | This is a proof's work from the start: whether one sender can fill the limit is what `limit_fillable` decides. |
| 3-07 | The event doesn't hold the option, so neither a proof nor a lint can see it. |
| 4-01 | The contract records the exclusion as a false positive, and the proof checks that it removes nothing else. Who can write the value is not in it. |
| 4-02 | A contract with no upper bound refutes a query that has one, with a count just above it. |
| 4-03 | Every contract gets a check that its behaviour can happen, and a query that never alerts misses all of it. |
| 4-04 | A missing field or another letter case refutes the contract, with the event that was dropped. Unknown field names stay with today's checks. |

For a rule with no contract, the lints are all there is. Contracts are optional, arrive rule by rule, and
come later than the MIR. The lints also answer while the author types, and need no contract to start from.

The build cost is small because most of it is shared. The MIR, its semantics, lineage and position exist for
the proofs anyway. What the lints add is the shared questions of section 2, the lists and one short pass per
code.

### 6. What Verus proves about the lints

A lint that is wrong costs trust: an `error` on a working rule blocks a release, and a false "nothing can
pass this" sends an agent to change a good query. The lints of this RFC and those of RFC 0040's section 12
go in one new crate, `opentide-lint`, above `opentide-mir` and below `opentide-analysis`. It uses `opentide-check`
for the verdict of a proof. It is proved in
full, under the rules of RFC 0040's section 16.

What a finding **claims** is proved. Whether it is **worth having** is not something a prover can say.

| Proved | Theorem |
|---|---|
| Can anything still pass? | If the answer is no, then for every row on which the chosen tests have the supposed outcomes, the filter is not true. The outcomes are the MIR's three: true, false, unknown |
| Can the attacker hide? | If the answer is yes, the exclusion is true on every such row, whatever the other tests give |
| Computed columns | The test that replaces one has the same outcome on every row, unknown included |
| `query_never_matches` | Reported only if no logs at all raise an alert. It is the one `error`, so it needs the strongest claim |
| Position and lineage | A condition said to stand before every alert does. A column's sources are all of its sources. Both are proved in `opentide-mir` and used here |
| Boxes and open values | A box is unknown to every question, and a finding holds in every reading of an `open` condition |
| Places | A finding's span is a span of the module, and lies inside the query |
| Allow comments | A comment removes findings of its own code at its own place, and no other (RFC 0048) |
| Proofs before lints | A finding is dropped for a proof exactly when rule 2 of section 5 says so |
| Every function | Ends, never panics, and gives the same findings in the same order for the same module, profile, catalogs and columns |

| Not proved | Held by |
|---|---|
| The rows of the catalogs | a source per row, review, and fixtures |
| Levels, and whether a finding is useful | reading samples (section 7) |
| Messages | fixtures, by code and place and never by wording |
| Reading the catalogs and `lint.toml` | tests: the code lives in `opentide-analysis` and hands over plain tables |
| That the MIR says what the query means | the proofs of the lowerings (RFC 0040, section 16) |

A lint whose claim is a shape and not a fact about rows, such as a group keyed on a rounded time, has a
smaller theorem: the shape it reports is in the module. Showing that the shape loses an attack is the
prover's work.

**The contracts.** `Filter` is the shape of a condition: a test, `not`, `settle`, `all`, `any`, or an `open` one with its
candidates. A `World` gives each test its outcome and each open question its answer, and `may` says which outcomes each test can have under the lint's assumption, for example "every
field the attacker writes is as they like".

```rust
pub enum Outcome { False, Unknown, True }
pub enum Filter { Test(usize), Not(Box<Filter>), Settle(Box<Filter>), All(Vec<Filter>), Any(Vec<Filter>), Open(usize, Vec<Filter>) }
pub ghost struct World { pub test: spec_fn(int) -> Outcome, pub answer: spec_fn(int) -> int }
pub struct May { pub f: bool, pub u: bool, pub t: bool }

/// The outcomes the filter can have, read off its shape.
pub open spec fn possible(p: Filter, may: Seq<May>) -> May decreases p, 0int {
    match p {
        Filter::Test(i) => if i < may.len() { may[i as int] } else { every() },
        Filter::Not(q) => may_not(possible(*q, may)),
        Filter::Settle(q) => may_settle(possible(*q, may)),                 // unknown becomes false
        Filter::All(v) => possible_all(v, v@.len() as int, may),            // folds may_and, from true
        Filter::Any(v) => possible_any(v, v@.len() as int, may),            // folds may_or, from false
        Filter::Open(_, v) => if v@.len() == 0 { every() } else { possible_open(v, v@.len() as int, may) }, // every candidate's outcomes together
    }
}
/// An outcome of the pair is possible when some outcome of each side gives it.
pub open spec fn may_and(a: May, b: May) -> May {
    May { f: a.f && some(b) || b.f && some(a), u: a.u && (b.u || b.t) || b.u && a.t, t: a.t && b.t }
}
pub open spec fn may_or(a: May, b: May) -> May { may_not(may_and(may_not(a), may_not(b))) }

pub fn outcomes(p: &Filter, may: &Vec<May>) -> (r: May)
    ensures r == possible(*p, may@);

/// A test on a computed column, as a test on what it was computed from (section 2). None: left as it is.
pub fn resolved(m: &Module, at: Place, cols: &Columns) -> (r: Option<(Place, Filter)>)
    requires well_formed(m@), is_test(m@, at),
    ensures r matches Some((below, w)) ==> forall|e: Env, run: Run, row: Tuple| admits(m@, e) && passes_through(m@, below, at, e, run, row)
        ==> eval_at(m@, w, below, e, run, row) == outcome_at(m@, at, e, run, row);

/// `possible` leaves nothing out. `eval` is the MIR's three-valued logic.
pub proof fn nothing_left_out(p: Filter, may: Seq<May>, row: World)
    requires agrees(row, may), ensures has(possible(p, may), eval(p, row));

/// query_dead_branch, program_name_only.
pub fn nothing_passes(p: &Filter, may: &Vec<May>) -> (r: bool)
    ensures r == !possible(*p, may@).t,
        r ==> forall|row: World| agrees(row, may@) ==> !(eval(*p, row) is True);

/// exclusion_attacker_controlled, exclusion_to_review: the exclusion holds, whatever the other tests give.
pub fn always_holds(p: &Filter, may: &Vec<May>) -> (r: bool)
    ensures r == (!possible(*p, may@).f && !possible(*p, may@).u),
        r ==> forall|row: World| agrees(row, may@) ==> eval(*p, row) is True;

/// The bounds on one column that holds one whole number leave no value.
pub fn no_value(lo: &Vec<i64>, hi: &Vec<i64>) -> (r: bool)
    ensures r <==> !exists|x: int| passes(x, lo@, hi@);

/// alternative_missing: members of a set's `core` that the rule leaves out, and only when it lists another one.
pub fn missing(core: &Vec<NameId>, listed: &Vec<NameId>) -> (r: Vec<NameId>)
    ensures
        forall|i: int| 0 <= i < r.len() ==> core@.contains(r[i]) && !lists(listed@, r[i]),
        r.len() > 0 ==> exists|j: int| 0 <= j < core.len() && lists(listed@, core[j]),
        (exists|j: int| 0 <= j < core.len() && lists(listed@, core[j]))
            ==> forall|j: int| 0 <= j < core.len() && !lists(listed@, core[j]) ==> r@.contains(core[j]);

/// threshold_in_fixed_bins: n - 1 events on each side of an edge reach the threshold n in no bin.
pub proof fn burst_unseen(n: int, w: int)
    requires n >= 2, w >= 2,
    ensures forall|k: int| counted(n, k, w) < n;
```

**A finding and a proof.** `Asks` is what an obligation is about, and `Settles` is a code's row in the table of
section 5.

```rust
pub enum Trust { Certified, Checked, Unchecked }
pub enum Ruling { Proved, Refuted, Depends, Bounded, Unknown }
pub enum Asks { Misses, Robust { change: u32, field: u32 }, Other }
pub enum Settles { Misses, Robust(u32), Never }
pub struct Finding { pub code: u32, pub block: u32, pub tenants: Vec<u32>, pub place: u32, pub field: u32, pub settles: Settles }
pub struct Verdict { pub block: u32, pub tenant: u32, pub asks: Asks, pub outcome: Ruling, pub trust: Trust, pub assumes: u32 }

pub open spec fn answers(a: Asks, f: Finding) -> bool {
    match f.settles {
        Settles::Misses => a == Asks::Misses,
        Settles::Robust(change) => a == Asks::Robust { change, field: f.field },
        Settles::Never => false,
    }
}
pub open spec fn closes(v: Verdict, f: Finding, tenant: u32) -> bool {
    v.trust == Trust::Certified && (v.outcome == Ruling::Proved || v.outcome == Ruling::Refuted) && v.assumes == 0
        && v.block == f.block && v.tenant == tenant && answers(v.asks, f)
}
pub open spec fn closed_for(f: Finding, vs: Seq<Verdict>, tenant: u32) -> bool {
    exists|i: int| 0 <= i < vs.len() && closes(vs[i], f, tenant)
}
pub open spec fn is_settled(f: Finding, vs: Seq<Verdict>) -> bool {
    f.tenants.len() > 0 && forall|t: int| 0 <= t < f.tenants.len() ==> closed_for(f, vs, f.tenants[t])
}
pub fn settled(f: &Finding, vs: &Vec<Verdict>) -> (r: bool)
    ensures r == is_settled(*f, vs@);

/// The findings that no proof settles, in the order they had.
pub open spec fn left(fs: Seq<Finding>, vs: Seq<Verdict>) -> Seq<Finding> decreases fs.len() {
    if fs.len() == 0 { Seq::empty() } else {
        let r = left(fs.drop_last(), vs);
        if is_settled(fs.last(), vs) { r } else { r.push(fs.last()) }
    }
}
pub fn unsettled<'a>(fs: &'a Vec<Finding>, vs: &Vec<Verdict>) -> (r: Vec<&'a Finding>)
    ensures r@.map_values(|f: &'a Finding| *f) == left(fs@, vs@);
```

**On the MIR.** `well_formed`, `admits`, `runs`, `rows` and `meaning` are RFC 0045's, in `opentide-semantics`.
Each claim is for every environment that `admits` allows.

```rust
/// query_never_matches: no logs raise an alert.
pub fn never_alerts(m: &Module, cols: &Columns) -> (r: bool)
    requires well_formed(m@),
    ensures r ==> forall|t: Trace, e: Env| admits(m@, e) && fits(t, cols@) ==> meaning(m@, t, e).len() == 0;

/// limit_fillable: one sender adds events, after which no choice of the engine keeps row `v`, which still reaches the limit.
pub proof fn filled(m: Module, at: Place, t: Trace, e: Env, k: int, v: Tuple, sender: Value) -> (more: Trace)
    requires well_formed(m), reported(m, at), admits(m, e), may_keep(m, at, t, e, k, v),
    ensures adds(t, more), sent_by(t, more, sender), reaches(m, at, more, e, k, v), !may_keep(m, at, more, e, k, v);

/// The whole pass, in the order of the catalogue and then of the module.
pub fn evasion(m: &Module, p: &Profile, c: &Catalogs, cols: &Columns) -> (r: Vec<Finding>)
    requires well_formed(m@), well_formed_catalogs(*c),
    ensures r@ == findings(m@, *p, *c, cols@), forall|i: int| 0 <= i < r.len() ==> is_node(m@, r[i].place);
```

- `fits` says that the logs hold in each column what section 2 took it to hold.
- `reported` holds only when the limit is a known number that cuts, the sender's rows can enter the group of `v`,
  and they can come before `v` in the order. A limit without an order is `limit_not_written`'s: the engine may drop
  the row, and nobody can show that it must.
- `findings` is the spec function that lists, code by code, what section 4 describes. It is the normative reading of
  section 4, so a reviewer compares one page of specification with it, not the code. The other `info` lints report a
  shape and get no theorem beyond `evasion`'s.
- A contract that only says "if reported, then" is met by a function that reports nothing. Each of those MUST also
  have a fixture on which it reports.

Allow comments and levels are proved once for all lints, in [RFC 0048](0048-linting.md), section 6.

**Tried** on opentide's pinned Verus, with no `assume` or `external_body`:

| Verified | Verified on a small model only | Not tried |
|---|---|---|
| `outcomes`, `nothing_left_out`, `nothing_passes`, `always_holds`, `no_value`, `missing`, `burst_unseen`, `settled`, `unsettled` | `resolved`, on a yes/no column and a `choose` of two constants; `filled`, on a limit over a list of rows; the order of `evasion`, with two lints | `never_alerts`, and `filled` and `evasion` on the MIR |

The planted mistakes were all refused, among them a missing field treated as false, a `bounded` proof that silences a
finding, one tenant's proof used for another, a name the rule already lists, and a `choose` rewritten as a plain `not`, which
loses the rows where its condition is unknown, and an `open` condition of which only the last candidate is read. With RFC 0048's functions, the
trial has 152 verified items and 66 mistakes refused.

`outcomes` treats two tests as independent, also when they read one field. It may then allow an outcome that cannot
happen. That can only lose a finding, never add one, which is the side to be wrong on.

### 7. Levels

Levels, groups and settings are [RFC 0048](0048-linting.md)'s. Every lint here is in the group `evasion`, so a
team can move all of them at once, or one, or only on some rules:

```toml
# .opentide/configurations/lint.toml
[codes]
program_name_only = "off"

[[overrides]]
name = "critical-rules"
conditions = { severity = ["Critical"] }
codes = { evasion = "warning" }
```

A code starts as a `warning` only when at least 20 random findings on public rules have been read, at least
80% were real, and its message says what to change. It starts as `info` when at least half of 20 were worth
the question, or of all of them where there are fewer. Below that there is no lint. A code that finds
nothing in public rules is `info` too, when a published mistake shows the need. A share is taken on findings the
lint was not tuned on, where there are any. A lint that falls below its bar moves down, as `alternative_missing` did. `error` is
for a rule that cannot work. `--strict` does not fail on `advisory` or `info`.

An `info` message asks one question and names the place. For a coding agent, the finding's `assumes` carries
what the lint assumed, such as "`user_agent.original` is written by the caller", so the agent can check that
before it changes the rule or allows the finding.

### 8. Allowing a finding

A finding that has been reviewed is allowed with RFC 0048's comment, on the line it points at or on the key
that
holds the query. The reason is required:

```yaml
query: |  # opentide:allow exclusion_attacker_controlled -- only the Terraform role can call this API
  event.action: "DisableEbsEncryptionByDefault" and not user_agent.original: (*Terraform*)
```

The rule model is untouched. Authors can still describe a gap in `fidelity.blind_spots` in their own words.
The lints neither read nor write it.

### 9. Fixtures

`fixtures/evasion/` holds one file per example of the lints' pages: the query, its module and the codes expected, an
empty list included. The implementation adds ADE's published examples and those of section 4. The same query in
two languages MUST give the same codes, unless the languages mean different things by it.

### 10. Implementation order

1. `opentide-lint` with the shared questions of section 2, proved from its first commit, and the lists of
   Appendix A. The fixtures are hand-written modules. This needs only `opentide-semantics` and `opentide-mir`.
2. The two warnings with evidence, and the error, in every language at once.
3. The notes. The prototype's findings on the public corpora are the list to compare with, and a difference is explained
   before a lint ships.
4. The questions of 3-02, 3-05 and 3-07 in the skills for coding agents
   ([opentidehq/skills](https://github.com/opentidehq/skills)).
5. What needs RFC 0040's prover: `limit_fillable`, the harder contradictions, and commands that slip past a
   text test.
6. When contracts arrive: the lints on their behaviours, and the rules of section 5 for dropping a finding.

Steps 1 to 4 wait for nothing: the MIR, its formal definition (`opentide-semantics`) and the lowerings are in opentide
1.6.0. They are booked for 1.7.0.

### 11. Security and confidentiality

A finding explains how to evade a rule. It MUST NOT be sent anywhere the rule itself is not. In CI it
appears in the job's log and annotations, which a public repository shows to everyone, as it does the rule.

## Drawbacks

- **A language that opentide does not lower has no lints.** Today that is YARA. A query that lowers only in part can
  miss findings.
- **Some notes have no fix.** For 8 of the 20 real exclusion findings, the event held no better field. The
  allow comment is the only answer there.
- **The lists need care.** They age, and someone has to review each night's difference. Whether an attacker
  controls a value depends on the attack. The lists take the common case.
- **Silence can be misread as safety.** The documentation and the summary of `opentide lint` have to say it
  is not.

## Alternatives

- **Read the syntax trees, through a small table of conditions each language fills in.** The prototype works
  this way. It duplicates what lowering does, and cannot see lineage, limits or missing fields without
  growing into a second MIR.
- **Record findings in the rule, as codes under `fidelity.blind_spots`.** It ties the rule model to the
  names of our lints, and a rule would change when a code is renamed.
- **Drop everything that is not a warning.** It keeps the output short, and hides questions a coding agent
  can answer well.
- **Keep the five notes that were right in 20% to 38% of findings, as `info`.** An agent can dismiss a wrong
  one. It also learns that the notes are mostly wrong, and then dismisses the good ones. The same questions,
  asked once while a rule is written, cost nothing on the rules where they do not apply.
- **Let a language model name the alternatives for each rule.** It gives a different list each time and
  cannot be measured. It is a good way to propose rows, which are then reviewed and sourced.
- **One code per ADE class.** The classes overlap: the exclusion in *Ingress Transfer via Windows BITS*
  falls under three. A code per fault gives one finding with one fix, and its documentation names the
  classes.
- **Wait for the prover and build no lints.** It would leave every rule without a contract unchecked, and
  the 5 classes only a lint can raise unasked.
- **Leave the lint code unproved.** Its core is small, has an exact meaning in the MIR, and fails in ways
  that look right. Those are the reasons opentide proves code elsewhere.
- **Have a language model review each rule.** It can use these findings, and it is not repeatable enough to
  replace them.

## Evidence

The prototype is scratch code and is not part of opentide. Nothing ran on a tenant, and one reader (Claude) judged
every sample from the rule text.

### After tuning

The lints of the round below were tuned, on the same 19,435 queries and the MIR as built today. The findings were split in
two halves by rule. The first tuning used one half. Then 284 findings of the other were read, a second tuning followed, and 171 more were read. One step
came from that last read, the import hash, and it removes one finding. While reading, it was not shown whether the old version, the new one or both had reported a finding.

| Finding | Queries before | After | Worth it before | After | Of these, read after the second tuning | Level |
|---|---|---|---|---|---|---|
| Threshold in fixed time bins | 305 | 326 | 31 of 35 | 43 of 47 | none | warning |
| Exclusion on text or a path the attacker writes | 628 | 667 | 66 of 84 | 105 of 125 | 31 of 39 | warning |
| `powershell.exe` without `pwsh.exe` | 140 | 139 | 49 of 67 | 47 of 65 | 21 of 29 | info, was a warning |
| A list of parents without `pwsh.exe` | 0 | 12 | | 4 of 5 | none | info, new |
| Exclusion on a program's name | 357 | 322 | 52 of 78 | 62 of 76 | 20 of 25 | info |
| Rests on a program's name, Windows | 322 | 305 | 43 of 64 | 43 of 59 | 21 of 29 | info |
| Other members of a set | 103 | 89 | 19 of 48 | 16 of 31 | 0 of 1 | info |
| Command text with an inner space | 85 | 66 | 25 of 39 | 24 of 30 | 10 of 12 | info |
| Count with an upper bound | 113 | 113 | 19 of 22 | 19 of 22 | 19 of 22 | info |

- **What reading every `open` condition added.** 45 Kibana KQL rules with the warning and 15 with the note on a program's
  name. All 60 were read: 40 and 14 were worth it. They are in the table's fifth column. Most of the 40 are one pattern, an AWS
  rule that excludes the word "Terraform" in the user agent.
- **What the tuning lost.** Among the 455 read, 11 findings that were worth it are no longer reported, against 44 that were not.
- **What did not improve.** The share of the exclusion warning on the findings it had before, and the note on a program's name, were already near what a query can tell. The
  wrong ones left are mostly rules on one named campaign, and exclusions whose reason is written only in a comment.
- **Weakest.** The looser sets stand just above half. They are the first to go if a later sample falls below it.
- `findstr.exe` joined the lists after this table, so that the pair `tasklist` and `findstr` of class 3-04 is known. On the same
  queries it adds two notes to `program_name_only`, 307 in all, and changes no other lint.
- `alternative_missing` was measured at 80% in the round below, on fewer findings. The larger sample did not hold that.

### On every public corpus, before tuning

Every public corpus we hold was lowered with opentide's own lowerings (`development` at `68b012de2`) and linted. 19,435
different queries: 170 more were refused by the lowering, and 18 lowered to a module that it could not finish.

| Corpus | Queries | With a warning | With only a note |
|---|---|---|---|
| Microsoft Sentinel and four KQL hunting collections | 4,088 | 207 (5%) | 125 (3%) |
| Elastic's rules: EQL, Kibana KQL, ES\|QL | 2,435 | 274 (11%) | 127 (5%) |
| Elastic's hunting queries | 174 | 20 (11%) | 54 (31%), most for looking at rare events |
| Sigma | 3,779 | 265 (7%) | 260 (7%) |
| Splunk security content | 2,260 | 201 (9%) | 168 (7%) |
| CrowdStrike: a community hub, and CrowdStrike's own samples | 191 and 2,411 | 8 and 16 | 17 and 23 |
| Google SecOps: rules in use, and its archive | 413 and 538 | 6 and 55 | 0 and 18 |
| Falco | 241 | 9 (4%) | 25 (10%) |
| Datadog | 2,878 | 2 | 0 |
| SentinelOne and Exabeam samples | 11 and 16 | 2 and 2 | 4 and 2 |

Datadog's queries and most of CrowdStrike's own are dashboards. They exclude little and name few programs, so they show
that the lints stay silent and not that they find anything.

| Finding | Queries | Read this round | Worth it | All rounds | Level |
|---|---|---|---|---|---|
| Exclusion on text or a path the attacker writes | 628 | 168 | 139 | 201 of 241 | warning |
| Threshold in fixed time bins | 305 | 40 | 39 | 96 of 105 | warning |
| `powershell.exe` without `pwsh.exe` | 140 | 62 | 48 | 76 of 95 | warning |
| Exclusion on a program's name | 357 | 45 | 36 | 81 of 108 | info |
| Rests on a program's name, Windows | 322 | 54 | 43 | 88 of 121 | info |
| Other members of a set | 103 | 68 | 41 | 130 of 193 | info |
| Count with an upper bound | 113 | 21 | 18 | 65 of 78 | info |
| Command text with an inner space | 85 | 50 | 35 | 40 of 56 | info |
| Rows cut before an inner join | 68 | 16 | 8 | 8 of 16 | info |
| The query can never alert | 6 | 6 | 6 | 6 of 6 | error |
| Join keys cleaned differently | 1 | 1 | 1 | 1 of 1, with step 4 | info |

- **What the reading changed.** Steps were added to eight classes in section 4, two Kubernetes sets moved to "Look
  up", and `rmmod` left the core of the kernel module set. Creating a certificate request can't be done with a patch,
  so the Kubernetes sets were worth it in 3 of 17.
- **Three findings were read again on fresh samples after the change:** the exclusion warning (47 of 52), and on Sigma the
  program's name (13 of 16) and the inner space (12 of 14). The other shares come partly from findings that led to a
  change.

#### Trying to get past the lints

99 small queries were written in ten languages: one fault per query, then the same fault written another way, and
harmless queries that look alike. The prototype got 22 of the first 83 wrong. The other 16 came with the tuning. One has no expected
answer, and of the other 98 it now gets 95 right.

| Tried | Result |
|---|---|
| The same exclusion in ten languages | Found in all ten |
| `not(...)`, a negated `or`, a list in a `let`, a regular expression, lower-casing first | Found |
| The exclusion moved into a yes/no column, a `case` or an `iff`, tested on the next line | Was missed. Found with "computed columns" in section 2 |
| `indexof(UserAgent, "Terraform") == -1` | Was missed. Found the same way |
| A threshold behind a label | Was missed. The fix found 20 more public rules, and the 12 read were real |
| `powershell` inside a pattern | Was missed. The fix found 54 more, and 23 of the 31 read were worth it |
| Two contradicting tests in two filters | Was missed. The fix found five of the six dead rules |
| An exclusion that also needs a role, `or` with a steady field, a heartbeat rule, a list field that equals two values | Silent, as it should be |

Three ways still get past, and no public query uses them:

- cutting the word out of the text and comparing the lengths;
- an `anti` join of the table with itself, where the exclusion is a filter on the right side;
- a CrowdStrike `case` that sets a field in each branch, which lowers to a `union`.

The lints are for authors who make a mistake, not for an author who hides one, so these are accepted.

### The first two rounds, on text

These ran over the syntax trees of opentide's parsers.

| Finding | Elastic, of 2,440 | Read, worth fixing or asking | Unseen KQL, of 3,928 | Read, worth it | Level |
|---|---|---|---|---|---|
| Exclusion on text or a path the attacker writes | 212 | 20 of 25 | 21 | 17 of 21 | warning |
| `powershell.exe` without `pwsh.exe` | 43 | 19 of 20 | 13 | 9 of 13 | warning |
| Threshold in fixed time bins | 53 | 17 of 20 | 148 | 40 of 45 | warning |
| Exclusion on a program's name | 73 | 21 of 25 | 18 | 14 of 18 | info: often no better field |
| Rests on a program's name, Windows | 75 | 19 of 25 | 33 | 15 of 22 | info |
| Count with an upper bound | 37 | 32 of 38 | 19 | 15 of 19 | info |
| Windows command text with an inner space | 6 | 5 of 6 | not run | | info |
| Two programs in one event | 0 | | 0 | | info: ADE's published example |
| Join keys cleaned differently | not run | | 7 | 0 of 7 | info, only on real lineage |
| A plain contradiction | 0 | | 0 | | error |
| First-seen key too broad | 16 | 6 of 16 | not run | | no lint |
| Rests on the parent, Windows | 94 | 8 of 25 | not run | | no lint |
| Privileged account excluded | 50 | 4 of 20 | not run | | no lint |
| `!=` drops events without the field (ES\|QL) | 43 | 4 of 20 | not run | | no lint |
| Exact letter case on Windows | 27 | 4 of 20 | not run | | no lint |

- The five rows without a lint are kept here with their results so that they can come back. Two were measured
  again on lowered queries and did no better ([below](#on-lowered-queries)).
- The unseen queries are 2,546 Sentinel rules and 1,382 hunting queries by four other authors. 160 more did
  not parse. No lint was changed to fit them, except where section 4 says what the reading taught.
- A missing twin or job member, from the lists, was worth it in 31 of 40 and 29 of 40 on the four rule sets
  below. On 801 unseen hunting queries that name a program, twins were right in 24 of 35 and jobs in 5 of
  10. Eight wrong twins came from one set and four wrong jobs from another. Both sets are corrected in
  Appendix A.

- The lists ran over 7,024 rules of Elastic, Sigma, Sentinel and Splunk that compare a program, operation,
  path or key. Without PowerShell, they speak about 353 rules (5%): 115 findings on jobs and 291 on twins.
  The samples were read before the last members were added.
- The rules of the other rows are Elastic's prebuilt package 9.6.6: 1,127 EQL, 863 Kibana KQL, 450 ES\|QL.
  They hold no SPL or CQL, so `limit_not_written` has no count.
- An earlier form of the spacing lint, without the limit to Windows and to inner spaces, hit 48 rules and
  was right in 7 of 20. Its misses led to both limits.
- With 20 to 25 findings in a sample, a true share can be some 15 points away.
- Samples were random over findings, and one rule can appear more than once.

### On lowered queries

The lints were written again over the MIR, as scratch code, and run on what opentide's KQL lowering
([opentidehq/opentide#4965](https://github.com/opentidehq/opentide/pull/4965)) makes of the unseen queries. All
3,928 that parse also lower. The table compares the same queries, read as text and lowered.

| Finding | Text | Lowered | Only lowered, read | Only text |
|---|---|---|---|---|
| Exclusion on text or a path the attacker writes | 21 | 46 | 25 of 27 real | 2 |
| Exclusion on a program's name | 18 | 34 | 10 of 20 worth asking | 4, of which 2 test a parent |
| Threshold in fixed time bins | 148 | 145 | 9, not judged | 12, of which about 10 had nothing to report |
| `powershell.exe` without `pwsh.exe` | 13 | 15 | 2 of 2 real | 0 |
| Count with an upper bound | 19 | 22 | 4, not judged | 1 |
| Join keys cleaned differently | 7 | 3 | 1 of 3 real | 7, all wrong |
| Rests on a program's name, Windows | 33 | 43 | 11 of 20, drawn from all 43 | not compared |
| A plain contradiction | 0 | 0 | | |

- **The rules in section 2 and class 4-01 were refined on these findings**, so the shares above are not a test
  on unseen queries. 13 of the 27 new exclusions come from one published hunting document.
- **Two of the five notes left out were measured again, and stay out.** A first-seen key was worth the question
  in 3 of 20, because most such joins look for idle accounts and not for first events. A privileged account that
  is excluded was worth it in 3 of 14. The other three were not run again: a KQL string is never missing, so
  `!=` drops nothing there, and the parent and letter case are still open.
- An application's name in a sign-in log was left out of this run. Three queries exclude one, and all three are
  overviews and not detections.
- A part that does not lower hides what stands before it. `FileProfile` is one in 60 places, and `KEEP` with a
  pattern in 84.

## References

- [Adversarial Detection Engineering
  framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework),
  Nikolas Bielski and Daniel Koifman, Copyright (c) 2026 Nikolas Bielski, MIT licence, read at commit `af5eb64` (2026-12-16)
- [Elastic prebuilt detection rules](https://github.com/elastic/detection-rules), Elastic License 2.0
- [RFC 0045](0045-detection-mir.md) and [specs/mir.md](../specs/mir.md): predicates, open values, lineage
  and position
- [RFC 0040](0040-query-contracts.md), sections 5, 11, 12 and 16
- [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS),
  [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io) and
  [LOOBins](https://github.com/infosecB/LOOBins), GPL-3.0, linked and not copied
- The unseen queries: [Bert-JanP](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules),
  [reprise99](https://github.com/reprise99/Sentinel-Queries),
  [FalconFriday](https://github.com/FalconForceTeam/FalconFriday),
  [SlimKQL](https://github.com/SlimKQL/Hunting-Queries-Detection-Rules)
- [PowerShell](https://github.com/PowerShell/PowerShell), MIT, and
  [botocore](https://github.com/boto/botocore), Apache-2.0
- [SigmaHQ rules](https://github.com/SigmaHQ/sigma), [Splunk security
  content](https://github.com/splunk/security_content) and [Microsoft
  Sentinel](https://github.com/Azure/Azure-Sentinel), read for the names their rules list together

## Appendix A: The lists in full

A set is written as its `core`, then what else is known. The number is how many members a rule must name
before the lint speaks. "Look up" marks a set that never gives a finding.

### A.1 Programs

| Set | System | When | Core | Also known |
|---|---|---|---|---|
| [PowerShell 5 and PowerShell 7](https://learn.microsoft.com/powershell/scripting/whats-new/migrating-from-windows-powershell-51-to-powershell-7). PowerShell 7 reports pwsh.dll as its original file name. ISE is the editor | Windows | swap, its own code, 1 | `powershell.exe` `pwsh.exe` | `powershell_ise.exe` `pwsh.dll` |
| [Windows Script Host, with and without a window](https://learn.microsoft.com/windows-server/administration/windows-commands/cscript) | Windows | same, 1 | `wscript.exe` `cscript.exe` | none |
| [net and the program it starts](https://learn.microsoft.com/troubleshoot/windows-server/networking/net-commands-on-operating-systems). net.exe starts net1.exe for most commands, and net1.exe can be called alone | Windows | starts, 1 | `net.exe` `net1.exe` | none |
| [Python on Windows](https://docs.python.org/3/using/windows.html) | Windows | same, 1 | `python.exe` `pythonw.exe` | `python3.exe` `py.exe` `pyw.exe` |
| [Python](https://docs.python.org/3/using/unix.html). A pattern such as python* covers them all | Linux | link, 1 | `python` `python3` | `python2` `python2.7` `python3.8` `python3.9` `python3.10` `python3.11` `python3.12` `python3.13` `python3.14` `pypy` `pypy3` |
| [Java, with and without a console](https://docs.oracle.com/en/java/javase/21/docs/specs/man/java.html) | Windows | same, 1 | `java.exe` `javaw.exe` | `javaws.exe` |
| [Node.js](https://packages.debian.org/stable/nodejs). Debian installs both names | Linux | Look up | `node` `nodejs` | none |
| [JavaScript runtimes](https://bun.sh/docs) | any system | job, 2 | `node` `bun` | `nodejs` `node.exe` `bun.exe` `deno.exe` `deno` |
| [App-V injector](https://lolbas-project.github.io/lolbas/Binaries/Mavinject/) | Windows | same, 1 | `mavinject.exe` | `mavinject32.exe` `mavinject64.exe` |
| [7-Zip](https://7-zip.org/download.html) | Windows | same, 1 | `7z.exe` `7za.exe` `7zr.exe` | `7zg.exe` `7zfm.exe` |
| [7-Zip](https://7-zip.org/download.html) | Linux | same, 1 | `7z` `7za` `7zr` | `7zz` `p7zip` |
| [RAR](https://www.win-rar.com/) | Windows | job, 2 | `rar.exe` `winrar.exe` | none |
| [Netcat on Windows](https://nmap.org/ncat/) | Windows | swap, 1 | `nc.exe` `ncat.exe` | `nc64.exe` `netcat.exe` |
| [Netcat](https://gtfobins.github.io/gtfobins/nc/) | Linux | swap, 1 | `nc` `ncat` `netcat` | `nc.traditional` `nc.openbsd` `netcat.traditional` `netcat.openbsd` `socat` `socat2` `busybox` |
| [Unix shells](https://gtfobins.github.io/#+shell). A list of shells that leaves out one the system has | Linux | Look up | `sh` `bash` `dash` `zsh` `ksh` | `ash` `mksh` `csh` `tcsh` `fish` `rbash` `busybox` |
| [macOS shells](https://support.apple.com/102360). macOS ships these seven | macOS | Look up | `sh` `bash` `zsh` | `dash` `ksh` `csh` `tcsh` |
| [vi and its family](https://wiki.debian.org/DebianAlternatives). vi and vim point to vim.basic or vim.tiny on Debian | Linux | link, 1 | `vi` `vim` | `vim.basic` `vim.tiny` `vim.nox` `vim.gtk3` `vimdiff` `view` `rvim` `rview` `ex` `nvim` `busybox` |
| [awk](https://gtfobins.github.io/gtfobins/awk/) | Linux | link, 1 | `awk` `mawk` `gawk` | `nawk` `original-awk` `busybox` `goawk` |
| [grep](https://www.gnu.org/software/grep/manual/) | Linux | Look up | `grep` `egrep` `fgrep` | `zgrep` `rg` |
| [C compilers](https://gtfobins.github.io/gtfobins/gcc/) | Linux | swap, 2 | `gcc` `cc` `clang` `g++` | `c89` `c99` `tcc` `clang++` `c++` |
| [Debian packages](https://manpages.debian.org/apt) | Linux | same, 1 | `apt` `apt-get` | `aptitude` `dpkg` |
| [Red Hat packages](https://docs.redhat.com/) | Linux | swap, 1 | `yum` `dnf` | `microdnf` `dnf5` `rpm` `zypper` |
| [Python packages](https://pip.pypa.io/) | Linux | same, 1 | `pip` `pip3` | `pipx` `uv` `easy_install` |
| [Node packages](https://docs.npmjs.com/) | any system | swap, 2 | `npm` `npx` `yarn` `pnpm` | `bun` `bunx` `corepack` |
| [Create a user](https://manpages.debian.org/adduser). adduser calls useradd on Debian. On Red Hat it is a link to it | Linux | swap, 1 | `useradd` `adduser` | `newusers` |
| [Remove a user](https://manpages.debian.org/deluser) | Linux | swap, 1 | `userdel` `deluser` | none |
| [Create a group](https://manpages.debian.org/addgroup) | Linux | swap, 1 | `groupadd` `addgroup` | none |
| [Add a user to a group](https://manpages.debian.org/usermod) | Linux | Look up | `usermod` `gpasswd` `adduser` | `groupmod` `vigr` |
| [Load or remove a kernel module](https://man7.org/linux/man-pages/man8/kmod.8.html). All of them are links to kmod on current systems | Linux | link, 1 | `insmod` `modprobe` `kmod` | `rmmod` `lsmod` `depmod` `modinfo` |
| [Manage services](https://man7.org/linux/man-pages/man1/systemctl.1.html) | Linux | job, 2 | `systemctl` `service` | `initctl` `rc-service` `chkconfig` `update-rc.d` |
| [Run a container](https://docs.podman.io/). podman and nerdctl take docker's arguments | Linux | job, 2 | `docker` `podman` `nerdctl` | `ctr` `crictl` `runc` `crun` `buildah` |
| [Kubernetes client](https://docs.openshift.com/) | any system | job, 2 | `kubectl` `oc` | `k3s` `k9s` `helm` |
| [Run as another user](https://man7.org/linux/man-pages/man8/runuser.8.html) | Linux | job, 2 | `sudo` `su` `pkexec` | `doas` `run0` `runuser` `sudoedit` `setpriv` |
| [Schedule a job](https://man7.org/linux/man-pages/man1/crontab.1.html) | Linux | job, 2 | `crontab` `at` `systemd-run` | `atd` `batch` `anacron` `fcrontab` |
| [Keep running after logout](https://man7.org/linux/man-pages/man1/setsid.1.html) | Linux | job, 2 | `nohup` `setsid` | `disown` `screen` `tmux` `daemonize` |
| [Print a file](https://gtfobins.github.io/#+file-read). GTFOBins lists 199 programs that can read a file | Linux | job, 3 | `cat` `more` `less` `head` `tail` | `tac` `nl` `od` `xxd` `strings` `nano` `vi` `grep` `fgrep` `egrep` `echo` `base64` `dd` `sed` `awk` `cut` `sort` `view` |
| [Edit a file](https://gtfobins.github.io/#+file-write) | Linux | job, 2 | `vi` `vim` `nano` | `emacs` `ed` `nvim` `pico` `joe` `micro` `mcedit` `sed` `tee` |
| [Encode or decode](https://www.gnu.org/software/coreutils/manual/) | Linux | job, 2 | `base64` `base32` `openssl` | `basenc` `base16` `base64plain` `base64url` `base64mime` `base64pem` `xxd` `uudecode` `uuencode` `python` `perl` |
| [Hex dumps](https://gtfobins.github.io/gtfobins/hexdump/) | Linux | job, 2 | `xxd` `hexdump` `od` | `hd` |
| [Delete a file](https://www.gnu.org/software/coreutils/manual/) | Linux | job, 2 | `rm` `shred` `unlink` | `srm` `wipe` `find` `truncate` |
| [Copy or move a file](https://www.gnu.org/software/coreutils/manual/) | Linux | job, 2 | `cp` `mv` | `rsync` `install` `dd` `ln` |
| [Copy to or from another host](https://gtfobins.github.io/#+upload) | any system | job, 2 | `scp` `sftp` `rsync` | `ftp` `lftp` `tftp` `smbclient` `rclone` `curl` `croc` `wormhole` |
| [Change the host firewall](https://wiki.nftables.org/) | Linux | job, 2 | `iptables` `nft` `ufw` `firewall-cmd` | `ip6tables` `iptables-legacy` `iptables-nft` `iptables-restore` `ebtables` `ipset` |
| [Read or clear logs](https://man7.org/linux/man-pages/man1/journalctl.1.html) | Linux | job, 2 | `journalctl` `dmesg` `last` | `lastb` `who` `w` `utmpdump` `lastlog` |
| [Network configuration](https://man7.org/linux/man-pages/man8/ss.8.html). ip and ss replace ifconfig, route and netstat, which newer systems do not install | Linux | job, 2 | `ifconfig` `ip` `route` `netstat` `ss` | `arp` `hostname` `nmcli` `networkctl` `resolvectl` |
| [Who am I](https://www.gnu.org/software/coreutils/manual/) | Linux | job, 2 | `whoami` `id` `groups` | `who` `w` `logname` `users` |
| [List processes](https://man7.org/linux/man-pages/man1/ps.1.html) | Linux | job, 2 | `ps` `top` `pgrep` | `htop` `pstree` `pidof` `lsof` `btop` |
| [Scan a network](https://nmap.org/) | any system | job, 2 | `nmap` `masscan` `zmap` | `nc` `ncat` `rustscan` `fping` `hping3` `naabu` `arp-scan` `nbtscan` `ipscan` |
| [Change file attributes or rights](https://man7.org/linux/man-pages/man1/chattr.1.html) | Linux | job, 2 | `chmod` `chown` | `setfacl` `setcap` `chgrp` `install` `chattr` |
| [Trace or read another process](https://gtfobins.github.io/gtfobins/gdb/) | Linux | job, 2 | `gdb` `strace` | `ltrace` `gcore` `lldb` `bpftrace` `rr` |
| [Web server processes](https://github.com/elastic/detection-rules). From the longest lists in Elastic's web shell rules | Linux | job, 3 | `nginx` `httpd` `apache2` `caddy` `lighttpd` `php-fpm` | `php-cgi` `php-fcgi` `lsphp` `litespeed` `uwsgi` `gunicorn` `uvicorn` `hypercorn` `daphne` `waitress-serve` `unicorn` `puma` `frankenphp` `node` `java` `tomcat` `catalina.sh` `varnishd` `haproxy` `traefik` `apache` `openresty` `lswsctrl` `httpd.worker` `starman` `mongrel` `mongrel_rails` `rails` `thin` `resin` `yaws` `webfsd` `hiawatha` `cherokee` `h2o` `tornado` `twistd` `sw-engine-fpm` `boa` `jetty` `flask` `php-cgi.cagefs` `roadrunner` `unitd` |
| [Web server processes](https://github.com/elastic/detection-rules) | Windows | job, 2 | `w3wp.exe` `httpd.exe` `nginx.exe` `php-cgi.exe` `tomcat.exe` | `php.exe` `php-win.exe` `caddy.exe` `java.exe` `javaw.exe` `node.exe` `tomcat8.exe` `tomcat9.exe` `tomcat10.exe` `iisexpress.exe` `ws_tomcatservice.exe` `umworkerprocess.exe` `lighttpd.exe` `frankenphp.exe` `phpdbg.exe` `roadrunner.exe` `unitd.exe` `openresty.exe` `traefik.exe` `arcsoc.exe` |
| [Script languages](https://gtfobins.github.io/#+reverse-shell) | any system | job, 2 | `python` `perl` `ruby` `php` | `python3` `lua` `node` `tclsh` `awk` `julia` `deno` `bun` `jrunscript` `jjs` `osascript` |
| [Programs that open a reverse shell](https://gtfobins.github.io/#+reverse-shell) | Linux | job, 2 | `nc` `ncat` `netcat` `socat` | `bash` `python` `perl` `php` `ruby` `busybox` `gawk` `go` `jjs` `jrunscript` `julia` `lua` `node` `openssl` `tclsh` `telnet` `zsh` `code` `socket` |
| [Download a file](https://gtfobins.github.io/#+download) | Linux | job, 2 | `curl` `wget` | `aria2c` `ftp` `tftp` `scp` `sftp` `smbclient` `lwp-download` `openssl` `nc` `socat` `whois` `finger` `python` `perl` `php` `ruby` `node` `lua` `julia` `jrunscript` `jjs` `busybox` `httpie` `axel` `yum` `apt-get` `dpkg` `git` |
| [Send a file out](https://gtfobins.github.io/#+upload) | Linux | job, 3 | `scp` `rsync` `sftp` `ftp` | `curl` `wget` `tftp` `smbclient` `nc` `socat` `openssl` `busybox` `python` `perl` `php` `ruby` `node` `whois` `finger` `restic` `rclone` `tailscale` `kubectl` `aws` `gsutil` `azcopy` |
| [Capture network traffic](https://attack.mitre.org/techniques/T1040/) | any system | job, 2 | `tcpdump` `tshark` `dumpcap` | `wireshark` `ngrep` `ettercap` `bettercap` `pktmon.exe` `netsh.exe` `windump.exe` |
| [SSH server processes](https://www.openssh.com/releasenotes.html). OpenSSH 9.8 moved each session into sshd-session | Linux | job, 2 | `sshd` `sshd-session` | `sshd-auth` `dropbear` |
| [Chat programs](https://github.com/SigmaHQ/sigma) | any system | job, 2 | `teams.exe` `slack.exe` `discord.exe` | `ms-teams.exe` `msteams.exe` `zoom.exe` `telegram.exe` `whatsapp.exe` `signal.exe` `webex.exe` `skype.exe` |
| [Windows processes that only the system starts](https://learn.microsoft.com/sysinternals/resources/windows-internals) | Windows | job, 3 | `smss.exe` `csrss.exe` `wininit.exe` `winlogon.exe` `services.exe` `lsass.exe` | `lsaiso.exe` `svchost.exe` `fontdrvhost.exe` `dwm.exe` `logonui.exe` `userinit.exe` `spoolsv.exe` `taskhostw.exe` `wermgr.exe` |
| [Terminals and shells](https://learn.microsoft.com/windows/terminal/) | Windows | job, 2 | `cmd.exe` `powershell.exe` `pwsh.exe` | `wt.exe` `windowsterminal.exe` `openconsole.exe` `conhost.exe` `powershell_ise.exe` `bash.exe` `wsl.exe` |
| [Stop a process](https://man7.org/linux/man-pages/man1/pgrep.1.html) | Linux | job, 2 | `kill` `pkill` `killall` | `killall5` `skill` `xkill` `fuser` `systemctl` `busybox` |
| [Search for files](https://man7.org/linux/man-pages/man1/find.1.html) | Linux | job, 2 | `find` `locate` | `mlocate` `plocate` `grep` `egrep` `fgrep` `rg` `fd` `ls` `tree` `whereis` `which` |
| [Encrypt with GnuPG](https://www.gnupg.org/documentation/manuals/gnupg/) | any system | link, 1 | `gpg` `gpg2` | `gpg.exe` `gpg2.exe` `gpgsm` |
| [sh](https://wiki.debian.org/Shell). sh is dash on Debian and Ubuntu, bash on Red Hat and busybox on Alpine | Linux | link, 1 | `sh` `dash` | `bash` `busybox` |
| [nc](https://wiki.debian.org/DebianAlternatives). nc points to nc.openbsd or nc.traditional on Debian and to ncat on Red Hat | Linux | link, 1 | `nc` `ncat` | `nc.openbsd` `nc.traditional` `busybox` |
| [Shut down](https://man7.org/linux/man-pages/man8/reboot.8.html). All of them are links to systemctl under systemd | Linux | Look up | `reboot` `shutdown` `poweroff` `halt` `systemctl` | `init` `telinit` |
| [iptables](https://wiki.debian.org/nftables). iptables points to xtables-nft-multi | Linux | Look up | `iptables` `xtables-nft-multi` | `xtables-legacy-multi` `iptables-nft` `iptables-legacy` |
| [Compilers](https://wiki.debian.org/DebianAlternatives). gcc points to a file with the architecture and version in its name | Linux | Look up | `gcc` `cc` | `x86_64-linux-gnu-gcc-*` `aarch64-linux-gnu-gcc-*` `clang-*` |
| [Alpine and small containers](https://busybox.net/downloads/BusyBox.html). One file does the work of hundreds of commands. The path in the log is /bin/busybox for all of them | Linux | Look up | `busybox` | `sh` `ash` `wget` `nc` `vi` `awk` `cat` `cp` `mv` `rm` `ls` `ps` `chmod` `chown` `crontab` `nohup` `base64` `xxd` `tar` `gzip` `unzip` `find` `grep` `sed` `telnet` `tftp` `ftpget` `httpd` |
| [Download a file](https://www.loobins.io/binaries/nscurl/). nscurl adds no quarantine flag | macOS | job, 2 | `curl` `nscurl` | `osascript` `python3` `ruby` `perl` `php` `swift` `wget` `scp` `sftp` |
| [Create or change a user](https://www.loobins.io/binaries/sysadminctl/) | macOS | job, 2 | `dscl` `sysadminctl` `dseditgroup` | `dscacheutil` `pwpolicy` `createhomedir` |
| [Read passwords](https://www.loobins.io/binaries/security/) | macOS | job, 2 | `security` `osascript` | `sqlite3` `dscl` `sysadminctl` |
| [Load an agent or a daemon](https://www.loobins.io/binaries/launchctl/) | macOS | job, 2 | `launchctl` `osascript` | `sfltool` `defaults` `plutil` `PlistBuddy` `crontab` |
| [Edit a plist](https://www.loobins.io/binaries/defaults/) | macOS | job, 2 | `defaults` `plutil` `PlistBuddy` | `sed` `cp` `python3` |
| [Take a screenshot](https://www.loobins.io/binaries/screencapture/) | macOS | job, 2 | `screencapture` `osascript` | `ffmpeg` `swift` |
| [Turn off Gatekeeper](https://www.loobins.io/binaries/xattr/) | macOS | job, 2 | `spctl` `xattr` | `csrutil` `tccutil` `profiles` |
| [Pack files](https://www.loobins.io/binaries/ditto/) | macOS | job, 2 | `zip` `ditto` `tar` | `hdiutil` `7z` `rar` `gzip` |
| [System information](https://www.loobins.io/binaries/system_profiler/) | macOS | job, 2 | `system_profiler` `sw_vers` `sysctl` | `ioreg` `uname` `hostinfo` `scutil` |
| [Download a file](https://lolbas-project.github.io/#/download). LOLBAS lists 59. mshta, msiexec and regsvr32 fetch and run in one step | Windows | job, 2 | `certutil.exe` `bitsadmin.exe` `curl.exe` | `wget.exe` `powershell.exe` `pwsh.exe` `certreq.exe` `certoc.exe` `desktopimgdownldr.exe` `esentutl.exe` `expand.exe` `extrac32.exe` `finger.exe` `ftp.exe` `tftp.exe` `hh.exe` `ieexec.exe` `imewdbld.exe` `installutil.exe` `ldifde.exe` `makecab.exe` `diantz.exe` `mpcmdrun.exe` `mshta.exe` `msiexec.exe` `msxsl.exe` `msedge.exe` `printbrm.exe` `presentationhost.exe` `replace.exe` `xwizard.exe` `winget.exe` `appinstaller.exe` `cmdl32.exe` `configsecuritypolicy.exe` `squirrel.exe` `update.exe` `wsl.exe` `excel.exe` `winword.exe` `powerpnt.exe` |
| [Run a DLL](https://lolbas-project.github.io/#/execute) | Windows | job, 2 | `rundll32.exe` `regsvr32.exe` | `control.exe` `odbcconf.exe` `mavinject.exe` `regasm.exe` `regsvcs.exe` `installutil.exe` `msiexec.exe` `certoc.exe` `xwizard.exe` `verclsid.exe` `register-cimprovider.exe` `rasautou.exe` |
| [Run a script file](https://lolbas-project.github.io/#/execute) | Windows | job, 2 | `wscript.exe` `cscript.exe` `mshta.exe` `powershell.exe` `cmd.exe` | `pwsh.exe` `regsvr32.exe` `msxsl.exe` `wmic.exe` `cmstp.exe` `scriptrunner.exe` `hh.exe` `bash.exe` `wsl.exe` `python.exe` `node.exe` |
| [.NET tools that run code](https://lolbas-project.github.io/#/awl%20bypass). regasm and regsvcs take the same assembly | Windows | swap, 1 | `regasm.exe` `regsvcs.exe` | `installutil.exe` `msbuild.exe` `csi.exe` `rcsi.exe` `dnx.exe` `aspnet_compiler.exe` `microsoft.workflow.compiler.exe` `addinprocess.exe` `addinprocess32.exe` |
| [Compile code](https://lolbas-project.github.io/#/compile) | Windows | job, 2 | `csc.exe` `vbc.exe` `jsc.exe` | `ilasm.exe` `msbuild.exe` `cvtres.exe` `fsi.exe` `dotnet.exe` |
| [Start a program through another one](https://lolbas-project.github.io/#/execute) | Windows | job, 2 | `forfiles.exe` `pcalua.exe` | `scriptrunner.exe` `wmic.exe` `explorer.exe` `cmd.exe` `bash.exe` `wsl.exe` `syncappvpublishingserver.exe` `appvlp.exe` `ssh.exe` `wt.exe` `runscripthelper.exe` `waitfor.exe` `openconsole.exe` `conhost.exe` |
| [Schedule a task](https://learn.microsoft.com/windows-server/administration/windows-commands/schtasks). at.exe is refused since Windows 8 and Server 2012. The COM interface starts neither | Windows | job, 2 | `schtasks.exe` `at.exe` | `powershell.exe` `pwsh.exe` `wmic.exe` `taskeng.exe` |
| [Create or change a service](https://learn.microsoft.com/windows-server/administration/windows-commands/sc-create) | Windows | job, 2 | `sc.exe` | `net.exe` `net1.exe` `powershell.exe` `pwsh.exe` `wmic.exe` `reg.exe` `psservice.exe` `nssm.exe` `instsrv.exe` |
| [Change the registry](https://lolbas-project.github.io/#/ads) | Windows | job, 2 | `reg.exe` `regedit.exe` | `regini.exe` `powershell.exe` `pwsh.exe` `wmic.exe` `regedt32.exe` |
| [Delete shadow copies](https://learn.microsoft.com/windows-server/administration/windows-commands/vssadmin-delete-shadows). WMI and COM can delete them with no process at all | Windows | job, 2 | `vssadmin.exe` `wmic.exe` | `wbadmin.exe` `diskshadow.exe` `powershell.exe` `pwsh.exe` `bcdedit.exe` `vshadow.exe` |
| [Dump a process's memory](https://lolbas-project.github.io/#/dump) | Windows | job, 2 | `procdump.exe` `rundll32.exe` | `procdump64.exe` `taskmgr.exe` `comsvcs.dll` `createdump.exe` `dump64.exe` `dumpminitool.exe` `rdrleakdiag.exe` `sqldumper.exe` `tttracer.exe` `adplus.exe` `werfault.exe` `processhacker.exe` `procexp.exe` `procexp64.exe` |
| [Copy the Active Directory database](https://lolbas-project.github.io/#/dump) | Windows | job, 2 | `ntdsutil.exe` `vssadmin.exe` | `dsdbutil.exe` `diskshadow.exe` `esentutl.exe` `wbadmin.exe` `vshadow.exe` `wmic.exe` |
| [Copy a file that is in use](https://lolbas-project.github.io/#/copy) | Windows | job, 2 | `esentutl.exe` | `diskshadow.exe` `vssadmin.exe` `extrac32.exe` `expand.exe` `print.exe` `robocopy.exe` `rawcopy.exe` `rawcopy64.exe` |
| [Copy files](https://lolbas-project.github.io/#/copy) | Windows | job, 2 | `robocopy.exe` `xcopy.exe` | `cmd.exe` `esentutl.exe` `expand.exe` `extrac32.exe` `replace.exe` `print.exe` `colorcpl.exe` `makecab.exe` `bitsadmin.exe` `tar.exe` |
| [Pack files](https://attack.mitre.org/techniques/T1560/001/) | Windows | job, 2 | `rar.exe` `7z.exe` | `7za.exe` `7zr.exe` `tar.exe` `makecab.exe` `diantz.exe` `zip.exe` `winzip32.exe` `winzip64.exe` `wzzip.exe` `powershell.exe` `compact.exe` `peazip.exe` `winrar.exe` |
| [Change file rights](https://learn.microsoft.com/windows-server/administration/windows-commands/icacls) | Windows | swap, 1 | `icacls.exe` `cacls.exe` | `xcacls.exe` `takeown.exe` `subinacl.exe` `setacl.exe` `powershell.exe` |
| [Run on another host](https://attack.mitre.org/techniques/T1569/002/) | Windows | job, 2 | `psexec.exe` `wmic.exe` `winrs.exe` | `psexec64.exe` `psexesvc.exe` `paexec.exe` `schtasks.exe` `sc.exe` `at.exe` `powershell.exe` `pwsh.exe` `mstsc.exe` `ssh.exe` `csexec.exe` `remcom.exe` |
| [Who and where am I](https://attack.mitre.org/techniques/T1033/) | Windows | job, 3 | `whoami.exe` `systeminfo.exe` `hostname.exe` `ipconfig.exe` | `net.exe` `net1.exe` `quser.exe` `qwinsta.exe` `query.exe` `tasklist.exe` `netstat.exe` `route.exe` `arp.exe` `wmic.exe` `klist.exe` `cmdkey.exe` |
| [Look around a domain](https://attack.mitre.org/techniques/T1482/) | Windows | job, 2 | `nltest.exe` `net.exe` `dsquery.exe` | `net1.exe` `adfind.exe` `csvde.exe` `ldifde.exe` `dsget.exe` `setspn.exe` `gpresult.exe` `klist.exe` `nslookup.exe` `powershell.exe` `sharphound.exe` `adexplorer.exe` `adexplorer64.exe` |
| [List sessions](https://learn.microsoft.com/windows-server/administration/windows-commands/query). query user and query session start quser and qwinsta | Windows | starts, 1 | `query.exe` `quser.exe` `qwinsta.exe` | `qprocess.exe` `qappsrv.exe` |
| [Search text](https://learn.microsoft.com/windows-server/administration/windows-commands/findstr). Named here so that a rule which wants tasklist and findstr in one event is found | Windows | Look up | `findstr.exe` | `find.exe` |
| [List processes](https://learn.microsoft.com/windows-server/administration/windows-commands/tasklist) | Windows | job, 2 | `tasklist.exe` | `qprocess.exe` `wmic.exe` `powershell.exe` `pwsh.exe` `pslist.exe` `pslist64.exe` |
| [Stop a process](https://learn.microsoft.com/windows-server/administration/windows-commands/taskkill) | Windows | job, 2 | `taskkill.exe` | `tskill.exe` `wmic.exe` `powershell.exe` `pwsh.exe` `pskill.exe` `pskill64.exe` `ntsd.exe` `net.exe` `sc.exe` |
| [Clear or stop event logs](https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil) | Windows | job, 2 | `wevtutil.exe` | `powershell.exe` `pwsh.exe` `wmic.exe` `auditpol.exe` `logman.exe` `reg.exe` `sc.exe` `net.exe` `mmc.exe` |
| [Change the firewall](https://learn.microsoft.com/windows-server/administration/windows-commands/netsh-advfirewall) | Windows | job, 2 | `netsh.exe` | `powershell.exe` `pwsh.exe` `reg.exe` `sc.exe` `wmic.exe` |
| [Wipe free space or a disk](https://lolbas-project.github.io/#/tamper) | Windows | job, 2 | `cipher.exe` `sdelete.exe` | `sdelete64.exe` `fsutil.exe` `format.com` `diskpart.exe` |
| [Programs that raise themselves](https://lolbas-project.github.io/#/uac%20bypass) | Windows | job, 2 | `fodhelper.exe` `computerdefaults.exe` `eventvwr.exe` `sdclt.exe` `wsreset.exe` | `slui.exe` `cmstp.exe` `iscsicpl.exe` `odbcad32.exe` `eudcedit.exe` `mmc.exe` `changepk.exe` `silentcleanup.exe` `msconfig.exe` `perfmon.exe` `colorcpl.exe` |
| [Tunnels](https://attack.mitre.org/techniques/T1572/) | any system | job, 2 | `ngrok.exe` `plink.exe` `ssh.exe` | `cloudflared.exe` `chisel.exe` `ligolo.exe` `devtunnel.exe` `code-tunnel.exe` `tailscale.exe` `frpc.exe` `gost.exe` `rclone.exe` `netsh.exe` `zerotier-one.exe` `localtonet.exe` `pinggy.exe` |
| [Copy to cloud storage](https://attack.mitre.org/techniques/T1567/002/) | any system | job, 2 | `rclone.exe` | `azcopy.exe` `megacmd.exe` `megasync.exe` `megacmdserver.exe` `winscp.exe` `winscp.com` `s3browser-con.exe` `aws.exe` `gsutil` `restic.exe` `filezilla.exe` `pscp.exe` `psftp.exe` `s5cmd.exe` `cyberduck.exe` `duck.exe` |
| [Office programs that start others](https://github.com/SigmaHQ/sigma) | Windows | job, 2 | `winword.exe` `excel.exe` `powerpnt.exe` | `mspub.exe` `visio.exe` `msaccess.exe` `onenote.exe` `onenotem.exe` `onenoteim.exe` `winproj.exe` `graph.exe` `eqnedt32.exe` `wordpad.exe` `wordview.exe` `olk.exe` `fltldr.exe` `outlook.exe` |
| [PDF readers that start others](https://github.com/elastic/detection-rules) | Windows | job, 2 | `acrord32.exe` `acrobat.exe` | `foxitpdfreader.exe` `foxitreader.exe` `rdrcef.exe` `acrocef.exe` `sumatrapdf.exe` `pdfxedit.exe` `nitropdf.exe` |
| [Browsers](https://github.com/elastic/detection-rules) | any system | job, 2 | `chrome.exe` `msedge.exe` `firefox.exe` | `brave.exe` `opera.exe` `vivaldi.exe` `iexplore.exe` `whale.exe` `dragon.exe` `msedgewebview2.exe` `browser.exe` `safari` `chromium.exe` `arc.exe` `tor.exe` `waterfox.exe` `librewolf.exe` `microsoftedge.exe` `comet.exe` |
| [Archivers that start a file](https://github.com/elastic/detection-rules) | Windows | job, 2 | `winrar.exe` `7zfm.exe` | `7zg.exe` `winzip32.exe` `winzip64.exe` `peazip.exe` `bandizip.exe` `explorer.exe` |
| [Coding agents and local models](https://github.com/elastic/detection-rules) | any system | job, 2 | `claude` `codex` `gemini-cli` `copilot` `cursor` | `claude.exe` `codex.exe` `grok` `qwen` `textgen` `text-generation-webui` `oobabooga` `lm_studio` `genaiscript` `llama-cli` `llama-server` `vllm` `cursor.exe` `windsurf` `aider` `ollama` `lmstudio` `jan` `gpt4all` `koboldcpp` `opencode` `goose` `amp` |

**Sysinternals.** Each tool below has a 64-bit build with `64` before `.exe`. They are `same`, 1, on
Windows: `accesschk.exe` `adexplorer.exe` `adinsight.exe` `adrestore.exe` `autologon.exe` `autoruns.exe`
`autorunsc.exe` `bginfo.exe` `cacheset.exe` `clockres.exe` `contig.exe` `coreinfo.exe` `coreinfoex.exe`
`dbgview.exe` `dbgviewcli.exe` `desktops.exe` `disk2vhd.exe` `diskext.exe` `diskmon.exe` `diskview.exe`
`du.exe` `findlinks.exe` `handle.exe` `hex2dec.exe` `junction.exe` `listdlls.exe` `livekd.exe` `loadord.exe`
`loadordc.exe` `logonsessions.exe` `movefile.exe` `notmyfault.exe` `notmyfaultc.exe` `ntfsinfo.exe`
`pendmoves.exe` `pipelist.exe` `procdump.exe` `procexp.exe` `procmon.exe` `procmonc.exe` `psexec.exe`
`psfile.exe` `psgetsid.exe` `psinfo.exe` `pskill.exe` `pslist.exe` `psloggedon.exe` `psloglist.exe`
`pspasswd.exe` `psping.exe` `psservice.exe` `psshutdown.exe` `pssuspend.exe` `rammap.exe` `regdelnull.exe`
`ru.exe` `sdelete.exe` `shareenum.exe` `sigcheck.exe` `streams.exe` `strings.exe` `sync.exe` `sysmon.exe`
`tcpvcon.exe` `tcpview.exe` `testlimit.exe` `vmmap.exe` `volumeid.exe` `whois.exe` `winobj.exe`
`zoomit.exe`.

### A.2 What other projects list

These projects say what a program can do, by function. They are GPL-3.0, so their lists are linked here and
not copied.

| Project | Programs of | Ask it |
|---|---|---|
| [LOLBAS](https://lolbas-project.github.io/) | Windows | what else can download, run, compile, copy or dump |
| [GTFOBins](https://gtfobins.github.io/) | Unix | what else can start a shell, read or write a file, upload or download |
| [LOOBins](https://www.loobins.io/) | macOS | what else can discover, collect, persist or steal credentials |

### A.3 Operations

| Set | Log | When | Core | Also known |
|---|---|---|---|---|
| [Attach a managed policy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html). An inline policy or a new version of an attached policy gives the same rights | AWS CloudTrail | job, 2 | `AttachUserPolicy` `AttachRolePolicy` `AttachGroupPolicy` | `PutUserPolicy` `PutRolePolicy` `PutGroupPolicy` `CreatePolicyVersion` `SetDefaultPolicyVersion` `AddUserToGroup` |
| [Write an inline policy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `PutUserPolicy` `PutRolePolicy` `PutGroupPolicy` | `AttachUserPolicy` `AttachRolePolicy` `AttachGroupPolicy` `CreatePolicyVersion` |
| [Take a policy away](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `DetachUserPolicy` `DetachRolePolicy` `DetachGroupPolicy` | `DeleteUserPolicy` `DeleteRolePolicy` `DeleteGroupPolicy` `DeletePolicy` |
| [Change a managed policy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `CreatePolicyVersion` `SetDefaultPolicyVersion` | `CreatePolicy` |
| [Remove a permissions boundary](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `DeleteUserPermissionsBoundary` `DeleteRolePermissionsBoundary` | `PutUserPermissionsBoundary` `PutRolePermissionsBoundary` |
| [Give a user a new way to sign in](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `CreateAccessKey` `CreateLoginProfile` | `UpdateLoginProfile` `CreateServiceSpecificCredential` `UploadSSHPublicKey` `UploadSigningCertificate` `ResetServiceSpecificCredential` `UpdateAccessKey` |
| [Remove MFA](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `DeactivateMFADevice` `DeleteVirtualMFADevice` | none |
| [Trust another identity provider](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `CreateSAMLProvider` `CreateOpenIDConnectProvider` | `UpdateSAMLProvider` `AddClientIDToOpenIDConnectProvider` `UpdateOpenIDConnectProviderThumbprint` `CreateTrustAnchor` |
| [Get temporary credentials](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecuritytokenservice.html) | AWS CloudTrail | job, 2 | `AssumeRole` `AssumeRoleWithSAML` `AssumeRoleWithWebIdentity` | `GetSessionToken` `GetFederationToken` `AssumeRoot` `GetRoleCredentials` `CreateSession` |
| [Blind CloudTrail](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudtrail.html). PutEventSelectors can leave the trail running and record nothing | AWS CloudTrail | job, 2 | `StopLogging` `DeleteTrail` | `UpdateTrail` `PutEventSelectors` `PutInsightSelectors` `DeleteEventDataStore` `StopEventDataStoreIngestion` `PutBucketLifecycle` `DeleteBucketPolicy` |
| [Blind AWS Config](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsconfig.html) | AWS CloudTrail | job, 2 | `StopConfigurationRecorder` `DeleteConfigurationRecorder` `DeleteDeliveryChannel` | `DeleteConfigRule` `PutConfigurationRecorder` `DeleteConfigurationAggregator` `DeleteRetentionConfiguration` |
| [Blind GuardDuty](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonguardduty.html). A filter that archives findings hides them without switching anything off | AWS CloudTrail | job, 2 | `DeleteDetector` `UpdateDetector` | `StopMonitoringMembers` `DisassociateMembers` `DeleteMembers` `DisassociateFromAdministratorAccount` `DisassociateFromMasterAccount` `CreateFilter` `CreateIPSet` `UpdateIPSet` `DeletePublishingDestination` `ArchiveFindings` |
| [Blind Security Hub](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecurityhub.html) | AWS CloudTrail | job, 2 | `DisableSecurityHub` `DisableSecurityHubV2` | `BatchUpdateFindings` `BatchUpdateFindingsV2` `BatchDisableStandards` `DisassociateMembers` `DeleteInsight` `UpdateFindings` |
| [Blind the network logs](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `DeleteFlowLogs` | `DeleteLogGroup` `DeleteLogStream` `PutRetentionPolicy` `DeleteResolverQueryLogConfig` |
| [Silence an alarm](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatch.html) | AWS CloudTrail | job, 2 | `DeleteAlarms` `DisableAlarmActions` | `PutMetricAlarm` `SetAlarmState` `DeleteRule` `DisableRule` `RemoveTargets` |
| [Delete stored logs](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html) | AWS CloudTrail | job, 2 | `DeleteLogGroup` `DeleteLogStream` | `PutRetentionPolicy` |
| [Remove a web firewall](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awswafv2.html) | AWS CloudTrail | job, 2 | `DeleteWebACL` `DisassociateWebACL` | `DeleteRule` `DeleteRuleGroup` `UpdateWebACL` `DeleteLoggingConfiguration` |
| [Open a security group](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html). ModifySecurityGroupRules changes a rule in place | AWS CloudTrail | job, 2 | `AuthorizeSecurityGroupIngress` | `ModifySecurityGroupRules` `AuthorizeSecurityGroupEgress` `ModifyInstanceAttribute` `ModifyNetworkInterfaceAttribute` `AuthorizeDBSecurityGroupIngress` |
| [Change a network ACL](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `CreateNetworkAclEntry` `ReplaceNetworkAclEntry` | `DeleteNetworkAclEntry` `CreateNetworkAcl` `ReplaceNetworkAclAssociation` |
| [Change a route](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `CreateRoute` `ReplaceRoute` | `DeleteRoute` `CreateRouteTable` `ReplaceRouteTableAssociation` `AssociateRouteTable` |
| [Share a disk or database copy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `ModifySnapshotAttribute` | `ModifyDBSnapshotAttribute` `ModifyDBClusterSnapshotAttribute` `ModifyImageAttribute` `CopySnapshot` `CreateStoreImageTask` `ExportImage` `CreateInstanceExportTask` `AuthorizeSnapshotAccess` |
| [Take an image out](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `ExportImage` `CreateInstanceExportTask` | `CreateStoreImageTask` `ModifyImageAttribute` `CopyImage` |
| [Read or change user data](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `ModifyInstanceAttribute` | `DescribeInstanceAttribute` `RunInstances` `CreateLaunchTemplate` `CreateLaunchTemplateVersion` |
| [Start machines](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `RunInstances` | `StartInstances` `RequestSpotInstances` `RequestSpotFleet` `CreateFleet` `CreateAutoScalingGroup` `UpdateAutoScalingGroup` |
| [Get a key onto a machine](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `CreateKeyPair` `ImportKeyPair` | `SendSSHPublicKey` `SendSerialConsoleSSHPublicKey` |
| [Open a shell on a machine](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssystemsmanager.html) | AWS CloudTrail | job, 2 | `SendCommand` `StartSession` | `ResumeSession` `CreateAssociation` `StartAutomationExecution` `SendSSHPublicKey` `ExecuteCommand` |
| [Read a secret](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecretsmanager.html) | AWS CloudTrail | job, 2 | `GetSecretValue` | `BatchGetSecretValue` `GetParameter` `GetParameters` `GetParametersByPath` `GetParameterHistory` `Decrypt` |
| [Read a parameter](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssystemsmanager.html) | AWS CloudTrail | job, 2 | `GetParameter` `GetParameters` | `GetParametersByPath` `GetParameterHistory` |
| [List a bucket](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html) | AWS CloudTrail | same, 1 | `ListObjects` `ListObjectsV2` | `ListObjectVersions` |
| [Copy an object](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html) | AWS CloudTrail | job, 2 | `GetObject` `CopyObject` | `SelectObjectContent` `UploadPartCopy` `CreateJob` `PutBucketReplication` |
| [Open a bucket](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html) | AWS CloudTrail | job, 2 | `PutBucketPolicy` `PutBucketAcl` | `DeleteBucketPolicy` `DeletePublicAccessBlock` `PutPublicAccessBlock` `PutObjectAcl` `PutAccessPointPolicy` `PutBucketWebsite` `PutBucketCors` |
| [Delete data](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html) | AWS CloudTrail | job, 2 | `DeleteObject` `DeleteObjects` | `DeleteBucket` `PutBucketLifecycle` `PutBucketLifecycleConfiguration` `PutLifecycleConfiguration` `PutBucketVersioning` |
| [Make a key unusable](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awskeymanagementservice.html) | AWS CloudTrail | job, 2 | `DisableKey` `ScheduleKeyDeletion` | `DeleteImportedKeyMaterial` `PutKeyPolicy` `DeleteAlias` `RevokeGrant` `RetireGrant` |
| [Change a database](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonrds.html) | AWS CloudTrail | job, 2 | `ModifyDBInstance` `ModifyDBCluster` | `ResetDBParameterGroup` `ModifyDBParameterGroup` `ModifyDBClusterParameterGroup` |
| [Delete a database](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonrds.html) | AWS CloudTrail | job, 2 | `DeleteDBInstance` `DeleteDBCluster` | `DeleteGlobalCluster` `DeleteDBSnapshot` `DeleteDBClusterSnapshot` `DeleteDBInstanceAutomatedBackup` |
| [Restore a copy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonrds.html) | AWS CloudTrail | job, 2 | `RestoreDBInstanceFromDBSnapshot` | `RestoreDBInstanceToPointInTime` `RestoreDBInstanceFromS3` `RestoreDBClusterFromSnapshot` `RestoreDBClusterToPointInTime` `StartExportTask` |
| [Delete a backup](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsbackup.html) | AWS CloudTrail | job, 2 | `DeleteRecoveryPoint` `DeleteBackupVault` | `DeleteBackupPlan` `DeleteBackupVaultLockConfiguration` `DisassociateRecoveryPoint` `UpdateRecoveryPointLifecycle` `DeleteSnapshot` |
| [Change a function](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html). CloudTrail adds a date to these names, for example UpdateFunctionCode20150331v2. Match the start | AWS CloudTrail | job, 2 | `UpdateFunctionCode` `UpdateFunctionConfiguration` | `CreateFunction` `PublishLayerVersion` `PublishVersion` `UpdateAlias` `CreateEventSourceMapping` `AddPermission` |
| [Expose a function](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html) | AWS CloudTrail | job, 2 | `CreateFunctionUrlConfig` | `UpdateFunctionUrlConfig` `AddPermission` |
| [Run a function](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html) | AWS CloudTrail | same, 1 | `Invoke` `InvokeAsync` | `InvokeWithResponseStream` |
| [Call a model](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonbedrock.html) | AWS CloudTrail | same, 1 | `InvokeModel` `Converse` | `InvokeModelWithResponseStream` `ConverseStream` `InvokeModelWithBidirectionalStream` `StartAsyncInvoke` `CreateModelInvocationJob` |
| [Blind Bedrock](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonbedrock.html) | AWS CloudTrail | job, 2 | `DeleteModelInvocationLoggingConfiguration` | `PutModelInvocationLoggingConfiguration` `DeleteGuardrail` `UpdateGuardrail` |
| [Send mail](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonses.html) | AWS CloudTrail | same, 1 | `SendEmail` `SendRawEmail` | `SendBulkEmail` `SendTemplatedEmail` `SendBulkTemplatedEmail` `SendCustomVerificationEmail` |
| [Leave the organization's guard rails](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsorganizations.html) | AWS CloudTrail | job, 2 | `LeaveOrganization` `RemoveAccountFromOrganization` | `DetachPolicy` `DeletePolicy` `DisablePolicyType` `UpdatePolicy` `MoveAccount` |
| [Give access through Identity Center](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsiamidentitycenter.html) | AWS CloudTrail | job, 2 | `CreateAccountAssignment` | `AttachManagedPolicyToPermissionSet` `PutInlinePolicyToPermissionSet` `ProvisionPermissionSet` `CreateGroupMembership` `AttachCustomerManagedPolicyReferenceToPermissionSet` |
| [Give access to a cluster](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelastickubernetesservice.html) | AWS CloudTrail | job, 2 | `CreateAccessEntry` `AssociateAccessPolicy` | `UpdateAccessEntry` `UpdateClusterConfig` `AssociateIdentityProviderConfig` |
| [Change an image](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelasticcontainerregistry.html) | AWS CloudTrail | job, 2 | `PutImage` | `BatchDeleteImage` `SetRepositoryPolicy` `PutRegistryPolicy` `PutReplicationConfiguration` `PutLifecyclePolicy` |
| [Give a directory role](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities). PIM writes its own names for the same change | Entra audit log | job, 2 | `Add member to role` `Add eligible member to role` | `Add member to role completed (PIM activation)` `Add member to role in PIM requested (permanent)` `Add member to role in PIM requested (timebound)` `Add eligible member to role in PIM requested (permanent)` `Add eligible member to role in PIM requested (timebound)` `Add eligible member to role in PIM completed (timebound)` `Add eligible member to role in PIM completed (permanent)` `Add member to role outside of PIM (permanent)` `Add scoped member to role` |
| [Give an application a credential](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | same, 1 | `Add service principal credentials` `Update application – Certificates and secrets management` | `Update application` `Update service principal` |
| [Give an application rights](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Add delegated permission grant` `Add app role assignment to service principal` | `Consent to application` `Add app role assignment grant to user` `Update application` `Add OAuth2PermissionGrant` |
| [Take ownership of an application](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Add owner to application` `Add owner to service principal` | `Add owner to group` |
| [Weaken conditional access](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Update conditional access policy` `Delete conditional access policy` | `Add conditional access policy` `Update named location` `Add named location` `Delete named location` `Update policy` |
| [Change a user's sign-in methods](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `User registered security info` `Admin registered security info` | `User deleted security info` `Admin deleted security info` `User changed default security info` `Admin updated security info` `User updated security info` `Update user` `Disable Strong Authentication` `Add Windows Hello for Business credential` `Add Passkey (device-bound) security key` |
| [Set a password](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Reset user password` `Reset password (by admin)` | `Change user password` `Change password (self-service)` `Reset password (self-service)` `Update user` |
| [Federate a domain](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Set domain authentication` `Set federation settings on domain` | `Add unverified domain` `Add verified domain` `Verify domain` `Update domain` |
| [Bring in a device](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Add device` `Register device` | `Add registered owner to device` `Add registered users to device` `Update device` |
| [Bring in a guest](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Invite external user` | `Add user` `Redeem external user invite` `Create user` `Invite external user with reset invitation status` |
| [Hide or forward mail with a rule](https://learn.microsoft.com/en-us/powershell/module/exchange/new-inboxrule). Outlook on the desktop logs UpdateInboxRules | Microsoft 365 audit log | job, 2 | `New-InboxRule` `Set-InboxRule` | `UpdateInboxRules` `Enable-InboxRule` `Set-Mailbox` `New-TransportRule` `Set-TransportRule` `Set-MailboxJunkEmailConfiguration` |
| [Reroute mail for everyone](https://learn.microsoft.com/en-us/powershell/module/exchange/new-transportrule) | Microsoft 365 audit log | job, 2 | `New-TransportRule` `Set-TransportRule` | `Enable-TransportRule` `Disable-TransportRule` `Remove-TransportRule` `New-JournalRule` `New-InboundConnector` `New-OutboundConnector` `Set-OutboundConnector` `Set-RemoteDomain` |
| [Open a mailbox to someone](https://learn.microsoft.com/en-us/powershell/module/exchange/add-mailboxpermission) | Microsoft 365 audit log | job, 2 | `Add-MailboxPermission` | `Add-RecipientPermission` `Add-MailboxFolderPermission` `Set-MailboxFolderPermission` `Set-Mailbox` `AddFolderPermissions` `ModifyFolderPermissions` `Add-RoleGroupMember` `New-ManagementRoleAssignment` |
| [Blind the audit log](https://learn.microsoft.com/en-us/powershell/module/exchange/set-adminauditlogconfig) | Microsoft 365 audit log | job, 2 | `Set-AdminAuditLogConfig` `Set-MailboxAuditBypassAssociation` | `Set-Mailbox` `Set-OrganizationConfig` `Remove-UnifiedAuditLogRetentionPolicy` |
| [Weaken mail protection](https://learn.microsoft.com/en-us/powershell/module/exchange/) | Microsoft 365 audit log | job, 2 | `Disable-AntiPhishRule` `Disable-SafeLinksRule` `Disable-SafeAttachmentRule` `Disable-MalwareFilterRule` | `Remove-AntiPhishRule` `Remove-AntiPhishPolicy` `Remove-SafeLinksRule` `Remove-SafeLinksPolicy` `Remove-SafeAttachmentRule` `Remove-SafeAttachmentPolicy` `Remove-MalwareFilterRule` `Remove-MalwareFilterPolicy` `Set-HostedContentFilterPolicy` `Set-HostedConnectionFilterPolicy` `Set-DkimSigningConfig` `New-TenantAllowBlockListItems` |
| [Delete mail](https://learn.microsoft.com/en-us/purview/audit-mailboxes) | Microsoft 365 audit log | job, 2 | `HardDelete` `SoftDelete` | `MoveToDeletedItems` `Remove-MailboxExportRequest` `New-ComplianceSearchAction` |
| [Send mail as someone else](https://learn.microsoft.com/en-us/purview/audit-mailboxes) | Microsoft 365 audit log | job, 2 | `SendAs` `SendOnBehalf` | `Send` |
| [Take files](https://learn.microsoft.com/en-us/purview/audit-log-activities). A sync client logs FileSyncDownloadedFull | Microsoft 365 audit log | job, 2 | `FileDownloaded` | `FileSyncDownloadedFull` `FileSyncDownloadedPartial` `FileAccessed` `FileCopied` `FilePreviewed` `FileAccessedExtended` |
| [Share files outside](https://learn.microsoft.com/en-us/purview/audit-log-activities) | Microsoft 365 audit log | job, 2 | `AnonymousLinkCreated` `SharingInvitationCreated` | `SecureLinkCreated` `AddedToSecureLink` `CompanyLinkCreated` `SharingSet` `AnonymousLinkUpdated` `AddedToGroup` |
| [Run a command on a machine](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Compute/virtualMachines/runCommand/action` | `Microsoft.Compute/virtualMachines/runCommands/write` `Microsoft.Compute/virtualMachines/extensions/write` `Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommand/action` `Microsoft.Compute/virtualMachineScaleSets/extensions/write` `Microsoft.HybridCompute/machines/extensions/write` `Microsoft.HybridCompute/machines/runCommands/write` `Microsoft.SerialConsole/serialPorts/connect/action` `Microsoft.Automation/automationAccounts/jobs/write` |
| [Give a role](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Authorization/roleAssignments/write` | `Microsoft.Authorization/elevateAccess/Action` `Microsoft.Authorization/roleDefinitions/write` `Microsoft.Authorization/roleEligibilityScheduleRequests/write` `Microsoft.Authorization/roleAssignmentScheduleRequests/write` |
| [Read storage keys](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Storage/storageAccounts/listKeys/action` | `Microsoft.Storage/storageAccounts/regenerateKey/action` `Microsoft.Storage/storageAccounts/listAccountSas/action` `Microsoft.Storage/storageAccounts/listServiceSas/action` |
| [Blind Azure](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Insights/diagnosticSettings/delete` | `Microsoft.Insights/diagnosticSettings/write` `Microsoft.Network/networkWatchers/flowLogs/delete` `Microsoft.Network/networkWatchers/delete` `Microsoft.OperationalInsights/workspaces/delete` `Microsoft.EventHub/namespaces/eventhubs/delete` `Microsoft.EventHub/namespaces/delete` |
| [Take a disk](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Compute/disks/beginGetAccess/action` | `Microsoft.Compute/snapshots/beginGetAccess/action` `Microsoft.Compute/snapshots/write` `Microsoft.Compute/restorePointCollections/restorePoints/retrieveSasUris/action` |
| [Read a vault](https://learn.microsoft.com/en-us/azure/key-vault/general/logging) | Key Vault log | job, 2 | `SecretGet` `KeyGet` `CertificateGet` | `SecretList` `KeyList` `CertificateList` `VaultGet` `SecretBackup` `KeyBackup` `SecretListVersions` `KeyDecrypt` `KeyUnwrap` |
| [Get a service account's credential](https://cloud.google.com/logging/docs/audit/services) | Google Cloud audit log | job, 2 | `google.iam.admin.v1.CreateServiceAccountKey` | `google.iam.admin.v1.UploadServiceAccountKey` `GenerateAccessToken` `GenerateIdToken` `SignBlob` `SignJwt` |
| [Give a role](https://cloud.google.com/logging/docs/audit/services) | Google Cloud audit log | job, 2 | `SetIamPolicy` | `google.iam.admin.v1.CreateRole` `google.iam.admin.v1.UpdateRole` `google.iam.admin.v1.SetIAMPolicy` |
| [Change the firewall](https://cloud.google.com/logging/docs/audit/services). The version at the front changes: v1, beta, alpha. Match the end | Google Cloud audit log | same, 1 | `v1.compute.firewalls.insert` `v1.compute.firewalls.patch` | `beta.compute.firewalls.insert` `v1.compute.firewalls.update` `v1.compute.firewallPolicies.addRule` `v1.compute.firewallPolicies.patchRule` `v1.compute.networkFirewallPolicies.addRule` `google.appengine.v1.Firewall.CreateIngressRule` |
| [Blind Google Cloud](https://cloud.google.com/logging/docs/audit/services) | Google Cloud audit log | job, 2 | `google.logging.v2.ConfigServiceV2.DeleteSink` `google.logging.v2.ConfigServiceV2.UpdateSink` | `google.logging.v2.ConfigServiceV2.DeleteBucket` `google.logging.v2.ConfigServiceV2.UpdateBucket` `google.logging.v2.ConfigServiceV2.CreateExclusion` `google.logging.v2.ConfigServiceV2.UpdateExclusion` `google.logging.v2.LoggingServiceV2.DeleteLog` |
| [Write an object](https://kubernetes.io/docs/reference/access-authn-authz/authorization/). kubectl apply sends a patch when the object exists | Kubernetes audit log | Look up | `create` `update` `patch` | `deletecollection` |
| [Read objects](https://kubernetes.io/docs/reference/access-authn-authz/authorization/). A list or a watch returns every secret in full | Kubernetes audit log | Look up | `get` `list` | `watch` |
| [Get into a pod](https://kubernetes.io/docs/reference/access-authn-authz/authorization/) | Kubernetes audit log | job, 2 | `pods/exec` `pods/attach` | `pods/portforward` `pods/ephemeralcontainers` `nodes/proxy` `pods/proxy` |
| [Start a pod](https://kubernetes.io/docs/reference/access-authn-authz/authorization/). Each of these creates pods | Kubernetes audit log | job, 2 | `pods` `deployments` | `daemonsets` `statefulsets` `replicasets` `jobs` `cronjobs` `replicationcontrollers` |
| [Give rights](https://kubernetes.io/docs/reference/access-authn-authz/authorization/) | Kubernetes audit log | job, 2 | `rolebindings` `clusterrolebindings` | `roles` `clusterroles` `serviceaccounts/token` |
| [Take code](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization) | GitHub audit log | job, 2 | `git.clone` | `git.fetch` `repo.download_zip` `repo.create` `private_repository_forking.enable` |
| [Change a sign-on policy](https://developer.okta.com/docs/reference/api/event-types/) | Okta system log | job, 2 | `application.policy.sign_on.update` `application.policy.sign_on.rule.delete` | `policy.rule.update` `policy.rule.delete` `policy.rule.deactivate` `policy.lifecycle.deactivate` `policy.lifecycle.delete` `application.policy.sign_on.deny_access` |
| [Give admin rights](https://developer.okta.com/docs/reference/api/event-types/) | Okta system log | job, 2 | `user.account.privilege.grant` | `group.privilege.grant` `iam.resourceset.bindings.add` `app.oauth2.client.privilege.grant` |
| [Remove a factor](https://developer.okta.com/docs/reference/api/event-types/) | Okta system log | job, 2 | `user.mfa.factor.deactivate` `user.mfa.factor.reset_all` | `user.mfa.factor.suspend` `system.mfa.factor.deactivate` `user.mfa.factor.update` |
| [Install a service](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697). 7045 is in System and 4697 in Security | Windows event log | Look up | `7045` `4697` | none |
| [Create or change a task](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698). 4702 is an update. 106 and 140 are in the TaskScheduler log | Windows event log | job, 2 | `4698` | `4702` `4700` `106` `140` |
| [Remove a task](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4699) | Windows event log | job, 2 | `4699` | `4701` `141` `142` |
| [Open an object](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) | Windows event log | job, 2 | `4656` `4663` | `4658` `4661` `4662` |
| [Add a member to a group](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management). Global, local and universal groups each have their own number. The second row is for distribution groups | Windows event log | same, 1 | `4728` `4732` `4756` | `4746` `4751` `4761` |
| [Create a group](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management) | Windows event log | same, 1 | `4727` `4731` `4754` | `4744` `4749` `4759` |
| [Set a password](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4724). 4723 is a user's own change and 4724 a reset | Windows event log | job, 2 | `4723` `4724` | `4738` |
| [Clear a log](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102). 1102 is for the Security log and 104 for the others | Windows event log | same, 1 | `1102` `104` | `517` |
| [Fail to sign in](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625). Kerberos and NTLM failures on a domain controller have numbers of their own | Windows event log | job, 2 | `4625` | `4771` `4776` `4768` |
| [Use someone else's credentials](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648) | Windows event log | job, 2 | `4648` | `4624` |
| [Add a firewall rule](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/). 2071 and 2097 are the same event on Windows 11 | Windows event log | same, 1 | `2004` | `2071` `2097` `4946` |
| [Reach a share](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145) | Windows event log | job, 2 | `5140` `5145` | none |
| [Change a directory object](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) | Windows event log | job, 2 | `5136` | `5137` `5138` `5139` `5141` |
| [Start a process](https://learn.microsoft.com/sysinternals/downloads/sysmon). 1 is Sysmon's | Windows event log | Look up | `4688` `1` | none |
| [Reach into another process](https://learn.microsoft.com/sysinternals/downloads/sysmon). Sysmon: remote thread, process access and process tampering | Windows event log | job, 2 | `8` `10` | `25` |
| [Change the registry](https://learn.microsoft.com/sysinternals/downloads/sysmon). Sysmon: key created, value set, renamed | Windows event log | job, 2 | `12` `13` | `14` `4657` |
| [Subscribe to WMI](https://learn.microsoft.com/sysinternals/downloads/sysmon) | Windows event log | job, 2 | `19` `20` `21` | `5861` |
| [Blocked by AppLocker](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/using-event-viewer-with-applocker) | Windows event log | same, 1 | `8004` `8007` | `8003` `8006` `8022` `8025` |
| [Defender found something](https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus) | Windows event log | job, 2 | `1116` | `1117` `1006` `1007` `1015` `1118` `1119` |
| [Defender switched off](https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus) | Windows event log | job, 2 | `5001` | `5004` `5007` `5010` `5012` `5013` |
| [Sign in by remote desktop](https://learn.microsoft.com/windows-server/remote/remote-desktop-services/) | Windows event log | job, 2 | `21` `25` | `1149` `22` `24` `4778` `4779` `4624` |
| [Ask for a ticket](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) | Windows event log | job, 2 | `4768` `4769` | `4770` |

### A.4 Places and file types

| Set | System | When | Core | Also known |
|---|---|---|---|---|
| [Script files](https://attack.mitre.org/techniques/T1059/) | Windows | job, 3 | `.vbs` `.js` `.hta` `.bat` `.cmd` `.ps1` `.wsf` | `.vbe` `.jse` `.wsh` `.sct` `.psm1` `.psd1` `.py` `.pyw` `.msh` `.msh1` `.msh2` `.cpl` `.reg` `.scf` `.url` |
| [Programs and libraries](https://learn.microsoft.com/windows/win32/debug/pe-format). All are PE files | Windows | Look up | `.exe` `.dll` `.scr` `.com` | `.pif` `.cpl` `.ocx` `.sys` `.drv` `.ax` `.efi` `.mui` `.tsp` `.acm` |
| [Archives](https://attack.mitre.org/techniques/T1560/) | any system | job, 2 | `.zip` `.rar` `.7z` | `.tar` `.gz` `.tgz` `.bz2` `.xz` `.cab` `.arj` `.lzh` `.ace` `.zst` `.z` `.iso` `.img` `.uue` `.wim` |
| [Disk images](https://attack.mitre.org/techniques/T1553/005/). Files inside do not always keep the mark of the web | any system | job, 2 | `.iso` `.img` | `.vhd` `.vhdx` `.dmg` `.wim` `.vmdk` |
| [Office files with macros](https://learn.microsoft.com/office/compatibility/office-file-format-reference) | Windows | job, 2 | `.docm` `.xlsm` `.pptm` | `.dotm` `.xltm` `.potm` `.xlsb` `.xlam` `.ppam` `.ppsm` `.sldm` `.doc` `.xls` `.ppt` `.xll` `.wll` `.rtf` `.accde` `.mde` `.slk` `.iqy` |
| [Web shells, by server](https://attack.mitre.org/techniques/T1505/003/) | any system | job, 3 | `.php` `.jsp` `.asp` `.aspx` | `.phtml` `.php3` `.php4` `.php5` `.php7` `.phar` `.inc` `.jspx` `.jspf` `.jsw` `.jsv` `.war` `.ashx` `.asmx` `.ascx` `.asax` `.cshtml` `.vbhtml` `.soap` `.cfm` `.cgi` `.pl` |
| [Files that open something else](https://attack.mitre.org/techniques/T1204/002/) | Windows | job, 2 | `.lnk` `.url` | `.scf` `.library-ms` `.searchconnector-ms` `.search-ms` `.website` `.pif` `.settingcontent-ms` `.rdp` |
| [Keys and certificates](https://attack.mitre.org/techniques/T1552/004/) | any system | job, 3 | `.pem` `.pfx` `.key` | `.p12` `.ppk` `.jks` `.keystore` `.kdbx` `.crt` `.cer` `.der` `.p7b` `.gpg` `.asc` `.ovpn` `.rdg` |
| [Memory dumps](https://attack.mitre.org/techniques/T1003/001/) | Windows | job, 2 | `.dmp` | `.mdmp` `.hdmp` `.dump` |
| [Databases](https://attack.mitre.org/techniques/T1486/) | any system | job, 2 | `.mdf` `.bak` `.sql` | `.ldf` `.ndf` `.dbf` `.mdb` `.accdb` `.sqlite` `.db` `.ora` `.myd` `.ibd` `.edb` `.dmp` |
| [Places anyone can write to](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html) | Linux | job, 2 | `/tmp/` `/var/tmp/` `/dev/shm/` | `/run/user/` `/run/shm/` `/var/run/` `/run/` `/var/lock/` `/run/lock/` `/var/crash/` `/dev/mqueue/` `/var/spool/cron/` `/home/` |
| [Places anyone can write to](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/). /tmp is a link to /private/tmp. Agents log the second | macOS | job, 2 | `/tmp/` `/private/tmp/` `/Users/Shared/` | `/var/tmp/` `/private/var/tmp/` `/var/folders/` `/private/var/folders/` `/Library/Caches/` `/Volumes/` |
| [Places a user can write to](https://github.com/api0cradle/UltimateAppLockerByPassList). The Windows folders in the second list are writable by any user by default | Windows | job, 3 | `\Temp\` `\Users\Public\` `\AppData\` `\ProgramData\` | `\Downloads\` `\Desktop\` `\Documents\` `\PerfLogs\` `\$Recycle.Bin\` `\Windows\Tasks\` `\Windows\Tracing\` `\Windows\System32\Tasks\` `\Windows\System32\spool\drivers\color\` `\Windows\System32\spool\PRINTERS\` `\Windows\System32\spool\SERVERS\` `\Windows\System32\Microsoft\Crypto\RSA\MachineKeys\` `\Windows\Registration\CRMLog\` `\Windows\System32\Com\dmp\` `\Windows\SysWOW64\Tasks\` `\Windows\SysWOW64\Com\dmp\` `\Windows\debug\WIA\` `\Intel\` `\Users\Default\` `\Music\` `\Pictures\` `\Videos\` `\Contacts\` `\Favorites\` |
| [Places programs live](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html) | Linux | Look up | `/usr/bin/` `/bin/` `/usr/sbin/` `/sbin/` | `/usr/local/bin/` `/usr/local/sbin/` `/opt/` `/snap/bin/` `/usr/libexec/` `/home/linuxbrew/.linuxbrew/bin/` `/nix/store/` |
| [Places programs live](https://docs.brew.sh/Installation). Homebrew moved to /opt/homebrew on Apple silicon | macOS | Look up | `/usr/bin/` `/bin/` `/usr/local/bin/` | `/opt/homebrew/bin/` `/opt/homebrew/Cellar/` `/usr/sbin/` `/sbin/` `/opt/local/bin/` `/nix/store/` |
| [Windows program folders](https://learn.microsoft.com/windows/win32/winprog64/file-system-redirector). A 32-bit program sees Sysnative | Windows | Look up | `\Windows\System32\` `\Windows\SysWOW64\` | `\Windows\Sysnative\` `\Windows\WinSxS\` `\Windows\SysArm32\` `\Windows\SyChpe32\` |
| [Program Files](https://learn.microsoft.com/windows/win32/winprog64/wow64-implementation-details) | Windows | Look up | `\Program Files\` `\Program Files (x86)\` | `\Program Files (Arm)\` `\ProgramW6432\` `\PROGRA~1\` `\PROGRA~2\` |
| [Cron files](https://attack.mitre.org/techniques/T1053/003/) | Linux | job, 2 | `/etc/crontab` `/etc/cron.d/` `/var/spool/cron/` | `/etc/cron.hourly/` `/etc/cron.daily/` `/etc/cron.weekly/` `/etc/cron.monthly/` `/var/spool/cron/crontabs/` `/etc/anacrontab` `/var/spool/anacron/` `/var/spool/cron/atjobs/` `/var/spool/at/` `/etc/cron.allow` `/etc/cron.deny` |
| [systemd units](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) | Linux | job, 2 | `/etc/systemd/system/` `/usr/lib/systemd/system/` `/lib/systemd/system/` | `/usr/local/lib/systemd/system/` `/run/systemd/system/` `/run/systemd/generator/` `/etc/systemd/user/` `/usr/lib/systemd/user/` `/usr/local/lib/systemd/user/` `/home/*/.config/systemd/user/` `/home/*/.local/share/systemd/user/` `/root/.config/systemd/user/` `/root/.local/share/systemd/user/` `/etc/systemd/system-generators/` `/usr/lib/systemd/system-generators/` `/usr/local/lib/systemd/system-generators/` |
| [Shell start files](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) | Linux | job, 2 | `.bashrc` `.bash_profile` `.profile` | `.bash_login` `.bash_logout` `.bash_aliases` `.zshrc` `.zshenv` `.zprofile` `.zlogin` `.zlogout` `.kshrc` `.cshrc` `.tcshrc` `.login` `config.fish` `/etc/profile` `/etc/profile.d/` `/etc/bashrc` `/etc/bash.bashrc` `/etc/zsh/` `/etc/zshrc` `/etc/environment` |
| [Other files that start programs](https://attack.mitre.org/techniques/T1546/) | Linux | job, 2 | `/etc/rc.local` `/etc/init.d/` `/etc/rc.d/` | `/etc/ld.so.preload` `/etc/inittab` `/etc/xdg/autostart/` `/.config/autostart/` `/etc/udev/rules.d/` `/usr/lib/udev/rules.d/` `/etc/update-motd.d/` `/etc/modules` `/etc/modules-load.d/` `/etc/modprobe.d/` `/etc/NetworkManager/dispatcher.d/` `/etc/apt/apt.conf.d/` `/etc/dnf/plugins/` `/usr/lib/python3/dist-packages/` `/etc/dracut.conf.d/` `/etc/initramfs-tools/` `/etc/dbus-1/system.d/` `/etc/polkit-1/rules.d/` `/etc/pam.d/` `/etc/git/hooks/` |
| [Agents and daemons](https://support.apple.com/guide/terminal/script-management-with-launchd-apdc6c1077b-5d5d-4d35-9c19-60f2397b2369/mac) | macOS | job, 2 | `/Library/LaunchAgents/` `/Library/LaunchDaemons/` | `/System/Library/LaunchAgents/` `/System/Library/LaunchDaemons/` `/Users/*/Library/LaunchAgents/` `/Library/StartupItems/` `/Library/Security/SecurityAgentPlugins/` `/etc/periodic/` `/etc/emond.d/` `/Library/Preferences/com.apple.loginitems.plist` |
| [Startup folders](https://attack.mitre.org/techniques/T1547/001/) | Windows | job, 2 | `\Start Menu\Programs\Startup\` `\StartUp\` | `\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\` `\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\` |
| [Run keys](https://learn.microsoft.com/windows/win32/setupapi/run-and-runonce-registry-keys) | Windows | job, 2 | `\CurrentVersion\Run` `\CurrentVersion\RunOnce` | `\CurrentVersion\RunOnceEx` `\CurrentVersion\RunServices` `\CurrentVersion\RunServicesOnce` `\Policies\Explorer\Run` `\Wow6432Node\Microsoft\Windows\CurrentVersion\Run` `\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce` `\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run` `\Windows NT\CurrentVersion\Windows\Load` `\Windows NT\CurrentVersion\Windows\Run` |
| [Other keys read at logon](https://learn.microsoft.com/sysinternals/downloads/autoruns) | Windows | job, 2 | `\Winlogon\Shell` `\Winlogon\Userinit` | `\Winlogon\Notify` `\Winlogon\Taskman` `\Winlogon\GPExtensions` `\Winlogon\VmApplet` `\Environment\UserInitMprLogonScript` `\Active Setup\Installed Components` `\Windows\AppInit_DLLs` `\Session Manager\BootExecute` `\Session Manager\AppCertDlls` `\Control\Lsa\Security Packages` `\Control\Lsa\Authentication Packages` `\Control\Lsa\Notification Packages` `\Control Panel\Desktop\SCRNSAVE.EXE` `\Command Processor\AutoRun` `\Image File Execution Options` `\SilentProcessExit` `\Print\Monitors` `\Print\Environments` `\W32Time\TimeProviders` `\NetSh` `\Explorer\ShellServiceObjects` `\ShellServiceObjectDelayLoad` `\Explorer\SharedTaskScheduler` `\Explorer\Browser Helper Objects` `\AppCompatFlags\Custom` `\AppCompatFlags\InstalledSDB` |
| [The machine hive](https://learn.microsoft.com/windows/win32/sysinfo/registry-key-object-manager). One hive, spelled as the agent likes | Windows | Look up | `HKLM` `\REGISTRY\MACHINE` | `HKEY_LOCAL_MACHINE` `MACHINE` |
| [The user hive](https://learn.microsoft.com/windows/win32/sysinfo/registry-key-object-manager). HKCU is a view of HKEY_USERS\&lt;SID&gt;. Agents log the second | Windows | Look up | `HKCU` `HKEY_USERS` | `HKEY_CURRENT_USER` `HKU` `\REGISTRY\USER` `USER` |
| [Control sets](https://learn.microsoft.com/windows-hardware/drivers/install/hklm-system-currentcontrolset-control-registry-tree). Agents often log ControlSet001 | Windows | Look up | `\CurrentControlSet\` | `\ControlSet001\` `\ControlSet002\` |
| [Libraries that write a dump](https://learn.microsoft.com/windows/win32/api/minidumpapiset/nf-minidumpapiset-minidumpwritedump) | Windows | job, 2 | `dbghelp.dll` `dbgcore.dll` | `comsvcs.dll` `faultrep.dll` `dbgeng.dll` |
| [The PowerShell engine](https://learn.microsoft.com/powershell/scripting/developer/hosting/windows-powershell-host-quickstart) | Windows | job, 2 | `System.Management.Automation.dll` `System.Management.Automation.ni.dll` | none |
| [The task scheduler interface](https://learn.microsoft.com/windows/win32/taskschd/task-scheduler-start-page) | Windows | job, 2 | `taskschd.dll` | `mstask.dll` `taskcomp.dll` |
| [Browser passwords](https://attack.mitre.org/techniques/T1555/003/) | any system | job, 2 | `Login Data` `logins.json` | `key4.db` `key3.db` `cookies.sqlite` `Cookies` `Local State` `Web Data` `signons.sqlite` `Login Data For Account` |
| [Password files](https://attack.mitre.org/techniques/T1003/008/) | Linux | job, 2 | `/etc/shadow` `/etc/passwd` | `/etc/gshadow` `/etc/shadow-` `/etc/passwd-` `/etc/security/opasswd` `/etc/master.passwd` `/run/shadow` `/var/backups/shadow.bak` |
| [Who may become root](https://attack.mitre.org/techniques/T1548/003/) | Linux | job, 2 | `/etc/sudoers` | `/etc/sudoers.d/` `/etc/doas.conf` `/etc/polkit-1/` `/etc/pam.d/` `/etc/group` |
| [Cloud keys on disk](https://attack.mitre.org/techniques/T1552/001/) | any system | job, 2 | `/.aws/credentials` `/.kube/config` `/.azure/` | `/.aws/config` `/.config/gcloud/` `/.docker/config.json` `/.config/gh/hosts.yml` `/.git-credentials` `/.netrc` `/.npmrc` `/.pypirc` `/.terraform.d/credentials.tfrc.json` `/.oci/config` `/.config/doctl/config.yaml` `/.vault-token` `/.ssh/` |
| [SSH keys](https://man.openbsd.org/ssh-keygen) | any system | job, 2 | `id_rsa` `id_ed25519` | `id_ecdsa` `id_dsa` `id_ed25519_sk` `id_ecdsa_sk` `identity` `/etc/ssh/ssh_host_` |
| [Files that let an SSH key in](https://man.openbsd.org/sshd) | any system | job, 2 | `authorized_keys` `authorized_keys2` | `/etc/ssh/sshd_config` `/etc/ssh/sshd_config.d/` `.ssh/rc` `/etc/ssh/sshrc` |
| [Password stores](https://attack.mitre.org/techniques/T1003/) | Windows | job, 2 | `ntds.dit` `\config\SAM` `\config\SECURITY` | `\config\SYSTEM` `\RegBack\SAM` `\RegBack\SYSTEM` `\Microsoft\Credentials\` `\Microsoft\Protect\` `\Microsoft\Vault\` `\repair\SAM` `\Panther\unattend.xml` `\Sysprep\unattend.xml` `\Policies\*\Groups.xml` |
| [Logs worth wiping](https://attack.mitre.org/techniques/T1070/002/) | Linux | job, 2 | `/var/log/wtmp` `/var/log/auth.log` `/var/log/syslog` | `/var/log/btmp` `/var/log/lastlog` `/var/run/utmp` `/run/utmp` `/var/log/secure` `/var/log/messages` `/var/log/audit/` `/var/log/journal/` `/run/log/journal/` `/var/log/cron` `.bash_history` `.zsh_history` |
| [Cloud metadata address](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html) | any system | job, 2 | `169.254.169.254` | `fd00:ec2::254` `169.254.170.2` `169.254.170.23` `fd00:ec2::23` `metadata.google.internal` `metadata.goog` `168.63.129.16` `100.100.100.200` `2852039166` `0xa9fea9fe` `0251.0376.0251.0376` |
| [Remote access ports](https://www.iana.org/assignments/service-names-port-numbers/) | any system | Look up | `22` `3389` `5985` | `5986` `23` `445` `135` `5900` `5800` `2222` `3388` `47001` |
| [Addresses that are not the internet](https://www.iana.org/assignments/iana-ipv4-special-registry/). A rule that means outside addresses should name the IPv6 ranges too | any system | Look up | `10.0.0.0/8` `172.16.0.0/12` `192.168.0.0/16` | `127.0.0.0/8` `169.254.0.0/16` `100.64.0.0/10` `192.0.0.0/24` `192.0.2.0/24` `198.18.0.0/15` `198.51.100.0/24` `203.0.113.0/24` `224.0.0.0/4` `240.0.0.0/4` `::1` `fe80::/10` `fc00::/7` `ff00::/8` `2001:db8::/32` |

### A.5 Spellings

PowerShell accepts five characters before an option: a hyphen, an en dash (U+2013), an em dash (U+2014), a
horizontal bar (U+2015) and a slash. It also accepts every shortened form below.

| Option | Forms |
|---|---|
| `-encodedcommand` | `e` `en` `enc` `enco` `encod` `encode` `encoded` `encodedc` `encodedco` `encodedcom` `encodedcomm` `encodedcomma` `encodedcomman` `encodedcommand` `ec` |
| `-encodedarguments` | `encodeda` `encodedar` `encodedarg` `encodedargu` `encodedargum` `encodedargume` `encodedargumen` `encodedargument` `encodedarguments` `ea` |
| `-command` | `c` `co` `com` `comm` `comma` `comman` `command` |
| `-commandwithargs` | `commandwithargs` `cwa` |
| `-executionpolicy` | `ex` `exe` `exec` `execu` `execut` `executi` `executio` `execution` `executionp` `executionpo` `executionpol` `executionpoli` `executionpolic` `executionpolicy` `ep` |
| `-file` | `f` `fi` `fil` `file` |
| `-windowstyle` | `w` `wi` `win` `wind` `windo` `window` `windows` `windowst` `windowsty` `windowstyl` `windowstyle` |
| `-noprofile` | `nop` `nopr` `nopro` `noprof` `noprofi` `noprofil` `noprofile` |
| `-noninteractive` | `noni` `nonin` `nonint` `noninte` `noninter` `nonintera` `noninterac` `noninteract` `noninteracti` `noninteractiv` `noninteractive` |
| `-noexit` | `noe` `noex` `noexi` `noexit` |
| `-nologo` | `nol` `nolo` `nolog` `nologo` |
| `-inputformat` | `inp` `inpu` `input` `inputf` `inputfo` `inputfor` `inputform` `inputforma` `inputformat` `if` |
| `-outputformat` | `o` `ou` `out` `outp` `outpu` `output` `outputf` `outputfo` `outputfor` `outputform` `outputforma` `outputformat` `of` |
| `-version` | `v` `ve` `ver` `vers` `versi` `versio` `version` |
| `-sta` | `sta` |
| `-mta` | `mta` |
| `-configurationname` | `config` `configu` `configur` `configura` `configurat` `configurati` `configuratio` `configuration` `configurationn` `configurationna` `configurationnam` `configurationname` |
| `-configurationfile` | `configurationfile` |
| `-custompipename` | `cus` `cust` `custo` `custom` `customp` `custompi` `custompip` `custompipe` `custompipen` `custompipena` `custompipenam` `custompipename` |
| `-workingdirectory` | `wo` `wor` `work` `worki` `workin` `working` `workingd` `workingdi` `workingdir` `workingdire` `workingdirec` `workingdirect` `workingdirecto` `workingdirector` `workingdirectory` `wd` |
| `-settingsfile` | `settings` `settingsf` `settingsfi` `settingsfil` `settingsfile` |
| `-interactive` | `i` `in` `int` `inte` `inter` `intera` `interac` `interact` `interacti` `interactiv` `interactive` |
| `-login` | `l` `lo` `log` `logi` `login` |
| `-help` | `h` `he` `hel` `help` |

| PowerShell command | Aliases |
|---|---|
| `Add-Content` | `ac` |
| `Clear-Content` | `clc` |
| `Clear-History` | `clhy` |
| `Clear-Host` | `clear` `cls` |
| `Clear-Item` | `cli` |
| `Clear-ItemProperty` | `clp` |
| `Clear-Variable` | `clv` |
| `Compare-Object` | `compare` `diff` |
| `Connect-PSSession` | `cnsn` |
| `Convert-Path` | `cvpa` |
| `Copy-Item` | `copy` `cp` `cpi` |
| `Copy-ItemProperty` | `cpp` |
| `Disable-PSBreakpoint` | `dbp` |
| `Disconnect-PSSession` | `dnsn` |
| `Enable-PSBreakpoint` | `ebp` |
| `Enter-PSSession` | `etsn` |
| `Exit-PSSession` | `exsn` |
| `Export-Alias` | `epal` |
| `Export-Csv` | `epcsv` |
| `Export-PSSession` | `epsn` |
| `ForEach-Object` | `%` `foreach` |
| `Format-Custom` | `fc` |
| `Format-List` | `fl` |
| `Format-Table` | `ft` |
| `Format-Wide` | `fw` |
| `Get-Alias` | `gal` |
| `Get-ChildItem` | `dir` `gci` `ls` |
| `Get-Command` | `gcm` |
| `Get-Content` | `cat` `gc` `type` |
| `Get-Error` | `gerr` |
| `Get-History` | `ghy` `h` `history` |
| `Get-Item` | `gi` |
| `Get-ItemProperty` | `gp` |
| `Get-ItemPropertyValue` | `gpv` |
| `Get-Job` | `gjb` |
| `Get-Location` | `gl` `pwd` |
| `Get-Member` | `gm` |
| `Get-Module` | `gmo` |
| `Get-PSBreakpoint` | `gbp` |
| `Get-PSCallStack` | `gcs` |
| `Get-PSDrive` | `gdr` |
| `Get-PSSession` | `gsn` |
| `Get-Process` | `gps` `ps` |
| `Get-Service` | `gsv` |
| `Get-Unique` | `gu` |
| `Get-Variable` | `gv` |
| `Get-WmiObject` | `gwmi` |
| `Group-Object` | `group` |
| `Import-Alias` | `ipal` |
| `Import-Csv` | `ipcsv` |
| `Import-Module` | `ipmo` |
| `Import-PSSession` | `ipsn` |
| `Invoke-Command` | `icm` |
| `Invoke-Expression` | `iex` |
| `Invoke-History` | `ihy` `r` |
| `Invoke-Item` | `ii` |
| `Invoke-RestMethod` | `irm` |
| `Invoke-WMIMethod` | `iwmi` |
| `Invoke-WebRequest` | `curl` `iwr` `wget` |
| `Measure-Object` | `measure` |
| `Move-Item` | `mi` `move` `mv` |
| `Move-ItemProperty` | `mp` |
| `New-Alias` | `nal` |
| `New-Item` | `ni` |
| `New-Module` | `nmo` |
| `New-PSDrive` | `mount` `ndr` |
| `New-PSSession` | `nsn` |
| `New-PSSessionConfigurationFile` | `npssc` |
| `New-Variable` | `nv` |
| `Out-GridView` | `ogv` |
| `Out-Host` | `oh` |
| `Pop-Location` | `popd` |
| `Push-Location` | `pushd` |
| `Receive-Job` | `rcjb` |
| `Receive-PSSession` | `rcsn` |
| `Remove-Item` | `del` `erase` `rd` `ri` `rm` `rmdir` |
| `Remove-ItemProperty` | `rp` |
| `Remove-Job` | `rjb` |
| `Remove-Module` | `rmo` |
| `Remove-PSBreakpoint` | `rbp` |
| `Remove-PSDrive` | `rdr` |
| `Remove-PSSession` | `rsn` |
| `Remove-Variable` | `rv` |
| `Remove-WMIObject` | `rwmi` |
| `Rename-Item` | `ren` `rni` |
| `Rename-ItemProperty` | `rnp` |
| `Resolve-Path` | `rvpa` |
| `Resume-Job` | `rujb` |
| `Select-Object` | `select` |
| `Select-String` | `sls` |
| `Set-Alias` | `sal` |
| `Set-Content` | `sc` |
| `Set-Item` | `si` |
| `Set-ItemProperty` | `sp` |
| `Set-Location` | `cd` `chdir` `sl` |
| `Set-PSBreakpoint` | `sbp` |
| `Set-Variable` | `set` `sv` |
| `Set-WMIInstance` | `swmi` |
| `Show-Command` | `shcm` |
| `Sort-Object` | `sort` |
| `Start-Job` | `sajb` |
| `Start-Process` | `saps` `start` |
| `Start-Service` | `sasv` |
| `Start-Sleep` | `sleep` |
| `Stop-Job` | `spjb` |
| `Stop-Process` | `kill` `spps` |
| `Stop-Service` | `spsv` |
| `Suspend-Job` | `sujb` |
| `Tee-Object` | `tee` |
| `Trace-Command` | `trcm` |
| `Wait-Job` | `wjb` |
| `Where-Object` | `?` `where` |
| `Write-Output` | `echo` `write` |
| `help` | `man` |
| `mkdir` | `md` |
| `powershell_ise.exe` | `ise` |

| Tool | To | Forms |
|---|---|---|
| [certutil](https://learn.microsoft.com/windows-server/administration/windows-commands/certutil) | fetch a file. Takes / and - alike | `-urlcache -f` `-verifyctl -f` `-URL` `/urlcache` |
| [certutil](https://learn.microsoft.com/windows-server/administration/windows-commands/certutil) | decode | `-decode` `-decodehex` `/decode` |
| [bitsadmin](https://learn.microsoft.com/windows-server/administration/windows-commands/bitsadmin) | fetch a file. A job can be built in steps, with no /transfer | `/transfer` `/addfile` `/create` `/SetNotifyCmdLine` |
| [schtasks](https://learn.microsoft.com/windows-server/administration/windows-commands/schtasks) | create a task | `/create` `/change` `/run` `-create` |
| [reg](https://learn.microsoft.com/windows-server/administration/windows-commands/reg) | write a value | `add` `import` `restore` `load` `copy` |
| [net](https://learn.microsoft.com/windows-server/administration/windows-commands/net-user) | work with users and groups. net accepts /add and /ad | `user` `localgroup` `group` `accounts` |
| [netsh](https://learn.microsoft.com/windows-server/administration/windows-commands/netsh-advfirewall) | change the firewall | `advfirewall firewall` `firewall` `advfirewall set` `interface portproxy` |
| [sc](https://learn.microsoft.com/windows-server/administration/windows-commands/sc-config) | change a service | `create` `config` `failure` `sdset` `start` `stop` |
| [vssadmin](https://learn.microsoft.com/windows-server/administration/windows-commands/vssadmin) | lose shadow copies. Shrinking the storage deletes them too | `delete shadows` `resize shadowstorage` |
| [wmic](https://learn.microsoft.com/windows/win32/wmisdk/wmic) | start or stop a process. wmic also takes /node and /format | `process call create` `process delete` `process terminate` |
| [rundll32](https://learn.microsoft.com/windows-server/administration/windows-commands/rundll32) | name a function. An export can be called by its number | `name` `#number` |
| [regsvr32](https://learn.microsoft.com/windows-server/administration/windows-commands/regsvr32) | run a script. Takes / and - alike | `/i:` `/n` `/u` `/s` `-i:` |
| [wevtutil](https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil) | clear a log | `cl` `clear-log` |
| [wevtutil](https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil) | switch a log off | `sl` `set-log` |
| [wevtutil](https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil) | read a log | `qe` `query-events` `epl` `export-log` |
| [fsutil](https://learn.microsoft.com/windows-server/administration/windows-commands/fsutil-usn) | delete the journal | `usn deletejournal` |
| [curl](https://curl.se/docs/manpage.html) | save to a file. -o can stand inside a group: -sLo. Long options can be shortened | `-o` `--output` `-O` `--remote-name` `-J` `> file` |
| [curl](https://curl.se/docs/manpage.html) | send data | `-d` `--data` `--data-binary` `--data-raw` `--data-urlencode` `--json` `-F` `--form` `-T` `--upload-file` |
| [curl](https://curl.se/docs/manpage.html) | ignore certificates | `-k` `--insecure` `--proxy-insecure` |
| [curl](https://curl.se/docs/manpage.html) | use a proxy | `-x` `--proxy` `--socks5` `--socks5-hostname` `--socks4` `--socks4a` `--preproxy` |
| [wget](https://www.gnu.org/software/wget/manual/wget.html) | save to a file | `-O` `--output-document` `-P` `--directory-prefix` `-i` `--input-file` |
| [wget](https://www.gnu.org/software/wget/manual/wget.html) | send data | `--post-data` `--post-file` `--body-data` `--body-file` |
| [nc](https://nmap.org/ncat/guide/ncat-exec.html) | start a program. The OpenBSD version has neither. A named pipe does the same job | `-e` `-c` `--exec` `--sh-exec` `--lua-exec` |
| [base64](https://man7.org/linux/man-pages/man1/base64.1.html) | decode. -D is macOS | `-d` `--decode` `-D` `-di` |
| [tar](https://man7.org/linux/man-pages/man1/tar.1.html) | unpack. The dash is optional | `-x` `x` `--extract` `--get` |
| [tar](https://man7.org/linux/man-pages/man1/tar.1.html) | run a command | `--checkpoint-action` `--to-command` `-I` `--use-compress-program` |
| [chmod](https://man7.org/linux/man-pages/man1/chmod.1.html) | make executable | `+x` `a+x` `u+x` `755` `0755` `777` `700` `744` `711` |
| [chmod](https://man7.org/linux/man-pages/man1/chmod.1.html) | set the root bit | `u+s` `g+s` `4755` `4777` `2755` `6755` `+s` |
| [chattr](https://man7.org/linux/man-pages/man1/chattr.1.html) | lock a file | `+i` `-i` `=i` `+a` |
| [rm](https://man7.org/linux/man-pages/man1/rm.1.html) | delete everything below | `-rf` `-fr` `-r -f` `-Rf` `--recursive --force` |
| [crontab](https://man7.org/linux/man-pages/man1/crontab.1.html) | install jobs. A list read from input has no -e | `-e` `file` `-` `-r` |
| [useradd](https://man7.org/linux/man-pages/man8/useradd.8.html) | make a second root | `-u 0 -o` `--uid 0 --non-unique` `-ou 0` |
| [history](https://www.gnu.org/software/bash/manual/bash.html) | leave no history | `unset HISTFILE` `HISTFILE=/dev/null` `HISTSIZE=0` `HISTFILESIZE=0` `HISTCONTROL=ignorespace` `history -c` `set +o history` `export HISTFILE=` `ln -sf /dev/null` |
| [ssh](https://man.openbsd.org/ssh) | open a tunnel | `-L` `-R` `-D` `-w` `-J` `-o LocalForward` `-o RemoteForward` `-o DynamicForward` |
| [systemctl](https://man7.org/linux/man-pages/man1/systemctl.1.html) | switch a service off | `stop` `disable` `mask` `kill` `disable --now` |
| [iptables](https://man7.org/linux/man-pages/man8/iptables.8.html) | drop the rules | `-F` `--flush` `-X` `-P INPUT ACCEPT` |
| [docker](https://docs.docker.com/reference/cli/docker/container/run/) | reach the host | `--privileged` `--cap-add` `--pid=host` `--network=host` `--userns=host` `-v /` `--mount` `--device` `--security-opt` |
| [kubectl](https://kubernetes.io/docs/reference/kubectl/) | get into a pod | `exec` `attach` `debug` `cp` `port-forward` `run` |

### A.6 Who writes a field

A name is read together with its table. In `DeviceProcessEvents`, the `InitiatingProcess` columns describe the
parent, and an exclusion on a parent is not reported. In the other `Device` tables they describe the program
itself. `ServiceName` is typed by the attacker in Windows event 7045 and is an account of the directory in 4769.

An exclusion is `exclusion_attacker_controlled` when tests on the first two kinds are enough to satisfy it.
The third kind gives `exclusion_to_review`.

| Schema | Who | Fields |
|---|---|---|
| ECS | The attacker types it | `process.args` `process.command_line` `process.parent.args` `process.parent.command_line` `process.entry_leader.args` `process.env_vars` `process.title` `process.pe.original_file_name` `process.pe.product` `process.pe.company` `process.pe.description` `process.pe.file_version` `file.pe.original_file_name` `dll.pe.original_file_name` `process.Ext.memfd.name` `powershell.file.script_block_text` `registry.data.strings` `registry.value` `user_agent.original` `user_agent.name` `user_agent.version` `user_agent.os.name` `user_agent.device.name` `url.full` `url.original` `url.path` `url.query` `url.domain` `dns.question.name` `dns.question.registered_domain` `destination.domain` `source.domain` `http.request.method` `http.request.referrer` `http.request.body.content` `http.request.headers.authorization` `email.subject` `email.from.address` `email.sender.address` `tls.client.server_name` `winlog.event_data.ServiceName` `winlog.event_data.TaskName` `winlog.event_data.WorkstationName` `aws.cloudtrail.request_parameters` `aws.cloudtrail.flattened.request_parameters.key` `azure.auditlogs.properties.userAgent` `azure.signinlogs.properties.app_display_name` `azure.signinlogs.properties.device_detail.browser` `azure.signinlogs.properties.device_detail.operating_system` `okta.client.user_agent.raw_user_agent` `okta.actor.display_name` `o365.audit.ClientInfoString` `o365.audit.AffectedItems.Subject` `kubernetes.audit.requestURI` `kubernetes.audit.requestObject.spec.containers.image` `kubernetes.audit.userAgent` `aws.eks.audit.requestURI` `aws.eks.audit.requestObject.spec.containers.image` `gcp.audit.labels.command.gke.io/command` `auditd.data.a0` `auditd.data.a1` `auditd.data.a2` `auditd.data.a3` |
| ECS | The attacker picks it by renaming, copying or choosing a folder | `process.executable` `process.name` `process.working_directory` `process.parent.executable` `process.parent.name` `process.Ext.effective_parent.executable` `process.Ext.effective_parent.name` `Effective_process.executable` `process.entry_leader.executable` `process.entry_leader.name` `process.session_leader.name` `process.session_leader.executable` `process.group_leader.name` `process.group_leader.executable` `file.path` `file.name` `file.extension` `file.directory` `file.target_path` `file.Ext.original.name` `file.Ext.original.path` `file.Ext.original.extension` `file.Ext.windows.zone_identifier` `dll.path` `dll.name` `driver.name` `driver.path` `registry.path` `registry.key` `network.application` `winlog.event_data.ImagePath` `winlog.event_data.ServiceFileName` `winlog.event_data.ProcessName` `winlog.event_data.CallerProcessName` `winlog.event_data.TargetImage` `winlog.event_data.CallTrace` |
| ECS | The attacker has it after taking over that account, host or address | `user.id` `user.name` `user.email` `user.domain` `user.effective.id` `user.target.domain` `user.Ext.real.id` `group.id` `group.name` `group.Ext.real.id` `process.user.id` `process.group.id` `process.parent.user.id` `process.parent.group.id` `process.real_user.id` `client.user.email` `client.user.id` `client.ip` `source.ip` `source.address` `source.port` `source.mac` `destination.ip` `destination.port` `destination.address` `host.name` `host.id` `host.ip` `aws.cloudtrail.user_identity.arn` `aws.cloudtrail.user_identity.access_key_id` `aws.cloudtrail.user_identity.session_context.session_issuer.arn` `aws.cloudtrail.resources.arn` `cloud.account.id` `azure.signinlogs.properties.app_id` `azure.signinlogs.properties.user_principal_name` `azure.signinlogs.properties.device_detail.device_id` `azure.signinlogs.properties.app_owner_tenant_id` `azure.graphactivitylogs.properties.service_principal_id` `azure.activitylogs.identity.claims.appid` `azure.platformlogs.identity.claim.appid` `azure.platformlogs.properties.log.user.username` `azure.tenant_id` `o365.audit.UserId` `o365.audit.ApplicationId` `o365.audit.AppId` `o365.audit.ClientAppId` `okta.actor.id` `okta.actor.alternate_id` `okta.authentication_context.external_session_id` `google_workspace.token.client.id` `kubernetes.audit.user.username` `kubernetes.audit.user.groups` `kubernetes.audit.impersonatedUser.username` `kubernetes.audit.sourceIPs` `kubernetes.audit.objectRef.namespace` `aws.eks.audit.user.username` `aws.eks.audit.user.groups` `aws.eks.audit.sourceIPs` `aws.eks.audit.objectRef.namespace` `winlog.event_data.SubjectUserName` `winlog.event_data.SubjectUserSid` `winlog.event_data.SubjectLogonId` `winlog.event_data.TargetUserName` `winlog.event_data.TargetUserSid` |
| ECS | The platform sets it | `event.action` `event.type` `event.category` `event.code` `event.kind` `event.outcome` `event.module` `event.dataset` `event.provider` `event.duration` `data_stream.dataset` `host.os.type` `process.pid` `process.parent.pid` `process.exit_code` `process.args_count` `process.parent.args_count` `process.interactive` `process.parent.interactive` `process.entry_leader.entry_meta.type` `process.hash.sha256` `process.code_signature.trusted` `process.code_signature.status` `process.code_signature.exists` `process.code_signature.subject_name` `process.code_signature.signing_id` `process.code_signature.team_id` `process.parent.code_signature.trusted` `process.parent.code_signature.subject_name` `process.parent.code_signature.team_id` `process.Ext.token.integrity_level_name` `dll.code_signature.trusted` `dll.code_signature.status` `dll.code_signature.subject_name` `dll.hash.sha256` `file.code_signature.status` `file.code_signature.trusted` `file.hash.sha256` `file.size` `source.as.number` `source.as.organization.name` `source.geo.country_iso_code` `source.geo.country_name` `destination.as.number` `destination.as.organization.name` `network.packets` `network.bytes` `network.protocol` `network.transport` `http.response.status_code` `aws.cloudtrail.user_identity.type` `aws.cloudtrail.user_identity.invoked_by` `aws.cloudtrail.event_category` `aws.cloudtrail.session_credential_from_console` `azure.signinlogs.category` `azure.signinlogs.properties.incoming_token_type` `azure.signinlogs.properties.authentication_protocol` `azure.signinlogs.properties.authentication_requirement` `azure.signinlogs.properties.authentication_processing_details` `azure.signinlogs.properties.is_interactive` `azure.signinlogs.properties.resource_id` `azure.signinlogs.properties.risk_state` `azure.signinlogs.properties.risk_level_aggregated` `azure.signinlogs.properties.status.error_code` `azure.signinlogs.properties.device_detail.is_managed` `azure.signinlogs.properties.device_detail.is_compliant` `azure.signinlogs.properties.device_detail.trust_type` `azure.identityprotection.properties.risk_state` `azure.identityprotection.properties.risk_level` `azure.auditlogs.operation_name` `o365.audit.UserType` `okta.outcome.reason` `okta.security_context.is_proxy` `github.actor_is_bot` `gcp.audit.request.metadata.ownerReferences.kind` `kubernetes.audit.verb` `kubernetes.audit.objectRef.resource` `kubernetes.audit.objectRef.subresource` `kubernetes.audit.annotations.authorization_k8s_io/decision` `aws.eks.audit.verb` `aws.eks.audit.objectRef.resource` `aws.eks.audit.objectRef.subresource` `winlog.event_data.IntegrityLevel` `winlog.event_data.Status` `winlog.event_data.GrantedAccess` `winlog.event_data.ObjectClass` `winlog.event_data.TicketOptions` `winlog.event_data.PrivilegeList` `winlog.event_data.CertIssuerName` |
| Sigma and Sysmon | The attacker types it | `CommandLine` `ParentCommandLine` `SourceCommandLine` `ScriptBlockText` `Payload` `ContextInfo` `Details` `NewValue` `OriginalFileName` `Product` `Company` `Description` `FileVersion` `ServiceName` `TaskName` `QueryName` `query` `DestinationHostname` `SourceHostname` `c-uri` `c-useragent` `cs-user-agent` `cs-referer` `cs-host` `cs-method` `cs-uri-query` `cs-cookie` `userAgent` `errorMessage` `Workstation` `WorkstationName` |
| Sigma and Sysmon | The attacker picks it by renaming, copying or choosing a folder | `Image` `ParentImage` `SourceImage` `TargetImage` `SourceParentImage` `ImageLoaded` `TargetFilename` `SourceFilename` `CurrentDirectory` `TargetObject` `PipeName` `ProcessName` `ParentProcessName` `NewProcessName` `CallingProcess` `Application` `ApplicationPath` `ModifyingApplication` `ImagePath` `ServiceFileName` `ObjectName` `RelativeTargetName` `ShareName` `FileNameBuffer` `ProcessNameBuffer` `CallTrace` `StartFunction` `StartModule` `exe` `RemoteName` `LocalName` |
| Sigma and Sysmon | The attacker has it after taking over that account, host or address | `User` `SourceUser` `TargetUser` `ParentUser` `SubjectUserName` `SubjectUserSid` `SubjectDomainName` `SubjectLogonId` `TargetUserName` `TargetUserSid` `TargetLogonId` `TargetServerName` `LogonId` `AccountName` `UserName` `ModifyingUser` `IpAddress` `IpPort` `SourceIp` `SourcePort` `DestinationIp` `DestinationPort` `ClientAddress` `RemoteAddress` `ServerAddress` `Computer` `sourceIPAddress` `userIdentity.arn` `actor.alternateId` |
| Sigma and Sysmon | The platform sets it | `EventID` `Channel` `Provider_Name` `EventType` `Initiated` `Protocol` `Signed` `Signature` `SignatureStatus` `Hashes` `Imphash` `IntegrityLevel` `GrantedAccess` `AccessMask` `AccessList` `ObjectClass` `ObjectType` `Attributes` `Action` `Status` `SubStatus` `Reason` `LogonType` `AuthenticationPackageName` `TicketEncryptionType` `TicketOptions` `SidHistory` `AllowedToDelegateTo` `CertThumbprint` `PackageFullName` `sc-status` `eventSource` `eventName` `eventType` `errorCode` `userIdentity.type` `responseElements` `QueryResults` `OpNum` |
| Microsoft tables | The attacker types it | `ProcessCommandLine` `CommandLine` `InitiatingProcessCommandLine` `InitiatingProcessParentCommandLine` `ProcessVersionInfoOriginalFileName` `ProcessVersionInfoProductName` `ProcessVersionInfoCompanyName` `InitiatingProcessVersionInfoOriginalFileName` `InitiatingProcessVersionInfoProductName` `InitiatingProcessVersionInfoCompanyName` `UserAgent` `HttpUserAgent` `HttpUserAgentOriginal` `UserAgentOriginal` `RequestURL` `RequestClientApplication` `RemoteUrl` `Url` `DnsQuery` `RegistryValueData` `RegistryValueName` `Subject` `SenderDisplayName` `AppDisplayName` `InitiatedByDisplayName` `AdditionalFields` `Hostname` `SrcHostname` |
| Microsoft tables | The attacker picks it by renaming, copying or choosing a folder | `FileName` `FolderPath` `PreviousFileName` `PreviousFolderPath` `InitiatingProcessFileName` `InitiatingProcessFolderPath` `InitiatingProcessParentFileName` `RegistryKey` `ActingProcessName` `ParentProcessName` `TargetProcessName` `Process` `NewProcessName` `ObjectName` |
| Microsoft tables | The attacker has it after taking over that account, host or address | `AccountName` `AccountUpn` `AccountSid` `AccountDomain` `AccountObjectId` `InitiatingProcessAccountName` `InitiatingProcessAccountSid` `InitiatingProcessAccountUpn` `InitiatingUserPrincipalName` `UserPrincipalName` `UserId` `UserIdentityArn` `UserIdentityUserName` `SessionIssuerUserName` `Caller` `CallerIpAddress` `CallerIPAddress` `ActorUsername` `TargetUsername` `TargetUserName` `SubjectUserName` `SubjectUserSid` `Account` `Computer` `DeviceName` `DeviceId` `IPAddress` `IpAddress` `ClientIP` `ClientIp` `SrcIpAddr` `DstIpAddr` `SrcPortNumber` `DstPortNumber` `SourceIP` `DestinationIP` `DestinationPort` `RemoteIP` `RemotePort` `LocalIP` `SourceIpAddress` `AppId` `ApplicationId` `ServicePrincipalId` `SenderFromAddress` `SenderFromDomain` `RecipientEmailAddress` |
| Microsoft tables | The platform sets it | `ActionType` `OperationName` `OperationNameValue` `Operation` `EventID` `EventName` `EventSource` `EventType` `EventSubType` `ResultType` `ResultDescription` `ResultReason` `Result` `Status` `ActivityStatusValue` `DvcAction` `DeviceAction` `DeliveryAction` `EmailDirection` `LogonType` `AccountType` `UserType` `UserIdentityType` `Category` `Severity` `RiskState` `RiskLevelDuringSignIn` `RiskLevelAggregated` `ConditionalAccessStatus` `AuthenticationRequirement` `IsInteractive` `AutonomousSystemNumber` `Location` `LocationDetails` `Country` `NetworkLocationDetails` `NetworkProtocol` `Protocol` `LoginResult` `SHA1` `SHA256` `MD5` `InitiatingProcessSHA256` `InitiatingProcessSignatureStatus` `InitiatingProcessSignerType` `InitiatingProcessIntegrityLevel` `ProcessIntegrityLevel` `ProcessTokenElevation` `ObjectClass` `ProviderName` `Type` |
| Splunk CIM | The attacker types it | `process` `parent_process` `process_command_line` `original_file_name` `service_name` `registry_value_data` `registry_value_name` `http_user_agent` `http_referrer` `url` `url_domain` `uri_path` `uri_query` `http_method` `query` `userAgent` `subject` `src_nt_host` `message` |
| Splunk CIM | The attacker picks it by renaming, copying or choosing a folder | `process_name` `process_path` `process_exec` `process_current_directory` `parent_process_name` `parent_process_path` `parent_process_exec` `file_name` `file_path` `registry_path` `registry_key_name` `service_path` `service_exec` `loaded_file_path` |
| Splunk CIM | The attacker has it after taking over that account, host or address | `user` `user_id` `src_user` `src_user_id` `dest_user` `src` `src_ip` `src_port` `src_mac` `dest` `dest_ip` `dest_port` `dest_mac` `dvc` `user_agent_id` `src_zone` `sender` `recipient` |
| Splunk CIM | The platform sets it | `action` `status` `status_code` `signature` `signature_id` `vendor_product` `eventtype` `sourcetype` `app` `authentication_method` `signature_version` `process_integrity_level` `process_hash` `file_hash` `dest_category` `src_category` `user_category` `record_type` `reply_code` `bytes_in` `bytes_out` `transport` `direction` `is_interactive` `severity` |
| CrowdStrike Falcon | The attacker types it | `CommandLine` `ParentCommandLine` `GrandparentCommandLine` `GrandParentCommandLine` `CallStackModuleNames` `CommandHistory` `ScriptContent` `ScriptContentName` `HostUrl` `ReferrerUrl` `HttpUrl` `HttpPath` `HttpHost` `HttpRequestHeader` `HttpUserAgent` `UserAgent` `DomainName` `OriginalFilename` `WindowTitle` `RegStringValue` `RegValueName` `ServiceDisplayName` `ServiceDescription` `TaskName` `TaskExecArguments` `TaskAuthor` `WmiQuery` `ClientComputerName` `RemoteHostname` `url.original` `url.path` `user_agent.original` `dns.question.name` `destination.domain` |
| CrowdStrike Falcon | The attacker picks it by renaming, copying or choosing a folder | `FileName` `ImageFileName` `FilePath` `ParentBaseFileName` `ParentImageFileName` `ParentImageFilePath` `GrandParentBaseFileName` `ContextBaseFileName` `ContextImageFileName` `TargetFileName` `TargetFilePath` `SourceFileName` `OriginalFilePath` `ServiceImagePath` `ServiceObjectName` `TaskExecCommand` `RegObjectName` `NamedPipeName` `ScriptingFileName` `process.name` `process.executable` `file.name` `file.path` |
| CrowdStrike Falcon | The attacker has it after taking over that account, host or address | `UserName` `UserPrincipal` `UserSid` `SourceUserName` `SourceAccountName` `SourceAccountUserName` `TargetAccountName` `AccountName` `ComputerName` `hostname` `aid` `RemoteAddressIP4` `RemoteAddressIP6` `RemotePort_decimal` `RemotePort` `RemoteIP` `LocalAddressIP4` `LocalPort` `LocalPort_decimal` `SourceEndpointAddressIP4` `SourceEndpointHostName` `aip` `UserIp` `source.ip` `destination.ip` `user.name` `user.email` `client.ip` |
| CrowdStrike Falcon | The platform sets it | `#event_simpleName` `event_simpleName` `event_platform` `#repo` `#Vendor` `#type` `#event.module` `#event.dataset` `#event.kind` `#event.outcome` `event.action` `event.outcome` `SHA256HashData` `MD5HashData` `SHA1HashData` `SignInfoFlags` `LogonType` `ProductType` `IntegrityLevel` `PatternId` `Severity` `Tactic` `Technique` `ExternalApiType` `RegOperationType` `FirewallRuleId` |
| Google UDM | The attacker types it | `command_line` `network.http.user_agent` `network.http.referral_url` `network.http.method` `target.url` `principal.url` `src.url` `about.url` `network.dns.questions.name` `network.email.subject` `network.email.from` `target.registry.registry_value_data` `target.registry.registry_value_name` `principal.process.file.file_metadata.pe.original_file_name` `target.process.file.file_metadata.pe.original_file_name` `file.exif_info.original_file` `target.hostname` |
| Google UDM | The attacker picks it by renaming, copying or choosing a folder | `process.file.full_path` `process.file.names` `file.full_path` `file.names` `registry.registry_key` `resource.name.pipe` |
| Google UDM | The attacker has it after taking over that account, host or address | `user.userid` `user.user_display_name` `user.email_addresses` `user.windows_sid` `user.product_object_id` `hostname` `asset.hostname` `asset.asset_id` `ip` `port` `principal.hostname` `mac` `ip_geo_artifact.location.country_or_region` `ip_geo_artifact.network.organization_name` `ip_geo_artifact.network.asn` |
| Google UDM | The platform sets it | `metadata.event_type` `metadata.product_event_type` `metadata.product_name` `metadata.vendor_name` `metadata.log_type` `metadata.description` `security_result.action` `security_result.severity` `security_result.rule_name` `security_result.category` `network.http.response_code` `network.direction` `network.ip_protocol` `network.application_protocol` `file.sha256` `file.md5` `file.sha1` `extensions.auth.mechanism` `extensions.auth.type` |
| Falco | The attacker types it | `proc.cmdline` `proc.args` `proc.exeline` `proc.env` `evt.args` `evt.arg.exe` `ct.useragent` `ka.useragent` `ka.uri` `proc.title` |
| Falco | The attacker picks it by renaming, copying or choosing a folder | `proc.name` `proc.exe` `proc.exepath` `proc.cwd` `fd.name` `fd.filename` `fd.directory` `fd.nameraw` `evt.arg.path` `evt.arg.name` `evt.arg.oldpath` `evt.arg.newpath` `evt.arg.linkpath` `evt.arg.target` `evt.arg.filename` |
| Falco | The attacker has it after taking over that account, host or address | `user.name` `user.uid` `user.loginuid` `user.loginname` `group.name` `group.gid` `fd.sip` `fd.cip` `fd.rip` `fd.lip` `fd.sip.name` `fd.sport` `fd.cport` `fd.rport` `container.name` `k8s.pod.name` `k8s.ns.name` `ka.user.name` `ka.sourceips` `ct.user` `ct.user.arn` `ct.srcip` `okta.actor.name` `gcp.user` `gcp.callerIP` `jevt.value[/actor]` |
| Falco | The platform sets it | `evt.type` `evt.dir` `evt.res` `evt.rawres` `fd.type` `fd.typechar` `fd.l4proto` `fd.connected` `container.id` `container.image.repository` `container.image.digest` `container.privileged` `proc.is_exe_upper_layer` `proc.is_exe_writable` `proc.is_exe_from_memfd` `proc.tty` `ka.verb` `ka.target.resource` `ka.target.subresource` `ka.response.code` `ct.name` `ct.src` `ct.error` `ct.user.identitytype` `gcp.methodName` `gcp.serviceName` `github.type` `github.action` `okta.evt.type` |
| Datadog | The attacker types it | `@http.useragent` `@http.url` `@http.url_details.path` `@http.referer` `@process.cmdline` `@process.args` `@userAgent` `@evt.request.userAgent` |
| Datadog | The attacker picks it by renaming, copying or choosing a folder | `@process.executable.path` `@process.executable.name` `@process.name` `@file.path` `@file.name` |
| Datadog | The attacker has it after taking over that account, host or address | `@usr.id` `@usr.name` `@usr.email` `@network.client.ip` `host` `@userIdentity.arn` |
| Datadog | The platform sets it | `source` `service` `status` `@evt.name` `@evt.outcome` `@evt.category` `@http.status_code` `@http.method` |
| SentinelOne | The attacker types it | `src.process.cmdline` `tgt.process.cmdline` `url.address` `event.dns.request` `cmdScript.content` `task.name` |
| SentinelOne | The attacker picks it by renaming, copying or choosing a folder | `src.process.name` `src.process.image.path` `tgt.process.name` `tgt.process.image.path` `tgt.file.path` `registry.keyPath` |
| SentinelOne | The attacker has it after taking over that account, host or address | `src.process.user` `endpoint.name` `src.ip.address` `dst.ip.address` `dst.port.number` |
| SentinelOne | The platform sets it | `event.type` `event.category` `endpoint.os` `src.process.verifiedStatus` `tgt.file.sha256` `src.process.publisher` |
| Exabeam | The attacker types it | `process_command_line` `url` `user_agent` `subject` `query` `domain` `web_domain` |
| Exabeam | The attacker picks it by renaming, copying or choosing a folder | `process_name` `process_path` `file_name` `file_path` `registry_path` `parent_process_name` |
| Exabeam | The attacker has it after taking over that account, host or address | `user` `src_ip` `dest_ip` `src_host` `dest_host` |
| Exabeam | The platform sets it | `activity_type` `outcome` `vendor` `product` `event_code` `method` `http_response_code` |

| Field | Note |
|---|---|
| `process.pe.original_file_name` | Set by whoever builds the file. A renamed system program keeps it. |
| `process.name` | process.executable with a protected folder is harder to borrow. |
| `process.executable` | Holder if the folder needs admin rights, for example `C:\Windows\System32`. |
| `source.ip` | An address behind a shared proxy or cloud is available to anyone. |
| `process.code_signature.subject_name` | Only with process.code_signature.trusted. A signer’s name alone can be made up. |
| `source.as.organization.name` | A cloud provider’s network is open to every customer of it. |
| `aws.cloudtrail.user_identity.invoked_by` | Set by AWS when a service makes the call. |
| `cs-user-agent` | Free text. |
| `app` | Depends on the add-on. |
| `AppDisplayName` | Anyone can register an application under any name. AppId is the one to use. |
| `azure.signinlogs.properties.app_display_name` | Anyone can register an application under any name. app_id is the one to use. |
| `file.path` | Holder if the folder needs admin rights. |
