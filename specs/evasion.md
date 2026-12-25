---
spec: evasion
version: "1.1"
schema_id: null
status: normative
supersedes: null
---

# Evasion lints

## Summary

A detection rule can be correct, tested and still easy to walk around. The [Adversarial Detection Engineering framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework) (ADE), by Nikolas Bielski and Daniel Koifman, sorts the ways into 17 classes. This spec says for each class what opentide reports, how it is found, and at which level.

Each lint is written once, over the [detection MIR](mir.md), so it works in every query language that lowers. Levels, settings, allow comments and pages are those of [linting](linting.md). The reasons, the measurements on public rules and the lists in full are in [RFC 0044](../rfcs/0044-evasion-lints.md).

## Requirements

- A lint of this spec MUST read the checked module, its profile, the lists and what its columns hold, and nothing else. It MUST NOT read the query text or ask which language it came from.
- The same query in two languages MUST give the same codes, unless the languages mean different things by it.
- A lint whose answer depends on a `box` MUST stay silent. A finding that depends on an `open` condition MUST hold in every candidate.
- A lint MUST NOT guess: not which side of a join a column is from, not the operating system, not whether a column holds one value or many.
- `query_never_matches` MUST be reported only when no logs at all can raise an alert. It is an `error`.
- No ADE id and no finding code may enter a rule's fields. A finding is accepted with the [allow comment](linting.md#allowing-a-finding), and authors describe gaps in `fidelity.blind_spots` in their own words. The lints neither read nor write that key.
- An `info` message MUST ask one question and name the place. A finding's `assumes` MUST carry what the lint assumed, such as "`user_agent.original` is written by the caller".
- Each row of the lists MUST have a source whose licence allows the use made of it. LOLBAS, GTFOBins and LOOBins are GPL-3.0: opentide MUST link to them and MUST NOT ship a copy.
- What a finding claims MUST be proved in Verus, with the contracts of [RFC 0044, section 6](../rfcs/0044-evasion-lints.md#6-what-verus-proves-about-the-lints): no `assume`, no `external_body`.
- The framework MUST be credited wherever these lints are documented: the [page](linting.md#pages) of each lint that comes from an ADE class carries `credit`, which names the class, the framework with a link, its authors and its licence. An implementation MUST also credit it in its own third-party notices.
- A finding explains how to evade a rule. It MUST NOT be sent anywhere the rule itself is not.
- Each lint MUST be measured again on the public corpora of RFC 0044 before it ships, and MUST meet the bar for its level in [linting](linting.md#requirements). One that misses it ships at a lower level, or not at all.

## Definition

### The classes and their codes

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

The classes, their numbers and their names, some shortened, are ADE's: [Adversarial Detection Engineering framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework), Copyright (c) 2026 Nikolas Bielski, MIT licence, maintained by Nikolas Bielski and Daniel Koifman, read at commit `af5eb64` (2026-12-16). The codes, levels, lists and the way each class is found are opentide's, and the framework's authors have not reviewed them.

The highest level is that of the class's strongest code. The defaults are in [lints/catalogue.toml](../lints/catalogue.toml), and [lints/pages/](../lints/pages) holds a page for each code of this spec.

### How a lint reads the MIR

Every lint uses a few shared questions:

- **Does every alert have to pass this?** The position rules of [mir](mir.md).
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

### The lists

What a query cannot say comes from five lists in opentide's `data/catalogs/robustness/`. [RFC 0044, Appendix A](../rfcs/0044-evasion-lints.md#appendix-a-the-lists-in-full) holds
their first content in full, 3,461 names with their sources. A wrong row is fixed in opentide, once for every language.

| File | Holds | Size |
|---|---|---|
| `programs.toml` | programs that are one thing under several names, that start each other, or that do the same job | 184 sets, 938 names |
| `operations.toml` | audit events with the same effect: AWS, Entra, Azure, Microsoft 365, Google Cloud, Kubernetes, Okta, GitHub, Windows | 107 sets, 591 names |
| `places.toml` | folders, registry keys, file types and addresses that belong together | 42 sets, 494 names |
| `spellings.toml` | the ways to write one option or command: PowerShell's options and aliases, and the options of common tools | 517 forms |
| `fields.toml` | who writes each field: the attacker freely, by renaming, by taking over an account, or not at all | 921 fields, in 10 schemas |

#### How a set is used

- **`core`** holds the members a rule on this subject is expected to name. Only a missing `core` member
  gives a finding.
- **`also`** holds every other known member. The finding lists them, and an agent can ask for them. They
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

A field missing from `fields.toml` in an exclusion gives `exclusion_to_review`, which says that opentide does not know who writes it.

`fields.toml` gives each field two more columns. `role` says what it holds: a command line, split arguments, a program's name or path, the parent's, the original file name, the creator, an operation, a path, an extension, a host or a user. `system` is `windows`, `linux`, `macos` or empty.

No list can hold what an attacker brings or renames. A message therefore says "these are known", never "these are all".

### How each class is found

#### ADE1-01 Substring manipulation: info

The rule looks for a piece of text, and the attacker writes the same command differently. Windows keeps a command as it was typed, so a second space breaks the match and the command still runs.

1. Find a text test on a raw command line that every alert has to pass.
2. Look for a space between two other characters in its value. A space inside quotes, a folder, a registry key
   or a fixed name such as `Remote Desktop Users` is part of the name, and is left out.
3. Stay silent when the text holds three spaces or more. It is then a whole command copied from one report.
4. Stay silent on `-k` with the name of a service group, and on `accepteula`: Windows and the tools write those themselves.
5. Stay silent when the same rule also tests the split arguments, or when the platform rebuilds the text
   from them, as Linux agents do.

#### ADE1-02 Normalization asymmetry: info

Two halves of a query clean the same value in different ways, so equal values stop matching.

1. Take each pair of keys in the join.
2. Follow each one back to the field it came from: its lineage.
3. Report when the field is the same and only one side was lower-cased, upper-cased or trimmed. Splitting
   and parsing give different values on purpose.
4. Stay silent on a field the source always writes in one case, such as a file hash in Defender.

#### ADE2-01 Other method or program: info

The rule names one tool, and another tool does the same job. PowerShell 5 and 7 have a code of their own, every other set gives `alternative_to_review`.

1. Collect every program name the query accepts, in any field that holds one. The parent's name does not count,
   nor does a full path that only one of the twins has, such as `...\WindowsPowerShell\v1.0\powershell.exe`, nor a rule
   on `-version 2`, which only the old one runs.
2. Compare them with the program lists. One name is enough for twins such as powershell.exe and pwsh.exe.
3. For tools that only share a job, ask when the rule already lists two or more of them and most of its list
   is about that job. One name alone says nothing about what the author wants covered.
4. Stay silent when the rule is limited to machines the author typed in, or that another query found. It is then a
   hunt on known machines.

#### ADE2-02 Other version: info

The rule knows one version of an API, a path or a tool, and another version is in use.

1. Read the constants compared with an event name or a path.
2. Look them up in the versioned sets: old name, new name, since when.
3. Name the missing twin and link its documentation.

#### ADE2-03 Other location: info

The rule watches one folder or registry key, and the same file works from another.

1. Expand each path the query accepts into plain prefixes, so HKLM, HKEY_LOCAL_MACHINE and \REGISTRY\MACHINE
   are the same place.
2. Check whether the paired place is covered by any value.
3. Name the missing one.

#### ADE2-04 Other file type: info

The rule lists some file extensions, and the attacker uses the next one.

1. Collect the extensions a query accepts, from extension fields and from the end of file names.
2. Match them with families: archives, Office files with macros, scripts Windows runs on a double click.
3. Ask only when two or more of a family are present, since one alone is usually on purpose.

#### ADE3-01 Process cloning: info

The attacker copies a program, gives the copy a new name, and the rule stops seeing it. The event often holds something a rename does not change, such as the original file name on Windows.

1. Let every comparison with a program's name fail, and see whether anything can still pass.
2. Report only on the start of a process, and only when every name is in `programs.toml` as one a user can
   start. The system starts `lsass.exe`, `svchost.exe` and `spoolsv.exe`, and a renamed copy of those does
   nothing for an attacker.
3. Stay silent when the rule also requires a particular parent. The program's name is then one half of the
   pattern, and renaming the child is not the easy way out.
4. Stay silent when the name is part of a full path from the drive on, and when the rule is limited to given machines. In
   Defender, `InitiatingProcessFileName` in `DeviceProcessEvents` is the parent, and only that table records a start.
5. Look up which steadier field this log source has, and name it.

#### ADE3-02 Aggregation hijacking: no lint

The attacker trains a first-seen rule with one harmless run, and the real one is no longer new. For most such rules, "first on this host" is what the author wants to know, so there is no lint. The instructions for coding agents ask which harmless event would use up the alert, and whether the key can also hold what was done.

#### ADE3-03 Timing and scheduling: warning

The attacker spreads the work out so that it falls between the rule's time windows. `threshold_in_fixed_bins` finds a burst that the edge of a clock bin splits in two. `schedule_gap` finds a look-back too short to hold the query's own window ([linting](linting.md)).

1. Find a group whose key is a time rounded down.
2. Check that a filter after it, or the alert's own trigger, compares a count with a minimum of 2 or more, also
   behind a label or an `if`. The size of a collected list counts too, such as `array_length(make_set(IP)) > 10`. A minimum of 1 loses nothing at the edge, and a count of the bins themselves is not one.
3. The group may be a `group` or the partition of a `window`: `arg_max(Timestamp, *)` lowers to the second.
4. Leave out a count that only builds an exclusion, on the right of an `anti` join.
5. For the schedule, compare its interval with its look-back and the query's own window.

#### ADE3-04 Event fragmentation: info

The rule wants the names of two programs in one event, and a pipe starts them as two events.

1. Collect the words every alert needs in one command line.
2. Report when two of them are different known programs.
3. Stay silent when the process itself is a shell, or when one of the two takes a command as its argument, as
   `schtasks`, `wmic`, `sudo` and `powershell` do. One command line then holds both.

#### ADE3-05 Lineage spoofing: no lint

On Windows a program can name any process as its parent, and the log believes it. In most rules on a parent, the parent is the point of the rule, so there is no lint. The instructions for coding agents ask whether the source records the process that really started it.

#### ADE3-06 Limit saturation: warning

A join or a group keeps only so many rows. The attacker floods it, and their own row is the one dropped. `limit_fillable` says so when the proofs of [contracts](contracts.md) show that one sender can fill the limit. Everywhere else, `limit_not_written` notes a cut that the query does not mention.

1. Read the limits on joins, subsearches and groups.
2. Every limit in the MIR says where it came from: the rule, a default, or the engine.
3. Report the ones the author did not write, with the number. `arg_max` keeps one row because the author asked for
   the latest one, so it is not reported. A cut that only limits the result, with nothing but
   renaming and output after it, is not reported.
4. Three cuts matter: rows dropped before an inner join, one row kept per key when a later test reads a column
   of it, and a capped list when a later test could read what was cut. A list that is only shown, or that adds
   detail through a left join, loses no alert.

#### ADE3-07 Ambient execution context: no lint

The option the rule looks for sits in a config file or an environment variable, so the event never holds it. Nothing in the query says so, and there is no lint. The instructions for coding agents ask for a second rule on the effect: the connection, or the file.

#### ADE4-01 Gate inversion: warning

The rule has an exclusion, and the attacker can make it true. `exclusion_attacker_controlled` is for text or a path that the attacker writes. `exclusion_to_review` is for a program's name, and for a field that is in no list.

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

#### ADE4-02 Conjunction inversion: info

Every alert needs one more condition to hold, and the attacker can break it by adding noise.

1. Follow the tested column back to a count, a list or a set.
2. Report a condition that needs it to stay below or at a number. An exact number, and a count of the
   group's own key, are not reported. Nor is a count of different hosts: raising that one costs the attacker
   another host. Counting hosts instead of events is therefore the fix the note names.
3. Skip times and durations, which more events don't push the same way. Exclusions on raw fields are 4-01.

#### ADE4-03 Incorrect expression: error

The logic is wrong before any attacker arrives: an "and" that should be an "or", or a condition nothing can meet.

1. Combine the tests every alert has to pass on one field, and see whether any value is left.
2. Only where the column holds one value ([How a lint reads the MIR](#how-a-lint-reads-the-mir)). A list can equal two things at once.
3. Report the error only when no alert is possible at all. A rule that alerts when nothing arrives, such as a
   missing heartbeat, can alert without a row.
4. The prover later finds the harder cases, with the same code.

#### ADE4-04 Field mismapping and semantics: warning

The field has another name, is not filled, or does not mean what the author thought. The checks of field names against each platform's schema cover it: `kql_unknown_column` and `sigma_unknown_field`. This spec adds nothing.

### Lints and proofs

A proof compares a query with its [contract](contracts.md), and the contract can have the same gap. So the two work together:

1. **Lints read the contract too.** They MUST run on the behaviours of a contract as on a query, and point at the formula.
2. **A proof silences the lint it settles.** When an obligation that answers a finding is `proved` or `refuted` at trust level `certified`, with no assumption, on that block and for every tenant of it, the finding MUST NOT be reported.
3. **Anything less changes nothing.** `bounded`, `unknown` and `depends` leave the finding in place, also when they are `certified`. So does a proof that assumes something.
4. **A lint points at the missing question.** On a rule with a contract, `program_name_only` and `command_text_exact_spacing` give the `robust_to` obligation to add.

| Settled by | Codes |
|---|---|
| an `exact` or `catches` obligation of the block | `join_keys_cleaned_differently`, `threshold_in_fixed_bins`, `one_event_needs_two_programs`, `limit_fillable`, `limit_not_written`, `count_has_upper_bound`, `query_never_matches` |
| `robust_to(whitespace)` on the finding's field | `command_text_exact_spacing` |
| `robust_to(rename(...))` of the finding's field | `program_name_only` |
| nothing | every other code. `schedule_gap` is arithmetic and already exact |

## Relationships

- [linting.md](linting.md): levels, groups, settings, allow comments and pages
- [mir.md](mir.md): what every lint here reads
- [contracts.md](contracts.md): the proofs that settle some findings, and `query_never_matches`, `schedule_gap` and `limit_fillable`
- [validation.md](validation.md): where the codes are reported

## Defaults & overrides

Every code is in the group `evasion`, except `query_never_matches` and `schedule_gap`, which are in `reliability`. A team moves the group, or one code, in [`lint.toml`](linting.md#the-file). The lists are opentide's and have no override.

## Examples

[fixtures/evasion/](../fixtures/evasion) holds one file per example of the lints' pages: the query, the module it lowers to, and every code of this spec that is reported on it, an empty list included. The modules were written by opentide's own lowerings and the codes by the prototype of RFC 0044. `scripts/test_evasion.py` checks that each module is valid and that the fixtures and the pages agree. The implementation MUST give the same codes.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-12-25 | Initial spec from accepted [RFC 0044](../rfcs/0044-evasion-lints.md). |
| 1.1 | 2026-12-25 | Credit for the ADE framework and its authors, on each lint's page and in an implementation's notices. |
