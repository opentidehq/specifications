# RFC 0044: Evasion lints

- **RFC:** 0044
- **Title:** Evasion lints: find the bypasses a detection query leaves open, in every query language
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Spec:** on acceptance: `specs/evasion.md` (new) and `specs/validation.md`
- **Related:** [RFC 0045](0045-detection-mir.md) (the detection MIR, which every lint here reads), [RFC 0040](0040-query-contracts.md) (contracts, the prover, and three of the codes used here)

## Summary

A detection rule can be correct, tested and still easy to walk around. The [Adversarial Detection
Engineering
framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework)
(ADE) sorts the ways into 17 classes. This RFC goes through all of them and says, for each, what opentide
reports, how it finds it, and at which level.

- **Each lint is written once, over the detection MIR.** No language has its own copy. A language gets the
  lints when its queries lower.
- **The level says how sure we are.** `error`: the rule cannot work. `warning`: the gap was real in most
  findings we read, and there is something to change. `info`: a question the query cannot answer, for the
  author or their coding agent to think through.
- **Proofs do not replace it.** A proof shows that a query matches its contract. For 8 of the 17 classes the
  contract would have the same gap, and a lint can ask about 7 of those. For the other 9, a proved contract
  can settle the question and silence the lint (section 5).
- **It is linting and nothing else.** No key of the rule model changes, and no ADE id or finding code enters
  a rule's fields.

| ADE | Class | Codes | Highest level |
|---|---|---|---|
| 1-01 | Substring manipulation | `command_text_exact_spacing` | info |
| 1-02 | Normalization asymmetry | `join_keys_cleaned_differently` | info |
| 2-01 | Other method or program | `alternative_missing`, `alternative_to_review` | warning |
| 2-02 | Other version | `alternative_to_review` | info |
| 2-03 | Other location | `alternative_to_review` | info |
| 2-04 | Other file type | `alternative_to_review` | info |
| 3-01 | Process cloning | `program_name_only` | info |
| 3-02 | Aggregation hijacking | `first_seen_key_broad` | info |
| 3-03 | Timing and scheduling | `threshold_in_fixed_bins`, `schedule_gap` | warning |
| 3-04 | Event fragmentation | `one_event_needs_two_programs` | info |
| 3-05 | Lineage spoofing | `parent_process_only` | info |
| 3-06 | Limit saturation | `limit_fillable`, `limit_not_written` | warning |
| 3-07 | Ambient execution context | none | no lint |
| 4-01 | Gate inversion | `exclusion_attacker_controlled`, `exclusion_to_review` | warning |
| 4-02 | Conjunction inversion | `count_has_upper_bound` | info |
| 4-03 | Incorrect expression | `query_never_matches`, `one_event_needs_two_programs`, `privileged_account_excluded` | error |
| 4-04 | Field mismapping and semantics | `kql_unknown_column`, `sigma_unknown_field`, `missing_field_drops_event`, `letter_case_exact` | warning |

A companion page shows every class with its MIR and 85 examples: [Evasion lints for detection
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

A prototype ran on 2,440 public Elastic rules, and random samples of its findings were read by hand
([Evidence](#evidence)). Three findings were right most of the time: exclusions on text the attacker writes
(20 of 25), `powershell.exe` without `pwsh.exe` (19 of 20), and thresholds counted in fixed time bins (17 of
20). They are warnings, and touch 301 rules, 12%.

The others were right less often, or are true but may have no fix. Those are worth a question and not a
warning. The notes that could be counted touch 441 rules, 18%, and 333 of those get exactly one. A pull
request checks only the rules it changes, so an author sees one or two at a time.

A rule with no finding is not hard to evade. It has none of the faults these lints know.

### Why on the MIR

The alternative is to read each language's syntax tree. Exclusions, name lists and joins look different in
each, so every parser package would need code that finds them, and every lint would depend on all of it. The
MIR of RFC 0045 does that work once, for proofs and lints alike. It also records what a syntax tree does not
say:

| The MIR records | Classes that need it |
|---|---|
| Where a column came from: its lineage | 1-02, 3-02, 3-03, 4-02 |
| Whether every alert has to pass a condition: its position | 1-01, 3-01, 3-05, 4-01, 4-03 |
| What a test gives when the field is missing, and how it treats letter case | 1-01, 4-04 |
| Limits nobody wrote, with where they come from | 3-06 |
| The schedule and the query's own windows | 3-03 |
| Text the query compares with, in one form for every language | 2-01 to 2-04, 3-04 |

No class was found that needs the syntax tree. The MIR keeps the span of each part, so a finding still
points at the words the author wrote.

The cost is time. Until a language lowers, it has none of these lints.

## Detailed design

### 1. Affected specs

| Spec | Change |
|---|---|
| `specs/evasion.md` (new) | The lints, their levels, the catalogs and the allow comment |
| `specs/validation.md` | The codes below, reported by the `queries` check of `opentide lint` |

`query_never_matches`, `schedule_gap` and `limit_fillable` are RFC 0040's. This RFC changes one thing about
them: `query_never_matches` becomes an `error`, because a rule that can never alert is broken whatever its
author meant.

### 2. How a lint reads the MIR

A lint is a function from a checked module, its profile and the catalogs to findings. It MUST NOT read the
query text or ask which language it came from. Every lint uses a few shared questions:

- **Does every alert have to pass this?** The position rules of [specs/mir.md](../specs/mir.md).
- **Can anything still pass if these tests are false?** Set the chosen tests to false in Kleene's tables and
  evaluate the filters. This is how the lints on program and parent names work.
- **Can the attacker make this exclusion true alone?** Evaluate the exclusion with every test the attacker
  does not control set to false.
- **Which field and which functions is this column made of?** Its lineage.

A `box` or an `open` value gives no finding by itself, and a lint whose answer depends on one stays silent.
A partly lowered query can therefore miss findings and never invents one.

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

### 3. The catalogs

What a query cannot say comes from three small tables in opentide's `data/catalogs/robustness/`. Each row
has a source, and a wrong row is fixed there for all languages.

| File | Says | Example |
|---|---|---|
| `fields.toml` | who writes a field's value: the attacker freely, only by renaming a program, or not at all | `user_agent.original` is free text |
| `alternatives.toml` | sets of things that do the same job, each with a level and its exceptions | `powershell.exe`, `pwsh.exe`: warning |
| `programs.toml` | programs the system starts, which an attacker does not rename | `spoolsv.exe` |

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
2. Look for a space between two other characters in its value.
3. Stay silent when the same rule also tests the split arguments, or when the platform rebuilds the text
   from them, as Linux agents do.

**Reports:** Suspicious Child Process via Azure VM CustomScript Extension (EQL).
**Stays silent:** Suspicious Windows Powershell Arguments (EQL); Potential CVE-2025-32463 Sudo Chroot
Execution Attempt (EQL); Suspicious PowerShell Download (DLE-2026-00002) (Sigma).

**Limits.** It does not see string building, carets or encodings: every script-text rule would get the same
note. Limited to Windows, it speaks up on 6 of 2,440 Elastic rules. The proofs of RFC 0040 can show one
exact command that slips past, and that is a better finding than a guess.

#### ADE1-02 Normalization asymmetry: info

Two halves of a query clean the same value in different ways, so equal values stop matching. We point at a
join whose two keys come from the same field but went through different functions, and list both.

1. Take each pair of keys in the join.
2. Follow each one back to the field it came from: its lineage.
3. Report when the field is the same and the functions are not.

**Reports:** Account Created and Deleted in Short Timeframe (KQL); Logon followed by a password reset (SPL);
The same mistake in ES|QL (ES|QL).
**Stays silent:** The same rule, as Microsoft ships it today (KQL).

**Limits.** Different is not always wrong: one side may already be clean at the source. That is a question
for the author, so it stays a note.

#### ADE2-01 Other method or program: warning

The rule names one tool, and another tool does the same job. We warn when a rule lists powershell.exe and
never pwsh.exe, because the two are the same shell. For looser pairs, such as wscript and cscript or curl
and wget, we only ask.

1. Collect every program name the query accepts, in any field that holds one.
2. Compare them with small sets of interchangeable programs that ship with opentide.
3. Skip a set when the rule's own name says it is about that one program.

**Reports:** Windows Script Executing PowerShell (EQL); Symbolic Link to Shadow Copy Created (EQL);
Suspicious Explorer Child Process (EQL); Suspicious Microsoft HTML Application Child Process (EQL).
**Stays silent:** Docker Socket Enumeration (EQL); Csc.EXE Execution Form Potentially Suspicious Parent
(Sigma).

**Limits.** It only knows the pairs in its sets. Deleting shadow copies through COM instead of vssadmin
leaves no process at all, and no lint on the query can tell you that.

#### ADE2-02 Other version: info

The rule knows one version of an API, a path or a tool, and another version is in use. We ask when a rule
lists an old API call or a versioned path whose newer twin is in our sets.

1. Read the constants compared with an event name or a path.
2. Look them up in the versioned sets: old name, new name, since when.
3. Name the missing twin and link its documentation.

**Reports:** AWS RDS security group changes (DLE-2026-00004) (KQL); Persistence via PowerShell profile (EQL).
**Stays silent:** New access key, by name (SPL).

**Limits.** Somebody has to write each pair down, and they age. We start with cloud calls and PowerShell
profile paths, and add a pair only with a source for it.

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
one program silences the whole rule and the event holds something a rename doesn't change, such as the
original file name on Windows.

1. Set every test on a program's name to false and see whether anything can still pass.
2. Drop it when the program is started by the system, not by the attacker: spoolsv.exe is not renamed.
3. Look up which steadier field this log source has, and name it.

**Reports:** Disable Windows Firewall Rules via Netsh (EQL); Enumerating Domain Trusts via NLTEST.EXE (EQL);
Account Discovery Command via SYSTEM Account (EQL).
**Stays silent:** ETW Trace Evasion Activity (Sigma); Unusual Print Spooler Child Process (EQL); Potential
data transfer with cat (DLE-2026-00011) (EQL).

**Limits.** It would be the loudest note of all, so it is limited to Windows: 184 Elastic rules there,
against 619 on every system. On Linux there is no original name to suggest.

#### ADE3-02 Aggregation hijacking: info

The attacker trains the rule first: one harmless run, and the real one is no longer new. We ask when a
first-seen rule remembers only the host or the user, because any earlier use on that machine then hides the
attack.

1. Read the key of the history the alert is compared with.
2. Report when it holds only a host or a user and nothing about what was done.
3. Suggest a field the query already tests.

**Reports:** AWS CLI Command with Custom Endpoint URL (Kibana KQL); Microsoft Build Engine Started by a
Script Process (Kibana KQL); Potential Pass-the-Hash (PtH) Attempt (Kibana KQL).
**Stays silent:** AWS EC2 Instance Launched With User Data by Rare User (Kibana KQL); Potential Password
Spraying Attack via SSH (ES|QL).

**Limits.** A threshold that an attacker can stay under is not reported. Every threshold can be stayed
under, and the right number is a decision, not a mistake.

#### ADE3-03 Timing and scheduling: warning

The attacker spreads the work out so that it falls between the rule's time windows. We warn when a threshold
counts inside fixed clock bins, where a burst across the edge is split in two, and when the look-back is too
short to hold the query's own window.

1. Find a group whose key is a time rounded down.
2. Check that a filter after it compares a count with a minimum.
3. For the schedule, compare its interval with its look-back and the query's own window.

**Reports:** Potential Password Spraying Attack via SSH (ES|QL); AWS Discovery API Calls via CLI from a
Single Resource (ES|QL); Privileged Accounts Brute Force (ES|QL); Password spray, from the Sentinel
repository (KQL); Runs hourly, looks back one hour (Rule file).
**Stays silent:** Outlook opened through COM (DLE-2026-00009) (EQL).

**Limits.** We say nothing about sequences with a short maxspan. 160 of Elastic's 198 allow a minute or
less, any of them can be outwaited, and the right length depends on what the steps are.

#### ADE3-04 Event fragmentation: info

The rule wants the names of two programs in one event, but a pipe starts them as two events. We ask when one
event has to name two programs that normally run side by side, and suggest a sequence or an “or”.

1. Collect the words every alert needs in one command line.
2. Report when two of them are different known programs.
3. Stay silent when the process itself is a shell, since its own command line holds the whole pipe.

**Reports:** LSASS process reconnaissance (Sigma); Archive, then upload (SPL).
**Stays silent:** The same, asked of the shell (EQL); Web Server Spawned via Python (EQL).

**Limits.** It never fired on 2,440 Elastic rules. We keep it because the mistake is easy to make in a first
draft, and the note costs nothing until then.

#### ADE3-05 Lineage spoofing: info

On Windows a program can name any process as its parent, and the log believes it. We ask when a Windows rule
stops working once the parent is false, so the author knows what the rule rests on.

1. Set every test on a parent field to false and see whether anything can still pass.
2. Report only on Windows sources, where one documented call sets the parent.
3. Suggest a creator field when the source has one.

**Reports:** Conhost Spawned By Suspicious Parent Process (EQL); Unusual Parent Process for cmd.exe (EQL);
Bypass UAC via Event Viewer (EQL).
**Stays silent:** Potential Privacy Control Bypass via TCCDB Modification (EQL); Outlook opened through COM
(DLE-2026-00009) (EQL).

**Limits.** Usually the parent is the whole point of the rule and there is nothing to fix. 94 Windows rules
at Elastic would get this note, so it is one line and never fails a build.

#### ADE3-06 Limit saturation: warning

A join or a group keeps only so many rows. The attacker floods it, and their own row is the one dropped. We
warn when the proofs of RFC 0040 show that one sender can fill a limit. Until then, and wherever they can't
tell, we note a cut the query never mentions.

1. Read the limits on joins, subsearches and groups.
2. Every limit in the MIR says where it came from: the rule, a default, or the engine.
3. Report the ones the author did not write, with the number.

**Reports:** Rundll32 with no arguments and network traffic (SPL); Registry queries by reg.exe, from a
CrowdStrike sample (CQL); Failed logons, from a CrowdStrike sample (CQL); The same hunt, traffic outside
(SPL).
**Stays silent:** Sensors in reduced functionality (CQL).

**Limits.** We leave out ES|QL's 1,000 result rows, because the note would sit on every ES|QL rule. A limit
that only trims the output is not the problem here.

#### ADE3-07 Ambient execution context: no lint

The option the rule looks for sits in a config file or an environment variable, so the command line never
shows it. Nothing in the query. A lint would have to say “you read a command line” on every command-line
rule. This belongs in the instructions for your coding agent, as a question to ask when it writes the rule.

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
2. Ask who writes the values it tests, from a catalog of fields.
3. Report when a combination the attacker controls is enough. One steady field in the same exclusion is
   enough to stay silent.

**Reports:** AWS EC2 Encryption Disabled (Kibana KQL); AWS RDS DB Snapshot Created (Kibana KQL); Ingress
Transfer via Windows BITS (EQL); Remote File Download via PowerShell (EQL); Potential Linux Tunneling and/or
Port Forwarding via SSH Option (EQL); At Job Created or Modified (EQL); Suspicious Lsass Process Access
(EQL); Creation of Hidden Shared Object File (EQL).
**Stays silent:** At Job Created or Modified (EQL).

**Limits.** For 8 of the 20 true findings we read, the event had no better field. The author can only accept
the gap. Exclusions on a parent or a single argument stay out: 256 rules have one, and using it takes
another trick first.

#### ADE4-02 Conjunction inversion: info

Every alert needs one more condition to hold, and the attacker can break it by adding noise. We ask when a
rule drops results whose count is too high, because the attacker can always add one more event.

1. Follow the tested column back to a count, a list or a set.
2. Report a condition that needs it to stay at or below a number.
3. Skip times and durations, which more events don't push the same way. Exclusions on raw fields are 4-01.

**Reports:** GKE Endpoint Permission Enumeration (ES|QL); GKE Anonymous Endpoint Permission Enumeration
(ES|QL); Web Server Potential Command Injection Request (ES|QL); Rare Connection to WebDAV Target (ES|QL).
**Stays silent:** Privileged Accounts Brute Force (ES|QL).

**Limits.** Rarity rules need an upper bound to work at all. 50 of Elastic's 279 ES|QL rules that group have
one, and we have not yet judged a sample, so this stays a question.

#### ADE4-03 Incorrect expression: error

The logic is wrong before any attacker arrives: an “and” that should be an “or”, or a condition nothing can
meet. We report an error when no event can ever match. We ask when the logic is possible but unlikely, or
when it leaves out the most powerful accounts.

1. Combine the tests every alert has to pass on one field, and see whether any value is left.
2. Only where the field can hold one value. A list can equal two things at once, and the MIR says which it is.
3. The prover of RFC 0040 later finds the harder cases, with the same code.

**Reports:** Logon success and failure (KQL); A filter that empties the rule (SPL); Exact match on mixed
case (ES|QL); Suspicious shell script download (DLE-2026-00016) (KQL); PowerShell Suspicious Script with
Screenshot Capabilities (Kibana KQL); Security Software Discovery via Grep (EQL).

**Limits.** We found no plain contradiction in 2,440 published rules. It is a mistake of drafts, and the one
finding that should stop a merge.

#### ADE4-04 Field mismapping and semantics: warning

The field has another name, isn't filled, or doesn't mean what the author thought. No error, no alerts.
opentide already checks field names against each platform's schema. We add two notes: a “not equal” that
also drops events without the field, and an exact-case match on a Windows name.

1. Every test in the MIR says what happens when the field is missing. Report a negative test that then drops
   the event.
2. Skip it when the query checks the field is there.
3. Every text test says how it treats letter case. Report exact on a Windows path or program.

**Reports:** A Sigma field with the wrong capital (Sigma); A column from another table (KQL); AWS Access
Token Used from Multiple Addresses (ES|QL); Potential REMCOS Trojan Execution (EQL).
**Stays silent:** GKE Endpoint Permission Enumeration (ES|QL); The same exclusion in Splunk (SPL).

**Limits.** Both notes were right to act on in only 4 of the 20 we read, because the field is often always
there. They stay notes, one line each.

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

Two of the three measured warnings, exclusions the attacker controls and `pwsh.exe`, are in the last group.
So is 3-07, which neither a proof nor a lint can see.

So the two work together, under four rules:

1. **Lints read the contract too.** RFC 0040 lowers a contract's behaviours to the MIR. The lints MUST run
   on them as on a query, and point at the formula. This costs nothing extra to build.
2. **A proof silences the lint it settles.** When an obligation that covers a finding is proved at trust
   level `certified`, on that platform block, the finding is not reported. A refuted one is reported by the
   prover, with its trace, and the lint adds nothing.
3. **Anything less changes nothing.** `bounded`, `unknown`, `depends` and a waiver under `accept` leave the
   finding in place.
4. **A lint points at the missing question.** On a rule with a contract, `program_name_only` and
   `command_text_exact_spacing` give the `robust_to` obligation to add.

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
| 4-03 | Every contract gets a check that its behaviour can happen, and a query that never alerts misses all of it. Leaving out administrators stays a question for the lint. |
| 4-04 | A missing field or another letter case refutes the contract, with the event that was dropped. Unknown field names stay with today's checks. |

For a rule with no contract, the lints are all there is. Contracts are optional, arrive rule by rule, and
come later than the MIR. The lints also answer while the author types, and need no contract to start from.

The build cost is small because most of it is shared. The MIR, its semantics, lineage and position exist for
the proofs anyway. What the lints add is the shared questions of section 2, three catalogs and one short
pass per code.

### 6. What Verus proves about the lints

A lint that is wrong costs trust: an `error` on a working rule blocks a release, and a false "nothing can
pass this" sends an agent to change a good query. The lints of this RFC and those of RFC 0040's section 12
go in one new crate, `opentide-lint`, above `opentide-mir` and below `opentide-analysis`. It is proved in
full, under the rules of RFC 0040's section 16.

What a finding **claims** is proved. Whether it is **worth having** is not something a prover can say.

| Proved | Theorem |
|---|---|
| Can anything still pass? | If the answer is no, then for every row on which the chosen tests have the supposed outcomes, the filter is not true. The outcomes are the MIR's three: true, false, unknown |
| Can the attacker hide? | If the answer is yes, the exclusion is true on every such row, whatever the other tests give |
| `query_never_matches` | Reported only if no row passes. It is the one `error`, so it needs the strongest claim |
| Position and lineage | A condition said to stand before every alert does. A column's sources are all of its sources. Both are proved in `opentide-mir` and used here |
| Boxes and open values | They are unknown to every question, so no finding rests on what one of them does |
| Places | A finding's span is a span of the module, and lies inside the query |
| Allow comments | A comment removes findings of its own code at its own place, and no other |
| Proofs before lints | A finding is dropped for a proof only when a `certified` verdict covers its code, on its block |
| Every function | Ends, never panics, and gives the same findings in the same order for the same module |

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

Two of these theorems were tried on opentide's pinned Verus: the filter question on nested `all`, `any` and
`not` with three outcomes, and the contradiction between whole-number bounds on one column. The 224 lines,
code and proof together, verify in two seconds, 17 of 17, with no `assume` or `external_body`. Six planted
mistakes were all refused, among them treating a missing field as false, skipping the last condition, and
`>=` for `>` in the bounds. The contract of the central function reads:

```rust
/// Every outcome the filter can have on a row that agrees with `may`.
pub fn outcomes(p: &Filter, may: &Vec<May>) -> (r: May)
    ensures forall|row| agrees(row, may@) ==> has(r, eval(*p, row))
```

It is exact when each test appears once in the filter. When one appears twice, it may allow an outcome that
cannot happen. That can only lose a finding, never add one, which is the side to be wrong on.

### 7. Levels

One code has one default level, so `lint.toml` can move each fact on its own, as it does today:

```toml
[queries.codes]
program_name_only = "off"
exclusion_to_review = "warning"
```

A code MAY start as a `warning` only when at least 20 random findings on public rules have been read, at
least 80% were real, and its message says what to change. Every other new code starts as `info`. `error` is
for a rule that cannot work. `--strict` does not fail on `info`.

An `info` message asks one question and names the place. For a coding agent, the finding also carries what
the lint assumed, such as "`user_agent.original` is written by the caller", so the agent can check that
before it changes the rule or allows the finding.

### 8. Allowing a finding

A finding that has been reviewed is allowed with a comment on the line it points at, or on the key that
holds the query:

```yaml
query: |  # opentide:allow exclusion_attacker_controlled -- only the Terraform role can call this API
  event.action: "DisableEbsEncryptionByDefault" and not user_agent.original: (*Terraform*)
```

- The reason after `--` is REQUIRED.
- The comment is YAML's, so it is not part of the query and never reaches the platform.
- A comment that no longer matches a finding is reported at `info`, so old ones get cleaned up.

The rule model is untouched. Authors can still describe a gap in `fidelity.blind_spots` in their own words.
The lints neither read nor write it.

### 9. Fixtures

`fixtures/evasion/` holds one file per example of section 4: the module, the catalogs' rows it needs, and
the findings expected, an empty list included. ADE's published examples are among them. The same query in
two languages MUST give the same codes, unless the languages mean different things by it.

### 10. Implementation order

1. `opentide-lint` with the shared questions of section 2, proved from its first commit, and the three
   catalogs. The fixtures are hand-written modules. This needs only the MIR crate.
2. The three warnings with evidence, on the first language that lowers.
3. The notes, each with a sample read before it is considered for `warning`.
4. Each further language as it lowers. The lints do not change. The prototype's results on the public rules
   are the list to compare with.
5. What needs RFC 0040's prover: `limit_fillable`, the harder contradictions, and commands that slip past a
   text test.
6. When contracts arrive: the lints on their behaviours, and the rules of section 5 for dropping a finding.

Filters are enough for most of section 4, so lowering filters first in the most used languages brings the
lints forward.

### 11. Security and confidentiality

A finding explains how to evade a rule. It MUST NOT be sent anywhere the rule itself is not. In CI it
appears in the job's log and annotations, which a public repository shows to everyone, as it does the rule.

## Drawbacks

- **Nothing works until a language lowers.** Reading the syntax trees would bring a few lints sooner, at the
  price of code for each language that the MIR then makes useless.
- **Some notes have no fix.** For 8 of the 20 real exclusion findings, the event held no better field. The
  allow comment is the only answer there.
- **The catalogs are opinions about systems.** Whether an attacker controls a value depends on the attack.
  The tables take the common case.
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
- **One code per ADE class.** The classes overlap: the exclusion in *Ingress Transfer via Windows BITS*
  falls under three. A code per fault gives one finding with one fix, and its documentation names the
  classes.
- **Wait for the prover and build no lints.** It would leave every rule without a contract unchecked, and
  the 7 classes only a lint can raise unasked.
- **Leave the lint code unproved.** Its core is small, has an exact meaning in the MIR, and fails in ways
  that look right. Those are the reasons opentide proves code elsewhere.
- **Have a language model review each rule.** It can use these findings, and it is not repeatable enough to
  replace them.

## Evidence

The prototype is scratch code over the syntax trees of opentide's parsers and is not part of opentide.
Nothing ran on a tenant.

| Finding | Rules, of 2,440 | Read, worth fixing or recording | Level |
|---|---|---|---|
| Exclusion on text or a path the attacker writes | 212 | 20 of 25 | warning |
| `powershell.exe` without `pwsh.exe` | 43 | 19 of 20 | warning |
| Threshold in fixed time bins | 53 | 17 of 20 | warning |
| Exclusion on a program's name | 73 | 21 of 25 | info: often no better field |
| First-seen key too broad | 16 | 6 of 16 | info |
| Privileged account excluded | 50 | 4 of 20 | info |
| `!=` drops events without the field (ES\|QL) | 43 | 4 of 20 | info |
| Exact letter case on Windows | 27 | 4 of 20 | info |
| Rests on a program's name, Windows | 184 | not read | info |
| Rests on the parent, Windows | 94 | not read | info |
| Count with an upper bound (ES\|QL) | 50 | not read | info |
| `wscript` without `cscript`, `curl` without `wget` | 20 | not read | info |
| Windows command text with an inner space | 6 | not read | info |
| Two programs in one event | 0 | none to read | info |
| A plain contradiction | 0 | none to read | error |

- The rules are Elastic's prebuilt package 9.6.6: 1,127 EQL, 863 Kibana KQL, 450 ES\|QL. They hold no SPL or
  CQL, so `limit_not_written` has no count, and `join_keys_cleaned_differently` was not measured.
- An earlier form of the spacing lint, without the limit to Windows and to inner spaces, hit 48 rules and
  was right in 7 of 20. Its misses led to both limits.
- One reader (Claude) judged all samples from the rule text. With 20 to 25 findings each, a true share can
  be some 15 points away.
- Samples were random over findings, and one rule can appear more than once.

## References

- [Adversarial Detection Engineering
  framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework),
  Nikolas Bielski and Daniel Koifman, MIT licence, read at commit `af5eb64` (2026-12-16)
- [Elastic prebuilt detection rules](https://github.com/elastic/detection-rules), Elastic License 2.0
- [RFC 0045](0045-detection-mir.md) and [specs/mir.md](../specs/mir.md): predicates, open values, lineage
  and position
- [RFC 0040](0040-query-contracts.md), sections 5, 11, 12 and 16
