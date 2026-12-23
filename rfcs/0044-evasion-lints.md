# RFC 0044: Evasion lints

- **RFC:** 0044
- **Title:** Evasion lints: find the bypasses a detection query leaves open, in every query language
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Spec:** on acceptance: `specs/evasion.md` (new), `specs/validation.md`, `specs/languages/`, a new `rule::2.x` for the key in section 6
- **Related:** [RFC 0045](0045-detection-mir.md) (the detection MIR), [RFC 0040](0040-query-contracts.md) (contracts and evasion classes), [RFC 0012](0012-rule-document-shape.md) (`fidelity.blind_spots`), [RFC 0025](0025-exclusions-on-every-platform.md) (exclusions)

## Summary

A detection query can be correct for its vendor and still be easy to walk past: an exclusion that the
attacker can satisfy by choosing a file name, a program recognised only by its name, a threshold that
resets on the hour. The [Adversarial Detection Engineering framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework)
(ADE) names these faults in 4 categories and 17 classes, and lists a static analyser as open work.
opentide already parses 14 query languages into full syntax trees, so it can be that analyser.

This RFC proposes:

1. **The condition view**, a small table of facts about a query's filters that each language fills in
   from its syntax tree. A lint is written once over the view and works in every language that fills it.
2. **Twelve new lint codes** that need only the syntax tree, the catalogs and the rule file.
   They do not wait for the detection MIR ([mir::1.0](../specs/mir.md), RFC 0045) to be built.
3. **A line between those lints and the ones that do wait.** A finding belongs on the tree when it stays
   true whatever the rest of the query does. Findings about where a value came from, whether two
   conditions can hold together, or how many rows arrive need the MIR. Claims about every possible
   rewrite of a command need its prover too.
4. **An evasion surface report** that says which single move by an attacker silences a rule. It is a
   report and not a lint, because some of those moves have no fix inside the query.

A prototype of the view for five languages ran on 2,440 public Elastic rules. In 212 of them an attacker
can satisfy an exclusion by choosing text or a path. In a sample of 25 such findings, 20 held up when
read by hand.

## Motivation

### These faults pass every check we have

Elastic's public rule "Ingress Transfer via Windows BITS" detects a file downloaded through the Windows
background transfer service. ADE published three bypasses of it. This is part of the query:

```eql
file where host.os.type == "windows" and event.action == "rename" and
  process.name : "svchost.exe" and file.Ext.original.name : "BIT*.tmp" and
  (file.extension : ("exe", "zip", "rar", "bat", "dll", "ps1", …) or
   file.Ext.header_bytes : "4d5a*") and
  not file.path : ("?:\\Program Files\\*", …) and
  /* lot of third party SW use BITS to download executables with a long file name */
  not length(file.name) > 30 and
  not file.path : ("?:\\Users\\*\\AppData\\Local\\Temp*\\wct*.tmp", …)
```

The query parses, its fields exist, and it finds an ordinary download. It also ignores any download saved
under a name longer than 30 characters, and the attacker picks the name. No vendor's validator reports
that, no test fails unless its author already thought of the bypass, and the query is not wrong in any way
a type checker could see.

The same fault takes a different form in each language and platform:

- "Remote File Download via PowerShell" (EQL) ignores any DLL with an eight-character name in the user's
  Temp folder.
- Several AWS rules (Kibana KQL) ignore API calls whose user agent contains `Terraform` or `Pulumi`. The
  caller sets the user agent.
- PowerShell rules (Kibana KQL) ignore scripts that contain a few strings from known tools. The script's
  author can paste them into a comment.

Many of these exclusions are reasonable trades against noise. What is missing is that the author is told
about the trade, and that the next reader can see it was made on purpose.

### Why opentide can do this

Text search cannot find these faults reliably. A search for `not … file.name` also matches the harmless
`not (file.name : "x" and process.code_signature.trusted == true)`, where the attacker would have to forge
a signature as well. Telling the two apart takes the structure of the condition: what is negated, what is
joined by `and`, and which field each value is compared with. opentide has that for every language it
supports, without a tenant, in the command line, the editor and the MCP server.

### Why not wait for the MIR

The [detection MIR](../specs/mir.md) gives every query one meaning, and RFC 0040's prover on top can show
that no renamed or reformatted command gets through. That is the right place for the hard questions. The MIR
is an accepted spec whose implementation is only starting
([opentide#4526](https://github.com/opentidehq/opentide/issues/4526)). Most of ADE's
published bypasses do not need it: 9 of its 16 give a finding from the syntax tree alone (see
[Evidence](#evidence)). Those lints can ship first and gain precision later under the same
codes.

## Detailed design

### 1. Affected specs

| Path | Change |
|---|---|
| `specs/evasion.md` | New: the condition view, the field-control catalog, the codes and the surface report |
| `specs/validation.md` | The codes of section 4, under the `queries` check |
| `specs/languages/*.md` | A short "Condition view" section per language: how each operator reads (section 2) |
| the next `rule::2.x` | `fidelity.blind_spots[].codes` (section 6) |
| RFC 0040, sections 12 and 14 | Five of its lints get an earlier, partial implementation, and its robustness data gains the tables of section 3 |

This pull request adds the RFC only. The specs, fixtures and catalogs land when it is accepted.

### 2. The condition view

Each language engine turns a parsed query into the same small structure:

```rust
struct Conditions { steps: Vec<Step>, bounds: Vec<Bound> }

/// One event the query looks for: the whole query, or one term of a sequence.
struct Step { role: Role /* Required | Absent | OneOf */, cond: Cond, span: Span }

enum Cond { All(Vec<Cond>), Any(Vec<Cond>), Not(Box<Cond>), Atom(Atom), Unread(Span) }

struct Atom {
    field: Field,           // as written, and its name in the event model when known
    op: Op,                 // Equal, Prefix, Suffix, Contains, Word, Glob, Regex, Length, Compare, Exists
    values: Vec<Literal>,
    over: Over,             // any value matches, or all of them must
    case: Case,             // Exact | Ascii | Simple | Full | Unknown
    missing: Missing,       // Keeps | Drops | Unknown: the row, when the field is absent
    span: Span,
}

/// A place where the query counts or cuts: a time bin, a window, a group or row limit.
struct Bound { kind: BoundKind, value: Option<Literal>, engine_default: bool, span: Span }
```

The words are the MIR's. An `Atom` is the part of a MIR
[test](../specs/mir.md#predicates) that a syntax tree can give: `op`, `values`, `case`, with `over` as its
`match`. `missing` is the test's
[missing outcome in place](../specs/mir.md#three-readings), `role` is its position, and `Unknown` stands
where the MIR writes an open value. `Length` is a comparison of a `length` call in the MIR.

`case` and `missing` are the reason one lint can serve many languages. The same exclusion
reads differently in each:

| Language | An exclusion as written | Letter case | A row without the field |
|---|---|---|---|
| EQL | `not file.name : "wct*"` | folded | `Unknown` until confirmed on the engine |
| Kibana KQL | `not file.name: wct*` | `Unknown`: the index mapping decides | kept |
| ES\|QL | `NOT file.name LIKE "wct*"` | exact | dropped |
| Kusto | `FileName !startswith "wct"` | folded | kept: a missing string is empty |
| SPL | `file_name!="wct*"` | folded | dropped |
| SPL | `NOT file_name="wct*"` | folded | kept |
| Sigma | `filter` with `FileName\|startswith: wct` | folded | the backend decides: `Unknown` |

Rules for the view:

- **It is partial, and says so.** An expression the extractor cannot read becomes `Unread`, and a property
  the language spec does not settle becomes `Unknown`. A lint MUST NOT report a finding that depends on an
  `Unread` or `Unknown` part. The view may miss a fault; it may not invent one.
- **It covers filters that every alert passes through.** The extractor reads conditions before the first
  aggregation and follows a KQL `let` that is a literal list. A condition in one branch of a `union` is
  marked as one of several steps, so a finding there says "this branch".
- **It is not a second MIR.** It has no evaluation, no data flow between stages and no row counts. A lint
  that needs one of those belongs to section 5.
- **It has one producer per language.** Today that is the syntax tree. Once a language lowers to the MIR,
  the module's predicates produce the same structure and the lints do not change. An `open` value becomes
  `Unknown`, a `box` becomes `Unread`, and `at` and `via` give the span. Before the switch both producers run
  over the public rules, and every difference is explained as a fault of one or the other. Then the
  syntax-tree producer for that language is removed
  ([opentide#4525](https://github.com/opentidehq/opentide/issues/4525)).
- **Field names are mapped outside the MIR.** A MIR term holds the column as the query names it. The lint
  applies the catalogs of section 3 to find the event model's name, whichever producer it reads.

The engine trait gains `fn conditions_for(&self, source, setting) -> Option<Conditions>`, built from the tree
that `analyze_for` has already parsed. In the prototype an extractor is about 40 lines per language.

#### What each language can fill in

| Languages | View | First release |
|---|---|---|
| EQL, Kibana KQL, ES\|QL, Kusto, Sigma | filters, and time bins in Kusto and ES\|QL | yes: prototyped |
| SPL, CQL, Lucene, S1QL, Datadog, Exabeam, YARA-L | filters; group, row and subsearch limits in SPL and CQL | second release |
| Falco | filters, once the block's macros and lists are resolved, as `validate` already does | second release |
| YARA | none: a rule reads a file's bytes, and few ADE classes apply | no |

### 3. The data the lints read

ADE's faults are about who controls a value. That is knowledge about operating systems and log sources and
not about query languages, so it is data, kept with RFC 0040's evasion classes in
`data/catalogs/robustness/` and keyed on the event model's field names. The schema catalogs
the engines already ship map a platform's columns to those names, and RFC 0040's binding catalogs take over
when they land.

```toml
# fields.toml: who can choose the value without giving up the attack
[[field]]
name = "file.name"
control = "text"          # the attacker writes it freely
[[field]]
name = "file.path"
control = "path"          # free only under a folder the user can write to (paths.toml)
[[field]]
name = "process.name"
control = "name"          # needs a renamed copy of the program
[[field]]
name = "process.code_signature.trusted"
control = "none"

# alternatives.toml: things that do the same job
[[set]]
id = "powershell"
members = ["powershell.exe", "pwsh.exe"]
reason = "PowerShell 7 installs as pwsh.exe"
source = "https://learn.microsoft.com/powershell/scripting/whats-new/migrating-from-windows-powershell-51-to-powershell-7"
ade = "ADE2-01"

# programs.toml: who starts the program
[[program]]
name = "svchost.exe"
started_by = "system"     # renaming a copy does not move the service's behaviour to it
```

| Control | Means | Examples |
|---|---|---|
| `text` | the attacker writes the value | script text, command line, file name, user agent, URL, DNS name |
| `path` | the attacker chooses among folders they can write to | `C:\Users\*`, `/tmp/*`, `*\setup.exe` with no fixed folder |
| `name` | needs a copied or renamed program | `process.name`, `Image` |
| `parent` | needs another process to start the program | `process.parent.name` |
| `none` | recorded by the system or needs admin rights | signatures, hashes, user id, `C:\Windows\System32\*` |

A field with no row has no known control, and no lint fires on it. Every row carries a source. A workspace
MAY add rows for its own log sources in `lint.toml`.

### 4. Lints that need only the syntax tree

All of them are reported by the `queries` check, so they appear in `opentide lint`, in the editor as the
author types, and in the MCP server's lint tool. Each finding points at the exact clause, and each code's
`opentide explain` page names its ADE classes.

| Code | Default | When | ADE |
|---|---|---|---|
| `exclusion_attacker_controlled` | warning; info when a program must be renamed | An exclusion on the path of every alert can be made true through fields the attacker controls alone. | 1-01, 4-01, 4-02 |
| `exclusion_privileged_account` | info | `root`, `SYSTEM` or another privileged account is excluded on its own, in a rule whose ATT&CK tactic is not Privilege Escalation. | 4-03 |
| `program_name_only` | info | A program the attacker starts is recognised only by its name, on a source that also records its original file name, hash or signature. | 3-01 |
| `alternative_missing` | info | A list of programs, folders, registry hives, file types or API calls has one member of a known set and not the others. | 2-01 to 2-04 |
| `requires_two_alternatives` | info | One event must name two programs that do the same job, or two that a shell pipe starts as separate processes (`curl` and `wget`; `tasklist` and `findstr`). | 3-04, 4-03 |
| `case_sensitive_match` | info | A Windows file or program name is compared with exact letter case. | 1-01, 4-04 |
| `literal_spacing` | info | A command-line literal contains a space that the command does not need to be written that way. | 1-01 |
| `baseline_key_broad` | info | A "first seen" rule keys only on the host or the user, so one harmless use hides every later one. | 3-02 |
| `threshold_in_fixed_bins` | info | A count per fixed time bin is compared with a threshold, so activity across a bin's edge is split. | 3-03 |
| `limit_default_unstated` | info | An operator cuts its groups or rows at a default the query does not state; with the number from the language's catalog. | 3-06 |
| `join_key_normalised_differently` | info | The two sides of a join clean the same key with different functions, read from the text of each branch. | 1-02 |
| `negation_drops_missing` | info | `!=` or `NOT LIKE` also drops rows without the field, in a language whose spec settles that. | 4-04 |

**How `exclusion_attacker_controlled` decides.** Take each negated condition that every alert must pass.
Ask whether it can be true using only atoms whose field the attacker controls: every part of an `and`, at
least one part of an `or`. `Unread` and unknown fields count as no. This handles nesting, so
`not (file.name : "x" and code_signature.trusted == true)` gives no finding, and adding the signature is
the fix that the message suggests. An exclusion that needs only a chosen parent process is left to the
surface report: 256 rules have one, and in the hits read by hand most were weak.

The finding on the rule above, as proposed:

```text
warning[exclusion_attacker_controlled]: the attacker can make this exclusion true
  ┌─ ingress_transfer_bits.yaml:41:7
41 │   not length(file.name) > 30 and
   │       ^^^^^^^^^^^^^^^^^^^^^^ file.name is chosen by whoever starts the download
   = a download saved under a name of 31 or more characters never alerts
   = help: also require something the attacker cannot choose, or record the gap in
     fidelity.blind_spots
   = ADE4-02, ADE1-01
```

The same check runs on the exclusions of RFC 0025, in the rule and in `exclusions.toml`. There the finding
is on the exclusion entry, because that is where the fix goes.

**From RFC 0040's list.** Five of its lints get a partial version on the tree, under the same codes, and
the MIR later widens what they find: `schedule_gap` when the window is a literal, `join_on_time_bucket` when both
keys are `bin()` calls, `alert_column_missing` where the engine already tracks columns (Kusto),
`query_never_matches` for one field required to equal two values, and `exclusion_no_effect` for an exclusion on
a value its own query already rules out by equality.

**When a code may warn.** A new code starts at `info`. It becomes a `warning` only when at least 25 of its
findings on public rules, drawn at random, have been judged by hand and at least 80% are real. The sample
and the judgements are stored with the fixtures. `exclusion_attacker_controlled` is at 20 of 25. A finding
is real when someone doing what the rule detects could make the exclusion true without more rights and
without giving up the behaviour.

### 5. What waits for the MIR

A finding on the tree stays true whatever the rest of the query does. "This exclusion can be satisfied"
is of that kind: one false clause in a chain of `and`s drops the event, wherever the others lead. Four
kinds of question are not:

| Question | Needs | Lints and classes |
|---|---|---|
| Where did this value come from? | The MIR's lineage: columns followed through stages, joins, macros and subqueries | `join_key_normalised_differently` in general (ADE1-02); `exclusion_attacker_controlled` on computed columns and after an aggregation |
| Can these conditions hold together? | One meaning per operator, and simple reasoning over values | `query_never_matches`, `query_dead_branch` (ADE4-03); `exclusion_no_effect` between patterns; missing-field faults across stages (ADE4-04) |
| How many rows, and when? | Windows, schedules and limits as values, each marked as the query's or the engine's | `schedule_gap` for computed windows (ADE3-03); `limit_fillable` and `flood_disables_rule` (ADE3-06) |
| Does *every* rewrite still match? | The prover and its evasion classes | `robust_to(rename)`, `robust_to(option_chars)`, `robust_to(whitespace)` and the rest, with a missed command as the witness (ADE1-01, ADE3-01, ADE3-04) |

The first three need a language to lower and need no prover. Lowering is the first step of the MIR's
[backlog](https://github.com/opentidehq/opentide/issues/4526), so these lints gain their full reach language
by language, before anything is proved. The last row is RFC 0040's own work, and this RFC adds nothing to it but data.

The difference in practice, on one clause: the tree can say that `process.command_line : "* -enc *"` has
significant spaces. Only the prover can say whether the clause next to it catches the command anyway.

#### All 17 classes

| ADE class | On the tree | With the MIR | Neither |
|---|---|---|---|
| 1-01 Substring manipulation | exclusions, letter case, spacing | every rewrite, with a witness | |
| 1-02 Normalization asymmetry | both cleanings visible in the join's branches | through stages and macros | |
| 2-01 Method or binary | known sets | | an open list: an agent or a contract |
| 2-02 Versioning | known replaced APIs | | as above |
| 2-03 Locations | known folders and hives | | as above |
| 2-04 File types | known sets | | as above |
| 3-01 Process cloning | name is the only evidence | `robust_to(rename)` | |
| 3-02 Aggregation hijacking | broad baseline keys | | whether a threshold is right: a contract |
| 3-03 Timing and scheduling | fixed bins; literal windows | schedules and windows in general | how long an attacker may wait: a contract |
| 3-04 Event fragmentation | two programs in one event | `robust_to(split)`, if the prover gains that class | |
| 3-05 Lineage spoofing | surface report | surface report, exact | |
| 3-06 Limit saturation | unstated defaults | who can fill a limit | |
| 3-07 Ambient execution context | surface report, for rules that rely on the command line | | which channel was used: log coverage |
| 4-01 Gate inversion | exclusions | exclusions on computed columns | |
| 4-02 Conjunction inversion | exclusions | exclusions on computed columns | |
| 4-03 Incorrect expression | privileged accounts; two alternatives | contradictions and dead branches | what the author meant: a contract |
| 4-04 Field mismapping and semantics | unknown fields (today); dropped rows | across stages and platforms | whether the tenant collects the field: `visibility.toml` |

### 6. Accepting a finding

ADE's own guidance is that a known limitation can be a good trade, as long as it is written down. Rule
2.0 already has the place for that (RFC 0012), and this RFC adds one optional key to it:

```yaml
fidelity:
  blind_spots:
    - name: Long file names
      kind: evasion
      description: Installers fetch updates through BITS under long names.
      codes: [exclusion_attacker_controlled]
      covered_by: [6f0d1c52-2a7e-4b8e-9a53-0a4f2f8f9b11]
```

- `codes` lists lint codes whose findings on this rule the entry accepts. They are still reported in
  `--json`, marked `accepted`, and do not count toward `--strict`.
- An unknown code is refused with the nearest one. An entry whose code no longer finds anything is reported
  as RFC 0040's `blind_spot_stale` hint, so the list does not outlive the fault.
- A workspace that does not want a code at all sets it to `off` in `lint.toml`, as today.

### 7. The evasion surface report

`opentide lint --surface` answers a different question for each rule: which single move silences it? The
proposed layout, for a rule quoted above:

```text
Remote File Download via PowerShell (elastic, EQL sequence)
  rename a program          silences it    process.name, both steps
  choose another file name  silences it    exclusion: ?:\Users\*\AppData\Local\Temp\????????.dll
  change the command text   no effect      the query does not read it
  choose another parent     no effect      the query does not read it
```

The moves are the controls of section 3: rename a program, change the command or script text, choose
another file name or folder, choose another parent. A move silences a rule when every way to match needs
an atom of that kind, or when it satisfies an exclusion.

This is a report and not a set of findings, because relying on a program's name can be the best a log
source allows. It is meant for three uses: a reviewer sees what a new rule rests on, `covered_by` can be
checked (two rules silenced by the same move do not cover each other), and an agent asked to harden a rule
gets a target. `--json` has it under `surface`, and the MCP lint tool returns it on request. The report says
"silences" only for what the view has read. With an `Unread` part on the path it says `unknown`.

### 8. Fixtures

- `fixtures/conditions/<language>/`: a query and its expected view, including the `Unknown` cases.
- `fixtures/evasion/<code>/`: for each code a query that has the fault and its nearest harmless
  neighbour, in every language that supports the code.
- `fixtures/evasion/ade/`: ADE's published examples with the expected codes, or with the reason for none.
  ADE is MIT-licensed; the files carry its notice.
- `fixtures/evasion/samples/`: the judged samples behind each `warning`, as rule identifiers and
  verdicts. Rule text under other licences is not copied.

### 9. Implementation order

1. The view for EQL, Kibana KQL, ES\|QL, Kusto and Sigma, `fields.toml`, and
   `exclusion_attacker_controlled` with `blind_spots[].codes`.
2. The other filter lints and the surface report.
3. The remaining languages, and the lints on limits, bins and joins.
4. As each language lowers to the MIR: the MIR as the view's producer, and the first three rows of section 5.
5. With RFC 0040's prover: the evasion classes.

Steps 1 to 3 depend on nothing that is not already in the engine. The view is built in the same pass as
the existing analysis and stays within the editor's current time budget.

### 10. Security and confidentiality

A finding tells an attacker how to get past a rule. RFC 0040's rule for counterexamples applies unchanged:
findings and surface reports carry the rule's TLP, sharing never exports them, and a report on a public
repository prints the code and not the explanation unless the workspace allows it. The exclusion itself is
already visible to anyone who can read the rule.

## Drawbacks

- **A lint can be right and unwelcome.** Many flagged exclusions are deliberate. The `info` default, the
  precision bar and `blind_spots[].codes` keep the noise down, but the first run on an old repository will
  still list real, accepted trades.
- **The catalogs are opinions about systems.** Whether a value is under the attacker's control depends on
  the attack. The tables take the common case, and a wrong row gives wrong findings in every language at
  once. That is why each row has a source and an unknown field gives no finding.
- **Two producers for a while.** Between the first lowered language and the last, the view comes from two
  places. The comparison in section 2 is the price and also a benefit.
- **Silence is not safety.** A rule with no finding may still be easy to evade. The documentation and the
  surface report have to say so.

## Alternatives

- **Wait for the MIR and write every lint there.** It would give one implementation, and would hold back
  the lints that never needed it. The view keeps the lints when the producer changes, so little is thrown
  away.
- **Write each lint per language.** This is how the engine's current lints work. For 12 codes and 13
  languages it is up to 156 small implementations that drift apart.
- **Convert every query to Sigma first.** Sigma cannot express sequences, joins or most aggregations, and
  the conversion loses the letter-case and missing-field differences that some of these lints are about.
- **Search the text with regular expressions.** It cannot tell a lone exclusion from one that also requires
  a signature.
- **Have a language model review each rule.** Useful for the open lists in the "Neither" column, and it
  can read these findings through the MCP server. It is not repeatable enough to gate a pull request.
- **One code per ADE class.** The classes describe how an attacker thinks and overlap on one clause: the
  BITS exclusion is 1-01, 4-01 and 4-02 at once. A code per fault gives one finding with one fix, and the
  ADE classes stay attached as references.

## Unresolved questions

1. How do EQL and Sigma's main backends treat a negated comparison on a missing field? The view says
   `Unknown` until a test on the engine settles it.
2. Should the surface report be stored per rule, so a pull request can say that a change made a rule easier
   to silence? RFC 0040's `contract_weakened` does this for rules with contracts.

## Evidence

The prototype is scratch code and is not part of opentide. It reads the syntax trees of opentide's own
parsers, builds the view for five languages, and runs draft lints written once. Nothing ran on a tenant,
and the hand judgements come from reading the rules.

| Check | Result |
|---|---|
| Elastic's public prebuilt rules, package 9.6.6 | 2,440 rules with a query (1,127 EQL, 863 Kibana KQL, 450 ES\|QL); all parse with no errors |
| Conditions the view could read | 98% overall: 10,668 read and 85 not in EQL, 5,149 and 2 in Kibana KQL, 3,138 and 220 in ES\|QL |
| Time | 3,083 queries, all sets together, parsed and written out in 4.3 s by an unoptimised build |
| Exclusion satisfied by text or path alone | 212 rules: 115 EQL, 86 Kibana KQL, 11 ES\|QL. Sample of 25: 20 real |
| The same, when renaming a program is allowed | 73 more rules |
| `literal_spacing` | 48 rules |
| `alternative_missing`, `powershell.exe` without `pwsh.exe` only | 43 rules |
| `exclusion_privileged_account` | 50 rules |
| `case_sensitive_match` | 27 rules |
| `baseline_key_broad` | 16 of 291 "new terms" rules |
| `threshold_in_fixed_bins` | 53 of 450 ES\|QL rules |
| `negation_drops_missing` | 43 of 450 ES\|QL rules have such a comparison with no null check on the field |
| One move silences the rule | 1,015 of 2,440: rename a program 664, change command or script text 464, another file name 207, another parent 195 |

Only the first exclusion figure has a judged sample for the class as defined here, which is why the other
codes start at `info`. The surface counts are read from the query alone and are upper bounds: they include
programs such as `svchost.exe` that an attacker does not start, which `programs.toml` is there to remove.

ADE's published examples, on the prototype:

| ADE entries | Finding from the tree |
|---|---|
| DLE-05, 08, 14 (BITS download) | `exclusion_attacker_controlled` |
| DLE-06, 07, 10 (AWS command line), DLE-13 (remote access tool) | `baseline_key_broad` |
| DLE-15 (audio capture script) | `exclusion_attacker_controlled` |
| DLE-16 (`curl` and `wget`) | `requires_two_alternatives` |
| DLE-09, 11, 12 (Outlook, `cat`, `wget`) | the name is the only evidence: always in the surface report, and `program_name_only` where the source records something better |
| DLE-01, 02, 03 | no finding; the surface report shows the move |
| DLE-04 (an RDS API the rule does not list) | none; needs a row in `alternatives.toml` |

## References

- [Adversarial Detection Engineering framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework), Nikolas Bielski and Daniel Koifman, MIT licence, read at commit `af5eb64` (2026-12-16)
- [Elastic prebuilt detection rules](https://github.com/elastic/detection-rules), Elastic License 2.0
- [ES|QL null values](https://www.elastic.co/docs/reference/query-languages/esql/esql-null-values): a comparison with null is null, and `WHERE` drops the row
- [LogScale `groupBy`](https://library.humio.com/data-analysis/functions-groupby.html): 20,000 groups by default
- [Splunk: the difference between `NOT` and `!=`](https://community.splunk.com/t5/Splunk-Search/difference-between-NOT-and/m-p/276526)
- [RFC 0045](0045-detection-mir.md) and [specs/mir.md](../specs/mir.md): predicates, open values, lineage and position
- [RFC 0040](0040-query-contracts.md), sections 5, 12, 14 and 18
