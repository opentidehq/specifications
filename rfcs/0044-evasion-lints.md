# RFC 0044: Evasion lints

- **RFC:** 0044
- **Title:** Evasion lints: find the bypasses a detection query leaves open, in every query language
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Spec:** on acceptance: `specs/evasion.md` (new), `specs/validation.md`, `specs/languages/`, a new `rule::2.x` for the key in section 6
- **Related:** [RFC 0045](0045-detection-mir.md) (the detection MIR), [RFC 0040](0040-query-contracts.md) (contracts and evasion classes), [RFC 0012](0012-rule-document-shape.md) (`fidelity.blind_spots`), [RFC 0025](0025-exclusions-on-every-platform.md) (exclusions)

## Summary

Detection authors exclude noise, and an exclusion is a promise that nothing bad looks like that. When the
attacker can choose the value that is excluded, the promise is empty and the rule has a hole that no test or
vendor check reports. This RFC adds four lints that find such holes while the rule is being written, and say
how to close them.

| Lint | Says | Sampled findings that were real |
|---|---|---|
| `exclusion_attacker_controlled` | the attacker can make this exclusion true | 20 of 25 |
| `alternative_missing` | the list has `powershell.exe` and not `pwsh.exe` | 19 of 20 |
| `threshold_in_fixed_bins` | a burst across the edge of a time bin is counted as two | 17 of 20 |
| `requires_two_alternatives` | one event must name both `curl` and `wget` | never fired on the public set; finds a bypass published by ADE |

The faults come from the [Adversarial Detection Engineering framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework)
(ADE), which sorts them into 17 classes. A prototype tried lints for most of them on 2,440 public Elastic
rules. The first three above would warn on 301 rules, 12%. Eight more candidates were tried or considered and
left out, because most of their findings were wrong or gave the author nothing to do, or because nobody has
measured them ([section 4](#4-the-lints)).

They need only the syntax trees opentide already has. Each lint is written once and works in every language,
through a small shared table of a query's conditions. The questions a syntax tree cannot answer wait for the
detection MIR ([mir::1.0](../specs/mir.md), RFC 0045) or for RFC 0040's prover ([section 5](#5-what-waits-for-the-mir)).

## Motivation

### Why lint for this

Elastic's public rule "AWS EC2 Encryption Disabled" watches for someone turning off default disk encryption:

```text
event.provider:ec2.amazonaws.com and
event.action:DisableEbsEncryptionByDefault and event.outcome:success
    and not user_agent.original: (*Terraform*)
```

The exclusion is there because Terraform does this legitimately. But the user agent is a string the caller
sends. Anyone with stolen keys can put `Terraform` in it, and the rule says nothing. It is a cheap mistake to
make and a cheap one to fix:

```text
    and not (user_agent.original: (*Terraform*)
             and aws.cloudtrail.user_identity.arn: *role/terraform-ci*)
```

AWS writes the role, so the caller cannot choose it. The noise is still gone,
and only someone who already holds the Terraform role can hide behind it.

Nothing in today's checks says so. The query is valid, its fields exist, it finds the ordinary case, and a
test catches the bypass only if its author already thought of it. A reviewer can catch it, on the days a
reviewer looks for it, in a language they know. More rules are now written by agents, and a check that runs
on every one of them is worth more than a habit.

The same fault is in other languages and on other platforms:

- "Ingress Transfer via Windows BITS" (EQL) ignores any download saved under a name longer than 30 characters.
  ADE published this bypass.
- "Remote File Download via PowerShell" (EQL) ignores any DLL with an eight-character name in the user's
  Temp folder.
- Several PowerShell rules (Kibana KQL) ignore scripts that contain a few strings from known tools. The
  script's author can paste them into a comment.

### How it is used

1. **While writing.** The editor underlines the clause, and `opentide lint` and the MCP server return the
   same finding to an agent. It names the value the attacker controls and what to do.
2. **The author does one of two things.** They tie the exclusion to something the attacker cannot choose, as
   above. Or they keep it and record the gap in the rule ([section 6](#6-accepting-a-finding)), so that the
   next reader knows it was a decision.
3. **In the pull request.** `opentide lint --strict --changed` looks only at the rules that changed. An old
   repository does not have to clear its backlog before the lint is worth turning on.

### Is it useful?

For the three that warn, on the evidence so far, yes. The fourth never fired on the public set, so it starts at
`info`. A finding is useful when it is **real** (someone doing what the rule detects could use it, without more
rights and without giving up the attack) and when the author **can act** on it.

- **Exclusions**, 212 rules: 20 of 25 sampled findings were real. In 12 of those 20 the same event holds
  something better to tie the exclusion to, so the fix is one more condition. In the other 8 there is nothing
  better in the event, and the useful result is the recorded gap.
- **Missing `pwsh.exe`**, 43 rules: 19 of 20 were real, and the fix is one word.
- **Fixed time bins**, 53 rules: 17 of 20 were real. The 3 wrong ones computed a bin and did not count by it,
  which the lint as defined here checks.

What it will not do:

- **It does not make a rule good.** A rule with no finding can still be easy to evade. It finds 5 of the 16
  bypasses ADE has published. Most of the others rest on
  a program's name or a rule's baseline, where a warning would mostly give authors nothing better to use.
- **It has little to say about rules you do not edit.** On an imported vendor pack the findings are a list of
  known holes and not a to-do list.
- **The evidence has limits.** One reader (Claude) judged the samples from the rule text, with nothing
  run on a tenant. The large set is Elastic's only.

### Why opentide can do this

Text search cannot find these faults reliably. A search for `not … file.name` also matches the harmless
`not (file.name : "x" and process.code_signature.trusted == true)`, where the attacker would have to forge
a signature as well. Telling the two apart takes the structure of the condition: what is negated, what is
joined by `and`, and which field each value is compared with. opentide has that for every language it
supports, without a tenant, in the command line, the editor and the MCP server.

### Why not wait for the MIR

The [detection MIR](../specs/mir.md) gives every query one meaning, and RFC 0040's prover on top can show
that no renamed or reformatted command gets through. That is the right place for the hard questions, and its
implementation is only starting ([opentide#4526](https://github.com/opentidehq/opentide/issues/4526)). These
four lints do not need it. They can ship first and gain reach later under the same codes.

## Detailed design

### 1. Affected specs

| Path | Change |
|---|---|
| `specs/evasion.md` | New: the condition view, the field-control catalog, the codes and the surface report |
| `specs/validation.md` | The codes of section 4, under the `queries` check |
| `specs/languages/*.md` | A short "Condition view" section per language: how each operator reads (section 2) |
| the next `rule::2.x` | `fidelity.blind_spots[].codes` (section 6) |
| RFC 0040, section 14 | Its robustness data gains the tables of section 3 |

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
    span: Span,
}

/// A place where the query counts or cuts: a time bin, a window, a group or row limit.
struct Bound { kind: BoundKind, value: Option<Literal>, engine_default: bool, span: Span }
```

The words are the MIR's. An `Atom` is the part of a MIR
[test](../specs/mir.md#predicates) that a syntax tree can give: `op`, `values`, `case`, with `over` as its
`match`. `role` is its [position](../specs/mir.md#three-readings), and `Unknown` stands where the MIR writes an
open value. `Length` is a comparison of a `length` call in the MIR. What a missing field does is left to the
MIR, because no lint here needs it.

Languages write the same exclusion differently, and the view removes the difference:

| Language | An exclusion as written | In the view | Letter case |
|---|---|---|---|
| EQL | `not file.name : "wct*"` | not (file.name, prefix, wct) | folded |
| Kibana KQL | `not file.name: wct*` | the same | `Unknown`: the index mapping decides |
| ES\|QL | `NOT file.name LIKE "wct*"` | the same | exact |
| Kusto | `FileName !startswith "wct"` | the same | folded |
| SPL | `NOT file_name="wct*"` | the same | folded |
| Sigma | `filter` with `FileName\|startswith: wct` | the same | folded |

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

### 4. The lints

All of them are reported by the `queries` check, so they appear in `opentide lint`, in the editor as the
author types, and in the MCP server's lint tool. Each finding points at the exact clause and says what to
change, and each code's `opentide explain` page names its ADE classes.

| Code | Default | When | What the author does | ADE |
|---|---|---|---|---|
| `exclusion_attacker_controlled` | warning; info when it takes a renamed program | An exclusion on the path of every alert can be made true through fields the attacker controls alone. | Tie it to a field the attacker cannot choose, or record the gap. | 1-01, 4-01, 4-02 |
| `alternative_missing` | warning | A list has one member of a known set and not the others. The first set is `powershell.exe` and `pwsh.exe`. | Add the other. | 2-01 to 2-04 |
| `threshold_in_fixed_bins` | warning | A count is grouped by a fixed time bin and then compared with a threshold. | Count over the rule's whole look-back, or accept that a burst split by an edge needs almost twice the events to alert. | 3-03 |
| `requires_two_alternatives` | info | One event must name two programs that do the same job, or two that a shell pipe starts as separate processes. | Turn the `and` into an `or`. | 3-04, 4-03 |

**How `exclusion_attacker_controlled` decides.** Take each negated condition that every alert must pass.
Ask whether it can be true using only atoms whose field the attacker controls: every part of an `and`, at
least one part of an `or`. `Unread` and unknown fields count as no. So the fixed AWS rule above gives no
finding: its exclusion now needs the role too. When only a renamed program can satisfy the exclusion, 73 more rules are
listed at `info`: 21 of 25 sampled findings of that kind were real, but the attacker has to do more, and often no better field exists. An
exclusion that needs a chosen parent process is not reported, because in the hits read by hand most were weak.

```text
warning[exclusion_attacker_controlled]: the attacker can make this exclusion true
  ┌─ aws_ec2_encryption_disabled.yaml:31:9
31 │ and not user_agent.original: (*Terraform*)
   │         ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ the caller writes the user agent
   = a call whose user agent contains "Terraform" never alerts
   = help: also require something the caller cannot choose, such as
     aws.cloudtrail.user_identity.arn, or record the gap in fidelity.blind_spots
```

The help names a field only when `fields.toml` has one with control `none` for the same log source. The same
check runs on the exclusions of RFC 0025, in the rule and in `exclusions.toml`. There the finding is on the
exclusion entry, because that is where the fix goes.

#### What was left out

| Candidate | Result | Why it is not a lint |
|---|---|---|
| Spaces in a command-line literal | 7 of 20 real | Most of the spaces mark the end of a word or stand beside a wildcard. The prover answers this properly. |
| `!=` that drops rows without the field | 4 of 20 real | Most of the fields are always present. It needs to know that, which the query does not say. |
| Exact letter case on a Windows program name | 4 of 20 real | Whether the log keeps the letters the attacker typed has to be measured first. |
| `SYSTEM` or `root` excluded | 4 of 20 worth changing | It is a real gap, nearly always chosen to remove noise. |
| "First seen" keyed only on a host or user | 6 of 16 worth changing | The first use still alerts, and a finer key can be too noisy. |
| Program recognised only by its name | not sampled | It would fire on hundreds of rules, and most log sources offer nothing better. |
| A row limit the query does not state | not sampled | No large public set in the languages concerned was tried. |
| Two sides of a join that clean a key differently | not sampled | The MIR's lineage answers it in every language. |

A candidate can come back when its definition changes and it passes the bar below.

**The bar.** A code is a `warning` only when at least 20 of its findings on public rules, drawn at random,
were judged by hand, at least 80% are real, and the message can say what to do. A new set in
`alternatives.toml` or a new language passes the same bar. Below it, a code stays at `info` or is not shipped.
The samples and the judgements are stored with the fixtures. After the first release, the share of findings that
authors fix, accept or turn off in opentide's own repositories is the better measure, and a code that is mostly turned off is
removed.

### 5. What waits for the MIR

A finding on the tree stays true whatever the rest of the query does. "This exclusion can be satisfied"
is of that kind: one false clause in a chain of `and`s drops the event, wherever the others lead. Four
kinds of question are not:

| Question | Needs | Lints and classes |
|---|---|---|
| Where did this value come from? | The MIR's lineage: columns followed through stages, joins, macros and subqueries | a join key cleaned differently on each side (ADE1-02); `exclusion_attacker_controlled` on computed columns and after an aggregation |
| Can these conditions hold together? | One meaning per operator, and simple reasoning over values | `query_never_matches`, `query_dead_branch` (ADE4-03); `exclusion_no_effect` between patterns; missing-field faults (ADE4-04) |
| How many rows, and when? | Windows, schedules and limits as values, each marked as the query's or the engine's | `schedule_gap` (ADE3-03); `limit_fillable` and `flood_disables_rule` (ADE3-06) |
| Does *every* rewrite still match? | The prover and its evasion classes | `robust_to(rename)`, `robust_to(option_chars)`, `robust_to(whitespace)` and the rest, with a missed command as the witness (ADE1-01, ADE3-01, ADE3-04) |

The first three need a language to lower and need no prover. Lowering is the first step of the MIR's
[backlog](https://github.com/opentidehq/opentide/issues/4526), so these lints gain their full reach language
by language, before anything is proved. The last row is RFC 0040's own work, and this RFC adds nothing to it but data.

The spacing lint shows the difference. The tree can say that `process.command_line : "* -enc *"` depends on
spaces. Only the prover can say whether the clause next to it catches the command anyway, and that is why
most of that lint's findings were not worth reporting.

#### All 17 classes

| ADE class | On the tree | With the MIR | Neither |
|---|---|---|---|
| 1-01 Substring manipulation | exclusions | every rewrite, with a witness | |
| 1-02 Normalization asymmetry | | lineage of the join key | |
| 2-01 Method or binary | `powershell.exe` and `pwsh.exe`; more sets as they pass the bar | | an open list: an agent or a contract |
| 2-02 Versioning | sets, as above | | as above |
| 2-03 Locations | sets, as above | | as above |
| 2-04 File types | sets, as above | | as above |
| 3-01 Process cloning | surface report | `robust_to(rename)` | |
| 3-02 Aggregation hijacking | surface report | | whether a threshold is right: a contract |
| 3-03 Timing and scheduling | fixed bins | schedules and windows in general | how long an attacker may wait: a contract |
| 3-04 Event fragmentation | two programs in one event | `robust_to(split)`, if the prover gains that class | |
| 3-05 Lineage spoofing | surface report | surface report, exact | |
| 3-06 Limit saturation | | who can fill a limit | |
| 3-07 Ambient execution context | surface report, for rules that rely on the command line | | which channel was used: log coverage |
| 4-01 Gate inversion | exclusions | exclusions on computed columns | |
| 4-02 Conjunction inversion | exclusions | exclusions on computed columns | |
| 4-03 Incorrect expression | two alternatives | contradictions and dead branches | what the author meant: a contract |
| 4-04 Field mismapping and semantics | unknown fields (today) | dropped rows, across stages and platforms | whether the tenant collects the field: `visibility.toml` |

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

It also lists privileged accounts that are excluded and the key of a "first seen" rule. This is a report and
not a set of findings, because relying on a program's name can be the best a log
source allows. It is meant for three uses: a reviewer sees what a new rule rests on, `covered_by` can be
checked (two rules silenced by the same move do not cover each other), and an agent asked to harden a rule
gets a target. `--json` has it under `surface`, and the MCP lint tool returns it on request. The report says
"silences" only for what the view has read. With an `Unread` part on the path it says `unknown`.

Its use is argued here and not measured, so it comes after the lints and is not a condition for them.

### 8. Fixtures

- `fixtures/conditions/<language>/`: a query and its expected view, including the `Unknown` cases.
- `fixtures/evasion/<code>/`: for each code a query that has the fault and its nearest harmless
  neighbour, in every language that supports the code.
- `fixtures/evasion/ade/`: ADE's published examples with the expected codes, or with the reason for none.
  ADE is MIT-licensed; the files carry its notice.
- `fixtures/evasion/samples/`: the judged samples behind each `warning`, as rule identifiers and
  verdicts. Rule text under other licences is not copied.

### 9. Implementation order

1. The view for EQL, Kibana KQL, ES\|QL, Kusto and Sigma, the catalogs of section 3, and the four lints with
   `blind_spots[].codes`. This is the useful part.
2. The remaining languages, each after a sample of its own findings.
3. The surface report.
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

- **A lint can be right and unwelcome.** Many flagged exclusions are deliberate, and for some the
  event holds nothing better. `--changed` and `blind_spots[].codes` keep that in bounds, but the first full run
  on an old repository will list real, accepted trades.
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
- **Write each lint per language.** This is how the engine's current lints work. For 4 codes and 13
  languages it is up to 52 small implementations that drift apart.
- **Convert every query to Sigma first.** Sigma cannot express sequences, joins or most aggregations, and
  the finding could no longer point at the clause the author wrote.
- **Search the text with regular expressions.** It cannot tell a lone exclusion from one that also requires
  a signature.
- **Have a language model review each rule.** Useful for the open lists in the "Neither" column, and it
  can read these findings through the MCP server. It is not repeatable enough to gate a pull request.
- **One code per ADE class.** The classes describe how an attacker thinks and overlap on one clause: the
  BITS exclusion is 1-01, 4-01 and 4-02 at once. A code per fault gives one finding with one fix, and the
  ADE classes stay attached as references.

## Unresolved questions

1. Should the surface report be stored per rule, so a pull request can say that a change made a rule easier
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
| The three warnings together | 301 rules, 12% |
| One move silences the rule (surface report) | 1,015 of 2,440: rename a program 664, change command or script text 464, another file name 207, another parent 195. Upper bounds, read from the query alone |

Samples were drawn at random from each candidate's findings, and one rule can appear more than once. One reader (Claude) judged
all of them, so the shares are estimates: with 20 to 25 findings each, a true share can be some 15 points away.

| Candidate | Rules hit | Judged real, or worth changing | Outcome |
|---|---|---|---|
| Exclusion satisfied by text or path | 212 (115 EQL, 86 Kibana KQL, 11 ES\|QL) | 20 of 25 | warning |
| Exclusion satisfied by a renamed program | 73 more | 21 of 25 | info |
| `powershell.exe` without `pwsh.exe` | 43 | 19 of 20 | warning |
| Threshold in fixed time bins | 53 of 450 ES\|QL | 17 of 20 | warning |
| Two alternatives required | 0 | none to judge | info |
| Spaces in a literal | 48 | 7 of 20 | left out |
| First-seen key too broad | 16 of 291 "new terms" rules | 6 of 16 | left out |
| Privileged account excluded | 50 | 4 of 20 | left out |
| Exact letter case | 27 | 4 of 20 | left out |
| `!=` that drops rows without the field | 43 of 450 ES\|QL | 4 of 20 | left out |

ADE's published examples, on the prototype:

| ADE entries | Finding from the tree |
|---|---|
| DLE-05, 08, 14 (BITS download) | `exclusion_attacker_controlled` |
| DLE-06, 07, 10 (AWS command line), DLE-13 (remote access tool) | none; the surface report shows the broad first-seen key |
| DLE-15 (audio capture script) | `exclusion_attacker_controlled` |
| DLE-16 (`curl` and `wget`) | `requires_two_alternatives` |
| DLE-09, 11, 12 (Outlook, `cat`, `wget`) | none; the surface report shows that the name is the only evidence |
| DLE-01, 02, 03 | no finding; the surface report shows the move |
| DLE-04 (an RDS API the rule does not list) | none; needs a row in `alternatives.toml` |

## References

- [Adversarial Detection Engineering framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework), Nikolas Bielski and Daniel Koifman, MIT licence, read at commit `af5eb64` (2026-12-16)
- [Elastic prebuilt detection rules](https://github.com/elastic/detection-rules), Elastic License 2.0
- [RFC 0045](0045-detection-mir.md) and [specs/mir.md](../specs/mir.md): predicates, open values, lineage and position
- [RFC 0040](0040-query-contracts.md), sections 5, 12, 14 and 18
