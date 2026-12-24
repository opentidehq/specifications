---
spec: contracts
version: "1.0"
schema_id: null
status: normative
supersedes: null
---

# Query contracts

## Summary

A **contract** says what a detection rule's alerts mean: which behaviour in the logs must raise one, and what
an alert must carry. It lives in the rule, under `rule.contract`, next to the queries it is about, and
opentide proves that every platform's query meets it, or shows the log on which it does not. Agents write
contracts. People read the English that opentide prints from them.

This spec defines the contract language: the shape of its YAML, the values and formulas, the standard library,
what each obligation means over a log, assertions inside a query, and the verdicts. Its formulas are
[Verus](https://verus-lang.github.io/verus/guide/) specification expressions. How a verdict is reached is
[RFC 0040](../rfcs/0040-query-contracts.md)'s subject, and what a query means is the [detection MIR](mir.md)'s.

No released schema accepts `rule.contract` yet. It comes with `rule::2.1`, and until a release registers that
version this spec MAY be amended in place, with a History row.

## Requirements

Writing:

- A contract MUST be inside the rule it is about. A rule MUST NOT need a second file to be proved.
- Every key of `rule.contract` is optional, and MUST have the one shape
  [Where a contract lives](#where-a-contract-lives) gives it. An unknown key is an error.
- A formula's YAML value MUST be exactly the formula's text. A quoted, folded, tagged or anchored formula MUST be
  refused with its fix, never repaired without saying so.
- A formula in `spec`, `requires`, `assume` or `ensures` MUST NOT read the query.
- An assumption MUST be about one call of one function, MUST NOT read `alerts`, and MUST state its `source` and
  `reason`.

Deciding:

- An obligation MUST hold for every log, every schedule and every environment `requires` and `assume` allow, on
  every platform block of the rule.
- The [implied obligations](#what-obligations-mean) MUST be checked for every contract, written or not.
- A verdict MUST NOT say `proved` when a search only ran out of cases, budget or fragments: that is
  `bounded` or `unknown`.
- A verdict that rests on an assumption, or on a profile row no test has confirmed, MUST name it.
- A refuted obligation MUST come with a log on which it fails, and `accept` MUST NOT waive it.
- A hint in `proof` MUST NOT change what an obligation says. A hint that cannot be proved MUST NOT be used.

The codes a tool reports are in [RFC 0040, section 12](../rfcs/0040-query-contracts.md#12-validation-codes-and-lints),
until [validation](validation.md) gains the `contracts` check.

## Definition

### The language on one page

What an agent reads first: the MCP resource `opentide://contracts/card` is this section and the names of the
methods in [Expressions and formulas](#expressions-and-formulas). The sections after it are the precise rules, and win
where the two differ.

A contract says what a rule's alerts mean, and opentide proves the queries meet it. It lives in the
rule, under `rule.contract`. Write it from the threat, never from the query.

```yaml
rule:
  contract:
    spec:                          # definitions: `name(params): formula`, `name: formula`, or `name: [values]`
      failed(e): e is Authentication && e.event.outcome == "failure"
      success(e): e is Authentication && e.event.outcome == "success"
      burst: window(failed).filter(|w| w.count() >= 30)
      guessed: sequence(burst, success).by(user.name).within(15m)
    context:                       # data the rule reads but does not own: `name: type`
      vpn_ranges: Set<Cidr>
    requires:                      # what the data is like: a list of formulas
      - trace.all(|e| e.event.ingested - e.timestamp <= 10m)
    assume:                        # what one call of a closed box or estimate answers
      - of: COUNT_DISTINCT(xs)
        holds: xs.distinct().len() < 1000 ==> result == xs.distinct().len()
        source: judged             # or documented, measured
        reason: Elastic says small counts are close to accurate, and gives no bound.
    ensures:                       # obligations: a list of formulas
      - exact(guessed)
      - carries(guessed, |a, o| a.source.ip == o.success.source.ip)
    accept:                        # waivers, for a verdict short of `proved`
      - obligation: exact(guessed) # the entry's text
        platform: splunk
        verdict: bounded           # or depends, unknown; never refuted
        reason: The transaction command has no fold yet.
        owner: detection-engineering
        expires: "2027-03-01"
```

Every key is optional.

#### Writing a formula in YAML

- Write it plain after the key, and continue on indented lines if it is long.
- Use a `|` block when it starts with anything but a letter, holds `: ` or ` #`, or has a `//` comment or a `let`.
- Never quote a formula. A quoted one, and one that YAML would change (`!present(x)` reads as a tag), is an error.
- A list of values is a YAML list: `shells: [cmd.exe, powershell.exe]`. Its items are plain YAML text, not formulas.

#### Formulas

A formula is a Verus specification expression, so Rust's syntax and precedence:

- `&&`, `||`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `/`, `==>` (implies), `<==>`, `if c { x } else { y }`,
  `let x = …;` before the result, closures `|x| …`, `"text"`, `r"raw \ text"`, `30s`, `5m`, `1h`, `14d`.
- Fields are ECS names on an event: `e.process.parent.name`, `e.event.type`, `e.timestamp`.
  `e is Process` tests the category (`Process`, `Registry`, `File`, `Network`, `Dns`, `Authentication`, `Iam`,
  `Api`, `Alert`, …). `e.parent`, `e.ancestors` and `e.children` are the events of the
  process tree: `e.ancestors.any(|p| p.process.name == "winword.exe")`. ECS fields that
  hold several values are lists, tested with `contains`: `e.event.type.contains("start")`.
- **Text is compared exactly.** To ignore case, lower it first: `e.process.name.to_lowercase() == "cmd.exe"`.
- **A field can be missing.** Every test on a missing value is false, and a method on one gives a missing value. `!`
  and `!=` turn that false into true, so for "present and different" write `present(x) && x != v`. There is no
  `Some` and no `unwrap`.
- A map is read with `m[key]`, missing when the key is, and a record with its fields: `ti[e.source.ip].confidence >= 80`.
- A definition's types are inferred. Its name is new: not a standard name, a field root (`user`, `process`)
  or a keyword.

#### Behaviours

A behaviour is what the rule looks for. Its **occurrences** are what `ensures` talks about.

| Write | It occurs | An occurrence `o` gives |
|---|---|---|
| `name(e): formula` | at each event that passes | the event's fields |
| `sequence(A, B, …)` | when the steps happen in order | each step by its name: `o.success.user.name` |
| `window(A).filter(\|w\| …)` | at each event of A where the filter holds on the window that ends there | what `w` has |
| `A.not_then(B).within(d)` | when A happens and no B follows within d | what A gives |
| `chain(A).link(\|x, y\| …).hops(m, n)` | when m to n events of A link one to the next | `o.first`, `o.last`, `o.events` |
| `first_seen(A, field)` | at an event of A with a value of the field not seen before | the event's fields |
| `outlier(W, \|w\| number).sigma(s)` | when a window of W is s deviations above the mean of the windows before it | what W gives |
| `any_of(A, B, …)` | when any of them does | what they all have |

Options:

- `.by(host.name, user.name)`: every event has the same values, the one `.without` or `.not_then` looks for included. An event that
  misses one is in no occurrence, and neither is one that misses `first_seen`'s field. Where steps keep the value in
  different fields, define it: `account(e): coalesce(e.user.target.name, e.user.name)`, then `.by(account)`.
- `.within(d)`: how far back it looks, d included. On a `sequence` or `chain`, from the first event to the last; on
  `first_seen` and `outlier`, the history.
- `.filter(|o| …)`: keeps the occurrences that pass. It never changes what the behaviour counts or compares with, so a
  floor belongs on the `outlier`, not on its window.
- On `sequence`: `.gap(d)`, at most d from one step's last event to the next step; `.without(C)`, no C between the first event and
  the last; `.skew(d)`, sources whose clocks disagree by up to d.
- On `window`: `.tumbling(d)` in place of `.within(d)`, for fixed bins that occur once each (`1d` is a calendar day in UTC); `.at(e)`, the window that ends at the
  event e. On `outlier`: `.peers(field)`, to compare with the other keys of the same group instead of the past.

A step, and what a combinator takes, is a definition's name. A window that has no `.by` takes the one of the behaviour around it, and
the same for `.within`, each on its own. Every occurrence has `o.first`, `o.last` and `o.events`. A field read on a pattern is its last event's;
for another step's, start with the step's name: `window(guessed).by(success.source.ip)`. In `any_of`, each alternative keeps its own key.

A window `w` has `count()`, `count(|e| …)`, `distinct(field)`, `sum(field)`, `min(field)`, `max(field)`, `avg(field)`,
`stdev(field)`, `values(field)`, `span()`, and `gaps()`, the times between its events, with `min()`, `max()`, `avg()` and `stdev()`. Where A is itself a pattern, `count()` counts
occurrences that share no event, so three bursts are three separate bursts.

`count` and `distinct` are numbers. Where a field is asked for, write a path (`user.name`), the name of a one-event definition, or a
closure (`|e| …`).

#### What nobody can look inside

A model, an LLM call, an IP table and an estimate can answer anything, and the verdict is `depends(NAME)` when that
matters. Fix the query first (count exactly, filter before the call). If the rule needs the answer, add the condition the
report prints to `assume`: `of` names one call and its arguments, and `holds` reads those and `result`, never `alerts`.
The verdict then reads `proved assuming NAME`, and a person must approve it. What the data is like goes in `requires`.

#### Obligations

| Write | It says |
|---|---|
| `catches(B)` | every occurrence of B raises an alert with its key; with no key, one that holds an event of it |
| `only(B)` | every alert has an occurrence of B among its events |
| `exact(B)` | both: what most contracts need |
| `carries(B, \|a, o\| …)` | every alert has an occurrence of B for which the formula holds |
| `alerts.all(\|a\| …)` | something about every alert: `a.severity`, `a.title`, `a.events`, `a.row.COLUMN`, `a.entities(Host)` |

- Give a long obligation a name in `spec` and list the name.
- The key is B's `.by`; `catches(B).by(host.name)` sets another.
- `exact` and `catches` do not owe an occurrence that no single run sees whole, whose alert was suppressed for an earlier one of the
  same key, or that a platform's alert cap cut ([What obligations mean](#what-obligations-mean) has the full list). `.strict()` drops these allowances.
- `exact(B).robust_to(rename(process.executable))` holds under an evasion too: `rename`, `option_chars`, `ps_abbrev`,
  `whitespace`, `cmd_insert`, `append_arg`, `path_alias`.

Four checks come free with every contract, so never write them: every platform block meets every
obligation, every entity an alert maps comes from an event behind it, every behaviour can happen, and every
exclusion removes only what its false positive explains, and adds nothing. Whether fields exist and whether the schedule
covers the look-back are checked elsewhere too.

#### Known gaps

A false positive or a blind spot the rule accepts gets a `when` formula where the rule already lists it,
and the proof then leaves those out:

```yaml
rule:
  fidelity:
    false_positives:
      - name: Backup servers
        when: e.host.name.to_lowercase().starts_with("bkp-")
    blind_spots:
      - name: Bursts across a bin edge
        platforms: [splunk]
        when: o.first.timestamp.bin(10m) != o.last.timestamp.bin(10m)
```

A `when` over `e` passes when every event of the occurrence, or of the alert, does. A blind spot may also read `o`, the
whole occurrence, and a false positive `a`, the alert. A gap that misses attacks is a blind spot; one that adds alerts is a
false positive.

#### Notes in the query

A comment in the query names what a line does: `// @label: NAME`, `// @assert: FORMULA` (over `rows`, the
line's output: `rows.all(|r| r.WriteTime <= r.StartTime)`), and `// @tuning: NAME OF THE FALSE POSITIVE` on an
exclusion.

### Where a contract lives

```yaml
rule:
  fidelity:
    false_positives:
      - name: TEXT
        platforms: [PLATFORM, ...]     # optional: every platform
        when: FORMULA                  # optional: over an event `e` or the alert `a`
    blind_spots:
      - name: TEXT
        platforms: [PLATFORM, ...]     # optional: every platform
        when: FORMULA                  # optional: over an event `e` or the occurrence `o`
  contract:
    spec:
      NAME: FORMULA
      NAME(x, y): FORMULA
      NAME: [VALUE, ...]
    context:                           # inputs the rule reads but does not own (Context and summaries)
      NAME: TYPE
    requires:
      - FORMULA
    assume:                            # what a closed box, estimate or engine choice answers (Assumptions)
      - of: NAME(x, y)                 # one call, its arguments named
        holds: FORMULA                 # over x, y and `result`
        source: judged                 # or documented, measured
        reason: TEXT
        expires: DATE                  # optional
    ensures:
      - FORMULA
    accept:
      - obligation: FORMULA            # an ensures entry's text, or an implied obligation's name
        platform: PLATFORM
        verdict: bounded               # or unknown, depends
        reason: TEXT
        owner: TEXT
        expires: DATE                  # the last day it holds
    proof:                             # hints, written by agents (Proof hints)
      lemmas:
        NAME(x, y): FORMULA            # proved for every x and y, then a fact
      by:
        OBLIGATION: |                  # an ensures entry's text, or an implied obligation's name
          STATEMENTS                   # Verus proof statements
      invariants:
        LABEL: FORMULA                 # over `s`, one key's state at a stateful node
  detection:
    PLATFORM:
      # A label names the rows its line outputs, an assertion is about them, and a tuning
      # names the false positive that an exclusion is for.
      query: |
        ...  // @label: LABEL
        ...  // @assert: FORMULA
        ...  // @tuning: NAME
      contract:                        # only for what the query cannot say in a comment
        labels: { LABEL: CLAUSE }
        asserts: { LABEL: FORMULA }
        tuning: { NAME: CLAUSE }
        bindings: { NAME: SOURCE }     # what each context input is here (Context and summaries)
        summaries: { NAME: SUMMARY }   # what a macro or function means here (Context and summaries)
```

- **A definition is a Verus `spec fn`, named by its key.** Its parameters' types are inferred from its body, and one
  used at two types is checked at each. The body is an expression, or `let` statements and then one. A
  name is declared once, whatever its parameters, and is not a name of `std`, the root of a field
  (`user`, `target`) or a keyword, so a bare name in `.by(account)` can mean only one thing
  (`contract_name_taken`).
- **An obligation is one formula, and its text is its name** in reports, `accept` and `proof.by`. A long one
  gets a name in `spec`, and `ensures` lists the name.
- **A formula's YAML value is its text.** It is a plain scalar, on one line or continued on indented ones, or a
  literal block (`|`). These are `contract_syntax`, each with its fix, because YAML would change the formula
  or has another way to write it: a tag or an anchor (what a leading `!` or `&` becomes), a quoted or
  folded scalar, and a `//` comment in a plain scalar of several lines. A number, a boolean or a date is read as it
  is written. A formula that starts with anything but a letter, or holds `: ` or ` #`, needs the block.
- **A list constant is a YAML list** of text, numbers or booleans. Its items are values and not formulas, so an item
  written as `r"…"` is an error.
- **A comment key is one of three**, `@label:`, `@assert:` and `@tuning:`, and any other word after `@` in a comment of a rule with a
  contract is `contract_syntax`. A misspelt assertion must not turn into a label.
- **A contract may not read the query.** A formula in `spec`, `requires`, `assume` or `ensures` that reads
  `query.value` or the query's own `let` values is the error `contract_circular`: an
  intent defined by its implementation proves nothing. `when`, summaries and assertions may read
  the query.
- **The schema version is the language's version.** `rule::2.1` fixes what every construct and `std` name means. A
  change to a meaning needs a new rule schema version, and `opentide migrate` carries contracts over.
- **A rule with no contract** is still checked by every lint. `proof` never changes what an obligation says, and
  some obligations are implied and never written ([What obligations mean](#what-obligations-mean)).

A complete contract, for Carbon Black's public `atbroker.exe` hunt:

```yaml
rule:
  contract:
    spec:
      proxied(p): p is Process && p.process.name.to_lowercase() == "atbroker.exe"
        && p.process.args.flag("start")
        && p.children.any(|c| !win::assistive.contains(c.process.name.to_lowercase()))
    ensures:
      - exact(proxied)
  detection:
    carbon_black_cloud:
      query: |
        process_name:atbroker.exe cmdline:/start and -childproc_name:narrator.exe
          and -childproc_name:magnify.exe and -childproc_name:atbroker.exe
```

The proof refutes it twice: a broker that starts no child alerts (a negated child field is true
for a process with no children), and the run that reads the broker before its child starts cannot
know what the child will be.

### Values

A **trace** is a finite sequence of events with an end time; timestamps never decrease along it,
and equal timestamps keep their order. Events follow the **Tide event model** ([The Tide event model](#the-tide-event-model)).

| Value | Type | Meaning |
|---|---|---|
| `e.process.name`, `e.timestamp` | the field's type | a field (ECS's `@timestamp` is `timestamp`), a list where ECS says it is an array (`event.type`, `host.ip`, `process.args`) |
| `e is Process` | `bool` | the event's category, ECS's in CamelCase: `Process`, `Registry`, `File`, `Network`, `Authentication`, `Iam`, … |
| `e.parent`, `e.ancestors`, `e.children`, `e.descendants` | `Event`, `Seq<Event>`, `Set<Event>` | process relatives through the trace's process tree; ancestors nearest first. Each is that process's start event, or a missing one |
| a field path as an argument: `.by(host.name)`, `w.distinct(user.name)` | a projection | short for `\|e\| e.host.name`; a definition over one event or a closure will do too. On a pattern it reads the last event, and a path that starts with a step's name reads that step: `.by(success.source.ip)` |
| `alerts` | `Set<Alert>` | the alert records the block raises on the trace: one per row of an alert, after the schedule, look-back, trigger, grouping, suppression and exclusions |
| `alerts.unsuppressed`, `alerts.unexcluded` | `Set<Alert>` | the same before suppression, throttling and grouping; before RFC 0025 exclusions |
| `a.alert`, `a.run`, `a.timestamp` | `AlertId`, `Run`, `Time` | the alert a record belongs to; the run that raised it; when |
| `a.severity`, `a.title`, `a.risk_score` | `String`, `String`, `int` | the alert's payload, as the block sets it, per alert where the block computes it |
| `a.host.name` | the field's type | read through the block's entity mappings, custom details and output columns |
| `a.row.X`, `a.row["Esql.x"]` | the column's type | an output column by its platform name, typed by its lineage |
| `a.outcome.x`, `a.matched.x`, `a.output.kv(k)` | the variable's type | YARA-L outcome and match variables; a field of Falco's output template |
| `a.entities(Host)` | `Set<Entity>` | the alert's entities of a type |
| `a.events`, `r.events` | `Set<Event>` | the events that produced an alert or a row; for a grouped row, every event of the group, even where `arg_max` reports one |
| `a.event(B)` | `Event` | the event of the alert that satisfies the one-event behaviour B; `contract_ambiguous` if several can |
| `rows` | `Set<Row>` | in an assertion: the rows at its stage of the query |
| `runs`, `r.at`, `r.from`, `r.to`, `r.clock` | `Seq<Run>` | the block's scheduled runs: each reads the events whose selecting clock (`timestamp`, or `event.ingested` under a timestamp override) falls in its window and that have arrived when it starts |
| `e.event.ingested` | `Time` | when the event reached the platform (Splunk's `_indextime`). `requires` bounds `e.event.ingested - e.timestamp`; with no bound, the delay the tenant declares is the bound, never a constant |
| `same_run(x, y)`, `same_run(o)` | `bool` | some run's window holds both events, or the whole extent of the occurrence |
| `span` | `Duration` | the longest stretch every run sees whole: look-back, minus interval, minus the part of the arrival bound that the platform's own delay (Sentinel's five minutes) does not cover; at least 0 |
| `alerts[elastic]`, `alerts_on(t)`, `rule(UUID).alerts` | `Set<Alert>` | another block of this rule; the alerts on another trace; another rule's |
| `trace`, `trace.all(\|e\| …)`, `trace.any(\|e\| …)`, `trace.count(\|e\| …)` | `Trace`, `bool`, `int` | the trace an obligation is about, and its events in order |
| `forall\|e\| …`, `exists\|e\| …` | `bool` | over every value of the type there could be, not only what happened: `forall\|e\| …alerts_on(trace.with(e))…`. For events that happened, use `trace.all` and `trace.any` |
| `t.with(e)`, `t.without(e)` | `Trace` | derived traces, for relational obligations |
| context inputs | [Context and summaries](#context-and-summaries) | lookups, lists, entity facts, models and baselines, by name |

Types take Verus's names: `String`, `int`, `Float`, `bool`, `Time`, `Duration`, `Ip`, `Cidr`,
`Bytes`, `Event`, `Alert`, `Row`, `Run`, `Trace`, `Set<T>`, `Seq<T>`, `Map<K, V>`, `Option<T>`.
The language server types every formula against the event model and, for `a.row` and `rows`,
against the query's own columns.

**Missing values.** A field, a lookup or a method's result can be missing, and nothing unwraps it. Every
test on a missing value is false, and a method applied to one gives a missing value. That is the one place
where `==` is not Verus's: `x == x` is false when `x` is missing, so two events with no user do not have
the same user. `!` and `!=` keep Verus's law, `x != v` is `!(x == v)`, so `e.process.parent.name !=
"explorer.exe"` holds for a process with no recorded parent. To say "present and different", write
`present(e.process.parent.name) && e.process.parent.name != "explorer.exe"`. The language server marks each
such negation on hover, and `--emit verus` writes fields as `Option` and the tests as functions on them, so the
emitted Verus means the same. Platforms disagree here (Splunk's `x!=v` skips events without `x`; KQL
compares an empty string), and the prover reports the difference as a counterexample with the field
missing.

#### The Tide event model

ECS's field names and categories, bound to each platform's columns by a binding catalog (a column,
a function of one column, or a derived value table), with these additions:

- **Roles.** Every event may carry `principal`, `target`, `src` and `observer`, each with the same
  sub-fields (`user`, `process`, `host`, `ip`, `resource`, `application`). Flat ECS fields keep their
  ECS meaning: `user.name` is the acting user, `process.*` the acting process.
- **Categories beyond ECS.** `Api` (control-plane calls: `api.service`, `api.operation`,
  `api.request.*`, `api.response.*`, `api.error`, with `cloud.*`), `Syscall` (`evt.type`,
  `evt.dir`, `evt.res`, with the process and container), `Alert` (another rule's alert as an
  event: `rule.uuid`, `rule.name`, `risk.score`, `risk.object`), `Sample` (a file under scan:
  `bytes`, `size`, `file.*`, `pe.*`; a YARA rule's trace is one sample).
- **Views.** A library defines a derived field once, for every rule that uses it, as a definition
  over one event: `aws::sso_subject(e): coalesce(e.api.request.json("identitystore:UserId"),
  e.aws.cloudtrail.user_identity.on_behalf_of.user_id)`. A view is bound to platform columns like a
  field, and its binding is proved once.

### Expressions and formulas

The grammar is Verus's, with keywords allowed as field names after a dot. These are the forms contracts use; precedence and associativity are
Verus's, so `==>` binds weaker than `||` and associates to the right, and `<==>` does not chain:

```
body    := ('let' NAME '=' expr ';')* expr
expr    := 'forall' '|' binders '|' expr  |  'exists' '|' binders '|' expr  |  '|' params '|' expr
         | 'if' expr '{' body '}' 'else' '{' body '}'
         | expr ('==>' | '<==>' | '||' | '&&') expr  |  '!' expr  |  '-' expr
         | expr ('==' | '!=' | '<' | '<=' | '>' | '>=') expr       (chains: a <= x < b)
         | expr ('+' | '-' | '*' | '/' | '%') expr
         | expr 'is' CATEGORY
         | expr '.' FIELD  |  expr '.' METHOD '(' args ')'  |  expr '[' expr ']'  |  PATH '(' args ')'
         | LITERAL  |  PATH  |  '(' expr, ... ')'  |  '[' expr, ... ']'  |  '{' body '}'
binders := NAME (':' TYPE)?, ...                               (the type is inferred)
LITERAL := true | false | 12 | 1.5 | "text" | r"raw \text" | 30s | 5m | 1h | 14d
PATH    := NAME ('::' NAME)*                                   (win::shells, std::sequence)
```

Every formula in this spec's examples parses with `verus_syn` 0.0.0-2026-12-06-0432, Verus's
own parser, after `.type` and other keywords after a dot are written as raw identifiers (checked on 2026-12-22).

Verus constructs with no meaning in a contract are the error `contract_unsupported`, with a hint:
triggers (`#[trigger]`; the prover does not instantiate quantifiers by triggers), `old`, `choose`,
`decreases`, `proof` blocks, `assert … by`, recursion between definitions, and `&&&` and `|||`, which say what `&&` and `||` say.
**Every test on text is exact, with no exception.** To ignore case, lower the value first and write the constant in lower case;
a constant with a capital after `to_lowercase()` can never match, and is `contract_vacuous`. A pattern is a raw string
(`r"…"`) given to a method; the contract's patterns are RE2.

| Method or function | Returns | Meaning | Decided as |
|---|---|---|---|
| `to_lowercase()` | `String` | Unicode's full lowercase mapping, as Rust's | rational function |
| `contains(s)`, `starts_with(s)`, `ends_with(s)` | `bool` | substrings, exact | regular test |
| `contains_any([...])`, `contains_all([...])` | `bool` | any, or all, of the substrings | regular test |
| `xs.contains(x)`, `xs.contains_any([...])`, `xs.contains_all([...])` | `bool` | membership in a list or set | regular test |
| `contains_word(t)`, `contains_any_word([...])`, `contains_all_words([...])` | `bool` | `t` occurs, and where it begins or ends with a letter or digit, no letter or digit touches it there. Exact, unlike KQL's `has` | regular test |
| `like(glob)` | `bool` | `*` any run, `?` one character; exact, as EQL's `like` | regular test |
| `is_match(r"…")` | `bool` | the RE2 pattern matches somewhere | regular test |
| `levenshtein(s) <= k` | `bool` | edit distance with constant `s`, `k` | Levenshtein automaton |
| `trim()`, `replace(a, b)`, `a + b`, `format("{} at {}", x, y)`, `coalesce(a, b, ...)` | `String` | Rust `str`; concatenation; formatting; the first present value | rational function |
| `split(sep)[i]`, `split_once(sep)`, `strip_prefix(p)`, `strip_suffix(s)` | `Option<…>` | constant arguments; none when out of range or when `sep` or the affix is absent | rational function |
| `basename()`, `dirname()`, `extension()`, `normalize_path()` | `String` | paths, `\` or `/`; device prefixes, `.`, `..` | rational function |
| `args()`, `args.flag(name)`, `args.value(name)` | `Seq<String>`, `bool`, `Option<String>` | `CommandLineToArgvW` on Windows, shell words elsewhere; an option by its bare name, in any spelling Windows tools accept (`/x`, `-x`, `–x`, `—x`) | prioritised transducer |
| `is_abbrev_of(word, n)` | `bool` | a unique prefix of at least n characters, as `ntdsutil` and `netsh` accept | regular test |
| `capture(r"…", n)`, `captures_all(r"…")` | `Option<String>`, `Seq<String>` | the leftmost-first match's group; every match's group 1 | prioritised transducer |
| `ps_arg(name)` | `Option<String>` | the value after any spelling of a PowerShell parameter | prioritised transducer |
| `base64_decode()`, `utf16le_decode()`, `utf8_decode()`, `url_decode()`, `hex_decode()` | `Option<…>` | none outside their domain | rational function |
| `b64_contains(plain)`, `b64_contains_wide(plain)` | `bool` | the text encoded at each of the three offsets (Sigma's `base64offset`), UTF-8 or UTF-16LE | regular test |
| `url().host`, `.path`, `.query(k)`; `registered_domain()`, `subdomain()`, `tld()` | `Option<String>` | RFC 3986 parts; the public suffix list, bundled with its version | rational function |
| `parse_int()`, `to_string()`, `ip(s)`, `ipv4s()` | `Option<int>`, `String`, `Option<Ip>`, `Seq<Ip>` | decimal; an address; every dotted quad in a string | regular relation |
| `ip.is_private()`, `ip.is_reserved()`, `ip.is_public()`, `cidr("10.0.0.0/8").contains(ip)`, `ranges.any(\|r\| r.contains(ip))` | `bool` | RFC 1918 and 4193; IANA special-purpose blocks; neither; a range; a set of ranges | interval sets |
| `t.hour(zone)`, `t.weekday(zone)`, `t.date(zone)`, `t.bin(d)` | `int`, `int` (Monday 1), `String`, `Time` | the calendar in an IANA zone; the start of t's bin of width d | linear arithmetic with remainders |
| `+`, `-`, `*`, `/` by a constant, `%` | numbers, times, durations | `Time - Time` is a `Duration` | linear integer arithmetic |
| `len()`, `entropy()` | `int`, `Float` | characters; Shannon entropy in bits | length abstraction; at most the logarithm of the number of distinct characters, then intervals |
| `json(path)`, `m[k]`, `m.keys()`, `m.values()` | the path's type | a JSON string by path; maps and bags, whose `m[k]` is missing when k is | bounded depth |
| `xs.any(\|x\| t)`, `xs.all(\|x\| t)`, `xs.count(\|x\| t)`, `xs.filter(\|x\| t)`, `xs.map(\|x\| v)`, `xs.distinct()`, `xs.len()` | `bool`, `int`, `Seq`, `Set` | lists, sets, multivalue fields, `alerts`, `rows` | bounded list; linear arithmetic over the trace's values |
| `geo(ip).country`, `geo(a).distance_km(geo(b))` | `Option<String>`, `Float` | through the `geo` context input; a distance is symmetric, at least 0 and at most half the globe, and obeys the triangle inequality up to the profile's rounding | closed box with facts |
| bytes: `b.u16le(i)`, `b.slice(i, n)`, `b.count(p)`, `b.entropy()`, `b.starts_with(x)` | `int`, `Bytes`, `int`, `Float`, `bool` | file content, for `Sample` | bounded |

A query's own patterns are read in its language's dialect, set in the language profile:
PCRE with look-around for SPL and S1QL, RE2 for KQL and YARA-L, Lucene's for ES|QL's `RLIKE` (anchored: the
pattern must match the whole value, and `|` binds weakest), Java's for EQL's `regex` functions (to be confirmed
by the profile's conformance cases), Lucene's
for Lucene.

### The standard library

Every combinator is a definition in `std`, written in the language itself; the prover recognises
each one and decides it with a procedure of its own ([RFC 0040, section 10](../rfcs/0040-query-contracts.md#10-deciding)). There is one way to say each thing, and an
option means the same on every combinator that takes it.

| Combinator | Holds when | An occurrence `o` is |
|---|---|---|
| `f(e): FORMULA` | an event passes | the event |
| `sequence(A, B, ...)` | the steps occur in order. Equal timestamps count as in order either way ([What obligations mean](#what-obligations-mean)) | the steps, by name |
| `window(A)` | at each event of A, for the window that ends there, that event included; a tumbling window once, at its bin's end | the window |
| `A.not_then(B)` | A occurs, and no B follows within `.within(d)`: an account created and never approved, a host that stops logging (`beat.not_then(beat)`). It occurs at the deadline, and only on a trace that lasts that long, so a rule that alerts before the deadline fails `only` | A's |
| `chain(A).link(\|x, y\| …).hops(m, n)` | m to n events of A in time order, each linked to the next, none used twice. n is required, so a chain is a bounded join | `o.events` |
| `first_seen(A, f)` | an event of A has a value of f that no earlier event of A with its key had. `.learning(d)`: and the rule has been deployed for d | the event |
| `outlier(W, \|w\| x).sigma(s)` | a window's x exceeds the mean of its key's earlier windows by more than s sample standard deviations; the window itself is no part of the mean. `.peers(g)`: of the same bin's windows for the other keys with the same g | the window |
| `any_of(A, B, ...)` | any of them occurs; each keeps its own key | the one that occurs |

| Option | On | Says |
|---|---|---|
| `.by(f, g, ...)` | all | every event has the same values, the one `.without` or `.not_then` looks for included; an event that misses one is in no occurrence. Steps that keep the value in different fields share a definition: `account(e): coalesce(e.user.target.name, e.user.name)`, then `.by(account)` |
| `.within(d)` | all | how far back it looks, d included. On `sequence` and `chain`, from the first event to the last; on `first_seen` and `outlier`, the history. Default: the look-back |
| `.filter(\|o\| …)` | all | keeps the occurrences that pass. What the behaviour counts, or compares with, stays the same |
| `.gap(d)` | `sequence` | at most d from a step's last event to the next step's first |
| `.without(C)` | `sequence` | no event of C with the key after the first event and before the last (EQL's `until`, and its missing events) |
| `.skew(d)` | `sequence` | steps from sources whose clocks disagree may be out of order by up to d |
| `.tumbling(d)`, `.hopping(d, s)` | `window` | fixed bins of d; bins of d that start every s |
| `.at(e)` | `window` | the window of the event e, as a value: `window(failed).by(source.ip).within(30m).at(e).count() >= 10` |

A **window** `w` has `w.count()`, `w.count(|e| …)`, `w.distinct(f)`, `w.sum(f)`, `w.min(f)`, `w.max(f)`, `w.avg(f)`,
`w.stdev(f)`, `w.values(f)`, `w.span()`, `w.events` and `w.gaps()`, the times between consecutive events, with
`min()`, `max()`, `avg()` and `stdev()`. Every occurrence has `o.first`, `o.last` and `o.events`, and a field read
on a pattern is its last event's.

| Also | Meaning |
|---|---|
| `e.previous(A).by(k)` | the latest earlier event of A with e's key |
| `exact(B)`, `catches(B)`, `only(B)`; `.by(k)`, `.strict()` | [What obligations mean](#what-obligations-mean); the key defaults to B's `by` |
| `carries(B, \|a, o\| F)` | every alert a has an occurrence o of B among its events for which F holds |
| `OBLIGATION.robust_to(class, ...)` | the obligation holds on every trace of the evasion classes: `rename(process.executable)`, `option_chars`, `ps_abbrev`, `whitespace`, `cmd_insert`, `append_arg`, `path_alias`, `slow(2)`, `split_keys`. A class that rewrites one event is also a relation between two: `ps_abbrev(e, e2)` says that e2 is e respelled |

**Behaviours nest.** A combinator takes the names of behaviours, and any behaviour will do: a sequence that starts
with a burst, a window of sequences, an outlier among daily windows. A `window` with no `.by` takes that of the
combinator around it, and one with no `.within` its `.within`, each on its own. `carries` over an `any_of` reads what
all its behaviours have.

**A count of patterns counts separate ones.** Where A is itself a pattern, `w.count()` is the largest number of
occurrences that share no event. Seven failures in a minute are one burst of five and not three, and
`window(guessed).within(1d).filter(|w| w.count() >= 3)` means three guessed logons.

A step is named by its behaviour (`o.handler_written`). A behaviour used twice in one sequence gets a second
name in `spec` (`second_logon: logon`).

### What obligations mean

An `ensures` entry holds when its formula is true on every trace that meets `requires`, in every
environment ([RFC 0040, section 8](../rfcs/0040-query-contracts.md#8-verdicts)), on every platform block of the rule.

An **occurrence** of a behaviour B is what B binds: for a one-event behaviour, the event; for a
`sequence`, its steps by name (`o.handler_written`, `o.fodhelper`); for a `window`, the window. `o.first` and
`o.last` bound its extent (for `not_then`, the extent ends at the deadline). Events reached inside B through an `exists`, `e.parent` or a context input are not
part of the occurrence unless B names them as a step.

Most obligations take one of three shapes, with six allowances built in:

- `catches(B)`: every occurrence o of B that the block owes raises an alert for it. With a key, that is
  an alert with the same key and an event of its own between `o.first` and `o.last`, inclusive; with no
  key, an alert whose events include one of o's. The key is a field read on `o.last` (or on a named
  step) and on the alert through its mappings: B's own `by`, or `.by(k)`. An alert need not hold o
  exactly, because engines report one of several overlapping occurrences: EQL replaces a pending
  sequence with a newer one, and a query that groups by host returns one row for all of them.
- `only(B)`: every alert has an occurrence of B among its events, in some order of equal timestamps and some reading of
  the four letters below. Two behaviours one rule covers go in one obligation, `exact(any_of(A, B))`: `only(A)` beside
  `only(B)` would refute every alert for the other.
- `exact(B)` is both. For a one-event behaviour it asks for an alert whose events contain the event.
- `.strict()` drops the six allowances: `exact(B).strict()`.

| Allowance | The block does not owe an occurrence | The report prints |
|---|---|---|
| runs | whose extent no single run's window holds (`same_run(o)` is false) | `span`, the longest stretch that is always seen whole |
| suppression | whose alert was raised and then dropped in favour of an earlier one for the same key. If suppression groups by less than the contract's key, the occurrence of another key that it hides is owed | the period and the key |
| ties | that stops being one when events with equal timestamps swap places | the engine's own order for ties, if it has one |
| alert cap | in a run that reached the platform's or the rule's alert cap, unless the last alert carries the remaining rows, as Sentinel's 150th does; or in any run after the platform turned the rule off for reaching it (Falcon past 50 detections in a run, Exabeam past 50 in five minutes) | the cap, that a flood can hide an occurrence, and whether it silences the rule for good (`flood_disables_rule`) |
| estimate | with more distinct values than the vendor guarantees to count exactly, when the threshold is inside that range; no allowance where it guarantees nothing | the count, and the exact function: `count_distinct`, `mv_count(values(x))` |
| letters | whose match turns on `İ` (U+0130), `ı` (U+0131), `ſ` (U+017F) or the Kelvin sign (U+212A), the only letters outside ASCII that a one-letter case mapping takes to an ASCII letter: engines disagree about them, and no rule means them | nothing, unless one decides a verdict |

- `carries(B, |a, o| F)`: what an alert's values must be. `carries(bypass, |a, o| a.user.name ==
  o.handler_written.user.name)` says the alert names the account that wrote the handler. All the
  values one `carries` states must come from one occurrence: a row that takes `max(WriteTime)` from one
  bypass and `min(StartTime)` from another shows an analyst a pair that never happened.

Anything else is a formula: `alerts.all(|a| a.severity == "high" ==> a.entities(Host).len() == 1)`.

**Implied obligations.** Every rule with a contract gets these without writing them, and the report
lists each with its verdict like any other. In `accept` and `proof.by` they are named `every block`,
`alert provenance`, `non-vacuity` and `tuning`:

- **Every block.** Each obligation is proved for every platform block of the rule, so two blocks that
  meet one contract agree up to the allowances they report.
- **Alert provenance.** Every entity an alert maps (Host, Account, Process, File, IP, URL, ...) is
  read, through the block's binding catalog, from an event behind the alert in the matching role, or
  is a constant of the query. An alert that names an account no event behind it carries is refuted, and
  so is one whose single-valued entities never appear together in one occurrence.
  `carries` states the stronger fact: which event it comes from.
- **Non-vacuity.** Every behaviour and every obligation's premise can hold: the prover prints an
  example for each ([Witnesses](#witnesses)), and `contract_vacuous` reports one that cannot.
- **Tuning.** Every exclusion removes only what it may, adds no alert, and leaves every behaviour able to alert
  ([Exclusions and the proof](#exclusions-and-the-proof)).

What the allowances cost is reported, never hidden. Where `span` is 0 (a look-back equal to the
interval), only occurrences that happen to fall inside one window are caught, and the report says
that this is the claim proved.

Two parts of `fidelity` relax the obligations, never silently, on the `platforms` they name. A `when` over `e`
passes when **every** event of the occurrence or the alert passes it, so an attack that touches one lab host
is not excused by it:

- **A blind spot** with `when` exempts, in every `catches`-shaped obligation, the occurrences that
  pass it; it may read the occurrence as `o`. `when: o.first.timestamp.bin(20m) != o.last.timestamp.bin(20m)` declares the cost of
  a query's tumbling bins against a sliding intent. If the rule alerts on such occurrences anyway, `blind_spot_stale` says so.
- **A false positive** with `when` exempts, in every `only`-shaped obligation, the alerts that pass it; it may read the
  alert as `a`, which has no occurrence to read. `when: build_tools.contains(e.process.parent.name.to_lowercase())`.
  A platform that cannot see the event a `.without` rules out alerts too much there, so that gap is a false positive
  of the platform.

**Tuning.** An inline exclusion in a query is labelled with the false positive it tunes,
`// @tuning: build agents`, or in the block's `contract.tuning` in languages with no comments ([Assertions and labels inside a query](#assertions-and-labels-inside-a-query)).
An entry of the rule's [`exclusions`](exclusions.md#the-entry) names it in `false_positive`. The next section says what is proved of both, and of the
entries nobody wrote in the rule.

#### Exclusions and the proof

**Every obligation is proved of the rule as deployed**: for each tenant, the query with the exclusions that apply there,
wherever they are written. An exclusion excuses only what it **covers**:

| Exclusion | Covers an event when |
|---|---|
| `// @tuning:` clause, or an entry in the rule | its false positive's `when` passes |
| an entry of `exclusions.toml`, or a generated one | the entry's own `match` holds, each column read as the value that event gives it. A column with no value of one event (a count) covers nothing |

An occurrence or an alert is covered when **every** one of its events is. So a burst with one excluded account
among 25 is not covered, and must still alert. With the exclusions applied:

1. **Nothing uncovered is lost.** `catches(B)` owes every occurrence that no applicable exclusion covers.
2. **Nothing is added.** An exclusion exempts no alert from `only(B)`. Alerts are compared before suppression and grouping,
   because one alert less there can let a later one through, which is no fault.
3. **The rule still works.** Every behaviour of the contract still raises an alert on some trace.

A failure of 1 or 2 that goes away without the exclusion is `exclusion_breaks_contract`, and of 3
`exclusion_silences_rule`. Both are errors, name the entry, its home and its owner, and print the trace. In a rule's own
exclusion that removes an event its `when` does not explain, the code is `exclusion_undeclared`. That an entry's
`match` implies the `when` is enough to pass it, and is not enough for 1, which is about whole occurrences.

- **An entry of `exclusions.toml` names no false positive**, because it may target many rules and its author need not have opened
  one. Where it covers an occurrence that no false positive of the rule explains, that tenant's verdict reads **`proved outside NAME`**, never
  `proved`, with the warning `exclusion_hides_behaviour`: the entry's owner, its last day and the occurrence it hides.
  Adding or widening such an entry is reported as `contract_weakened` is, and promotion asks a person to approve it.
- **Dates.** A deployed set changes when an entry expires, with no commit to prove. Every set that applies on some day from the run's date on
  MUST be proved: at most one more than the entries have last days. An expiry therefore never brings a rule nobody has proved.
- **What is proved again.** `--changed` covers every rule and tenant whose applicable entries a change to a configuration file alters,
  which is [deploy's own selection](exclusions.md#applying-at-deploy), and not only the rules whose files changed. A cached verdict is keyed by the lowered rule and by
  what its exclusions cover, since two entries can compile to one query and excuse different things.
- **`raw`.** A `raw` that reads a list, a lookup or another source is judged for every content it can have, or what `requires` says of it. When the
  prover cannot tell what an exclusion removes, no obligation of that tenant is `proved`.
- **The four letters** of the *letters* allowance count here too: an engine that folds `ſ` to `s` removes `ſvc_build` with
  `svc_build`, and a `when` on `to_lowercase()` does not explain it. An event whose exclusion turns on one of them is not a failure.
- **Without a contract** there is no behaviour to compare with. `exclusion_silences_rule` still holds a rule that can alert to alerting on some trace with its
  exclusions, `exclusion_no_effect` reports an entry that removes nothing, and [`exclusion_adds_alerts`](exclusions.md#what-an-exclusion-reaches)
  refuses the shapes that could add an alert.

Some obligations need no authoring: `opentide prove --against REV` proves every block equivalent
to the same block at a git revision, and `--same-as UUID` to another rule, or prints a trace on
which they differ. A rule with no contract still gets the every-block check: its blocks are proved
equivalent to each other, or a trace shows where they differ.

**Weakening is reported first.** With `--against REV`, the prover also compares the two contracts.
Both are compared with their libraries, summaries and bindings resolved. Every obligation of the old
contract must follow from the new one, and no `requires`, `when` or waiver may admit more traces
than before. Otherwise `contract_weakened` names the obligation and prints a trace the old contract
held the rule to and the new one lets through. A query change and a contract change are reported
apart, so a pull request in which an agent "fixes" a refuted proof by loosening the contract says so
in its first line, and RFC 0039 promotion asks a person to approve a weakened contract.

### Assertions and labels inside a query

An assertion is an obligation about the rows at one stage of a query, as Verus checks an `assert`
in the middle of a function. It is written in a comment on the line where an operator ends, and
`rows` names that operator's output:

```kusto
writes
| join kind=inner starts on Computer, SubjectUserName
| where StartTime between (WriteTime .. WriteTime + 1h)   // @assert: rows.all(|r| r.WriteTime <= r.StartTime)
```

A long assertion continues on the comment lines right below it, each indented further than
`@assert`.

A proved assertion is a fact the prover uses for everything downstream, which is how a long query
is proved in parts. `// @label: NAME` names a stage for an invariant, a `when`, a summary or `query.value`. `//
@tuning: NAME` marks an exclusion: the largest operator or condition that lies whole on its line, without the
`and` or `|` that joins it. A line that holds none, or two, is `label_unmatched`. SPL writes all three in its
comments (```` ```@assert: …``` ````). Languages with no comment syntax (Lucene, Kibana KQL, Falco conditions,
Exabeam, Datadog) say it in the block, by the exact text of a clause, which must occur once in the
parsed query:

```yaml
detection:
  elastic:
    query: process.name:cmd.exe and not process.args:(/c and echo)
    contract:
      labels:
        health_checks: "not process.args:(/c and echo)"
      tuning:
        Echo health checks: "not process.args:(/c and echo)"
      asserts:
        health_checks: rows.all(|r| r.process.name == "cmd.exe")
```

`query.value(name)` reads a label's literal list, the list compared with a field in a labelled
clause (`query.value("process.args")`), or a `let` value. It is for assertions, `when` and
summaries only.

### Witnesses

Witnesses are concrete traces with their outcome. They are output, never input: nothing is stored
beside the rule or inside it. For every behaviour, the prover prints an **example**, a shortest
trace on which it holds, and its **near misses**, one per condition ([RFC 0040, section 8](../rfcs/0040-query-contracts.md#8-verdicts)), so a reviewer sees what
the contract covers and what it leaves out before trusting a proof of it; for every failed obligation it prints each **counterexample**. `opentide prove`, the language server
(as hovers and code lenses) and pull-request reports show them, in this format:

```text
example   bypass holds on (generated):
  0s     registry  host=h1 user=u1 event.type=change registry.key=…_Classes\ms-settings\shell\open\command
  40s    process   host=h1 user=u1 name=fodhelper.exe event.type=start
near miss within(1h) (generated):
  0s     registry  host=h1 user=u1 event.type=change registry.key=…_Classes\ms-settings\shell\open\command
  3601s  process   host=h1 user=u1 name=fodhelper.exe event.type=start
```

A line is `<offset> <category> <field>=<value> ...` with values quoted when they hold spaces, and
these aliases: `host=` host.name, `user=` user.name, `name=` process.name (file.name for file
events), `cmd=` process.command_line, `id=` process.entity_id, `parent=` the parent's `id=`,
`src=` source.ip, `dst=` destination.ip. A `sample` line shows `bytes=hex:...` and `size=`.
`raw.<column>=` shows a platform column with no model field. Offsets count from the trace's start.

### Context and summaries

A rule often reads data that is not an event. Each such input is declared in `context` and
quantified over: a proof holds for every value it can have, and a printed witness shows the value
it used. Each is a Verus `uninterp spec fn` in all but name.

```yaml
contract:
  context:
    watchlist: Set<String>                  # a reference list, watchlist or lookup column
    ti: Map<Ip, Indicator>                  # std's Indicator: active, valid_until
    prevalence: Map<String, int>            # entity graph and prevalence facts
    flagged: Model<Row, bool>               # a closed box's verdict: ML job, anomaly detection
    seen: Baseline<String, Set<String>>     # maintained by another rule, named below
    geo: Geo                                # the platform's geo-IP
  requires:
    - seen.maintained_by("4b1e6c2a-8f3d-4e5a-9b0c-7d1e2f3a4b5c")
```

Each block binds them to what its query reads, or the lowering infers the binding:

```yaml
detection:
  google_secops:
    contract: { bindings: { watchlist: "%msgraph_watchlist_permissions" } }
  sentinel:
    contract: { bindings: { ti: ThreatIntelligenceIndicator, flagged: series_decompose_anomalies } }
```

Formulas read them as values: `watchlist.contains(x)`, `ti[ip].active`, `prevalence[h] < 10`,
`flagged(r)`, the answer the query itself got for that row. A `Model` is a closed box: an obligation
that depends on its verdict holds for every verdict or is `depends(flagged)`, unless the contract assumes
something about it ([Assumptions](#assumptions)). `maintained_by` links an input to the rule that keeps it, so the two are proved
together. A context bound to a constant in the query (a YARA string group, a `let` list) is
instantiated, not quantified.

**Summaries** say, once, what something in a query means when the prover should not or cannot read
its body: macros, functions, data models, parsers. They sit in a library, by language, or in a
block's `contract.summaries` for a macro only that rule uses. Each is named by the macro or function.

```yaml
summaries:
  spl:
    Endpoint.Processes:                        # a data model is a named source
      source: Process
      constraint: tag=process tag=report
      fields: { Processes.process_name: process.name, Processes.dest: host.name }
    "*_filter":                                # a tuning hook: empty here; tenants may only narrow it
      tenant_hook: true
  kql:
    _Im_ProcessCreate:                         # an ASIM parser: read its body (needs the import below)
      expand: catalog
    series_decompose_anomalies:
      context: flagged                         # its verdicts are the context input `flagged`
    enrich_owner_plugin:                       # a closed box of this tenant, by its signature
      box: { reads: row, same_answer: run, on_failure: [null] }
    IsShell(path):
      holds: result <==> win::shells.contains(path.basename().to_lowercase())
  falco:
    spawned_process(e):
      holds: e.evt.dir == "<" && (e.evt.type == "execve" || e.evt.type == "execveat")
```

| Kind | Meaning | Verdicts |
|---|---|---|
| expansion (the default when the body is known) | the body is substituted before lowering; every expanded node keeps a link to the call site and the definition | as for the expanded query |
| `source` and `fields` | a named source: a constraint and a field binding | exact |
| `tenant_hook` | expands to nothing; a tenant may only narrow it | `catches` is reported "assuming the hook passes everything" |
| `context: NAME` | the node reads a context input | for every value of the input |
| `box` | a closed box, by its signature: `reads` (`row`, `group`, `table`, `outside`), `same_answer` (`always`, `run`, `never`), `on_failure` (`null`, `drop`, `error`), `max_rows`, `holds`. A key left out takes its worst value. Vendors' boxes ship with the semantics profile. Whatever an author writes in one beyond the worst value is an assumption, and the verdict names it as one | for every answer the signature allows, else `depends` with a condition |
| `holds` | the prover proves the body against it once, then uses it at every call site | modular, as in Verus |

`expand: catalog` needs the body. opentide's bundled KQL catalog holds the 1,019 ASIM parsers'
schemas and parameters but not their bodies, so a rule that calls an ASIM parser needs the parser
bodies imported first, from the Azure-Sentinel repository's `Parsers` folder (MIT).

#### Assumptions

An `assume` entry is Verus's `assume_specification` for one function the query calls:

```yaml
contract:
  assume:
    - of: flagged(w)                    # a context input bound to a closed box
      holds: towers(w) ==> result
      source: judged
      reason: A spike of that size is far past the job's critical score.
      expires: "2027-06-30"
    - of: COUNT_DISTINCT(xs)            # an estimate, by the name the query gives it
      holds: xs.distinct().len() < 1000 ==> result == xs.distinct().len()
      source: judged
      reason: Elastic says small counts are close to accurate, and gives no bound.
    - of: geo(ip)
      holds: vpn_exits.contains(ip) ==> result.country == "US"
      source: documented
      reason: The VPN provider's exit list, https://vpn.example/exits.
```

- **What `holds` reads.** The arguments as `of` names them (a column's values as a list, a group as its
  window or rows), `result`, and definitions and context inputs over those. Inside `holds`, `trace` means
  only the events the function reads, by its signature: its row, its group or its table. Never `alerts`,
  never two calls. "A larger spike scores higher" relates two
  calls, so it cannot be assumed.
- **Consistency** is the obligation `forall|x| exists|r| F(x, r)`, with `F` the assumption, the
  profile's facts and every other assumption on the same function. Each speaks of one call, so an answer
  for each argument is an answer for all of them together.
- **Use.** Verdicts are computed without assumptions, and then with the fewest that settle the
  obligation, in the order they are written. A verdict lists those it used, also when it is `refuted`.
- **Where to say it once.** When several rules need the same one, it goes in a library's `summaries`,
  as the `holds` of a `box`, and every verdict that uses it still names it.

| The claim | Goes in | Because |
|---|---|---|
| events arrive within ten minutes; no event is longer than 5,000 bytes; no two sign-ins of a user share a timestamp; fewer than 20,000 hosts report in a run | `requires` | it is about the data, and the tenant's own logs can show it false |
| the model flags this spike; the estimate is exact below 1,000; the IP table puts these addresses in one country | `assume` | it is about what a function answers |
| the vendor's page states the formula or the bound | neither: the semantics profile | it holds for every rule |
| a loop keeps this relation | `proof` | the prover can decide it |

### Verdicts

| Verdict | Means |
|---|---|
| `proved` | holds for every trace that meets `requires`, in every environment, outside the declared blind spots and false positives |
| `refuted` | a counterexample trace (a pair for relational obligations) and the tenant's data, run by the verified evaluator and printed; it fails whatever the engine chooses and a closed box answers |
| `bounded(k)` | no counterexample with at most k events; `vacuous` when k is below what the formula needs |
| `depends(NODE)` | on one trace, holds for some of the engine's choices, or a closed box's answers, and fails for others; two that differ are printed, with a condition under which it is proved |
| `unknown(reason)` | a budget, or a formula outside every fold and procedure |
| `unsupported` | the platform has no semantics for the check; never a pass |

`proved` is followed by `outside NAME, …` when an entry of `exclusions.toml` hides an occurrence the contract would catch
([Exclusions and the proof](#exclusions-and-the-proof)); in JSON it is `"outside": [{"name", "source", "owner", "expires"}]`.
`proved` and `refuted` are followed by `assuming NAME, …` when the verdict needs an assumption or a
profile row no vendor test has confirmed. In JSON it is `"assuming": [{"of", "source", "edge"}]`, and
the verdict's own name does not change.

Every report starts with coverage: each node of the deployed query, how it was modelled (`exact`,
`bounded`, `nondeterministic`, `closed box`, or `no effect on firing`), its lineage
for the columns an obligation reads, and the macro or function it came from. A waiver is shown
beside the verdict it accepts.

Every verdict but `unknown` and `unsupported` also carries its trust ([RFC 0040, section 11](../rfcs/0040-query-contracts.md#11-trust)): `certified` when
the Verus-verified checker accepted its certificate, `checked` when an unverified checker accepted it, and `unchecked` when no certificate
format covers the step yet. A promotion policy (RFC 0039) can require `certified`.

### Libraries that ship

A library is a file of definitions in the same form as a contract's `spec`, with `lemmas` and
`summaries`. Its items are named by path; nothing is imported.

| Library | Holds |
|---|---|
| `std` | the combinators of [The standard library](#the-standard-library) and the evasion classes, in scope everywhere |
| `win::` | `shells`, `lolbins` (with original file names), `office_apps`, `assistive`, `build_tools`, `recovery_impairing` (shadow copy, backup and boot configuration commands), `edr_processes`, `ps_params` |
| `linux::` | `shells`, `package_managers`, `writable_dirs`, `interpreters` |
| `net::` | `rfc1918`, `well_known_ports` |
| `aws::`, `azure::`, `gcp::` | views over CloudTrail, Entra ID sign-in and audit logs, and Cloud Audit Logs: `aws::sso_subject`, `azure::signin_risk`, `gcp::principal` |
| `splunk::cim`, `splunk::security_content` | summaries of the CIM data models, and of security_content's stock macros and `*_filter` hooks |
| `kql::asim` | the ASIM parsers (`_Im_*`, `im*`) by expansion, once their bodies are imported ([Context and summaries](#context-and-summaries)) |
| `falco::` | Falco's default macros and lists (`spawned_process`, `container`, `open_read`, `shell_binaries`) |
| `sigma::` | the modifiers (`contains`, `all`, `windash`, `base64offset`, `cidr`, `re`) |
| `yara::` | the `pe`, `math`, `hash` and `elf` modules over `Sample` |

**Adding to `std` takes four things**, or the entry stays out: a meaning, as a Verus `spec fn` in
`opentide-semantics`; a decision class ([RFC 0040, section 10](../rfcs/0040-query-contracts.md#10-deciding)) with the procedure that decides it; a checker
rule for its certificates; and conformance cases in the specifications repository. Agents will ask
for more methods than people do, and this is what keeps each one decided and checked.

A list in a library is a contract's vocabulary, not the query's: when a rule's query names fewer
shells than `win::shells`, `catches` is refuted on a shell it misses, which is the point. Lists are
lowercase, versioned with opentide, and every report names the version it used.

### Proof hints

When the procedures cannot settle an obligation, the verdict is `bounded(k)` or `unknown` with an
**open sub-goal**: the residual formula and the query node or proof step where the procedure
stopped. An agent answers with a hint under `contract.proof`, in Verus's proof syntax, which
`verus_syn` parses like the formulas:

```yaml
contract:
  proof:
    lemmas:                      # each a Verus proof fn, types inferred: proved for every argument,
      NAME(x, y): FORMULA        # then a fact
    by:                          # Verus proof statements for one obligation
      exact(B): |                # the ensures entry's text
        assert(F);                       // proved under what precedes it, then a fact
        assert(F) by { STATEMENTS }      // proved with its own statements
        assert forall |x: T| F by { STATEMENTS }
        NAME(a, b);                      // a lemma's instance, as a fact
        if C { STATEMENTS } else { STATEMENTS }   // proved once under C, once under !C
    invariants:                  # for a stateful node at a label, per key
      LABEL: FORMULA             # over `s`: the key's state when a row arrives
```

- **A hint is an obligation first.** Every lemma, `assert` and invariant is decided by the same
  procedures, under the facts before it, before anything uses it. An invariant is checked inductive
  (it holds on a key's first row, and one row keeps it: k-induction with k = 1) and then takes the
  place of what the prover would have found for that node.
- **A hint never changes the meaning.** `proof` is not part of the contract: `--against`,
  `compare_contracts` and the weakening check ignore it, and an obligation means the same with or
  without it. A refuted hint is `contract_hint_refuted`, with its counterexample; one that is
  `bounded` or `unknown` is `contract_hint_unproved`; either way the verdict is computed without it.
- **A hint must earn its lines.** An obligation proved without a hint gets `contract_hint_unused`,
  and the language server offers to remove it, so a file keeps only the hints its proofs need.
- **The certificate includes the hint's.** The obligation's certificate cites each hint as a fact,
  and the checker checks the hint's certificate first; the verdict's trust is the lowest of them.
- **What `s` holds.** At a `window`, `session` or `scan` node, `s` is one key's state when a
  row arrives: each accumulator by its output column (`s.fails`), and `s.rows`, the key's rows since
  the node last reset, before the arriving one, with `len()`, indexing, `filter`, `any` and `all`.
- **Not in `proof`:** triggers (they steer an SMT solver, which this engine does not use),
  `tracked` values, `decreases` and recursive lemmas; induction over a trace is what `invariants`
  are for. Those are `contract_unsupported`.

[RFC 0040, Appendix C.6](../rfcs/0040-query-contracts.md#c6-a-proof-hint) works an example.

### What comes from where

| Construct | Taken from | Meaning here |
|---|---|---|
| The rule as a function from a trace to alerts | design by contract (Eiffel, Dafny, Verus) | what a contract describes |
| Every formula: operators and their precedence, `==>`, `<==>`, `forall\|x\|`, `exists`, closures, `is`, `if`/`else`, `let` | Verus's specification expressions; the parser is tested against `verus_syn`, Verus's own parser | definitions, assumptions, obligations, assertions |
| `spec` entries, `requires`, `ensures` | Verus `spec fn`, `requires`, `ensures` | definitions (the YAML key is the `spec fn`'s name), what the data is like, obligations |
| `assume` | Verus `assume_specification` | what a function with no readable body answers: never proved, always named in the verdict |
| Method names: `to_lowercase`, `starts_with`, `ends_with`, `contains`, `trim`, `split`, `len`, `any`, `all`, `filter`, `map` | Rust's standard library | strings, lists and sets |
| Options as methods: `.within(1h)`, `.by(host.name)` | Rust's builder pattern | a combinator's options, in place of named arguments |
| Durations `30s`, `5m`, `1h`, `14d` | Verus's suffixed literals (`5int`, `3nat`) | one token, as Rust lexes it |
| `// @assert:` in a query | Verus `assert` | an obligation about the rows at a stage of the query |
| `proof`: `lemmas`, `by` blocks (`assert`, `assert … by`, `if`/`else`, lemma calls), `invariants` | Verus proof blocks and `proof fn`s; Dafny's loop invariants | hints an agent writes: decided before they are used, never part of the meaning |
| `catches`, `only`, `exact` | completeness and soundness of a detector | the three shapes most obligations take |
| `a.events`: the events behind a value | why-provenance (Green, Karvounarakis and Tannen, PODS 2007) | which events produced an alert or a row |
| `runs`, `span`, `alerts.unsuppressed` | the scheduled-query model of SIEMs; RFC 0023's alert model | the schedule and suppression as values |
| `context` inputs | Verus `uninterp spec fn`; CodeQL models as data | lookups, lists, entity facts, models: quantified over, never assumed |
| Obligations over two blocks, two versions or two traces | 2-safety hyperproperties; translation validation; SQL equivalence (VeriEQL, QED) | `alerts[block]`, `--against`, `--same-as` |
| Combinators: `sequence`, `window`, `first_seen` | EQL sequences, ES\|QL `STATS`, Elastic new terms, Datadog's detection methods, Sigma's correlations | readable shorthands the prover recognises |
| `fidelity.*.when`, `// @tuning:` | RFC 0012's `fidelity`; RFC 0025's exclusions | the imprecision and gaps a proof accepts, stated |
| Printed witnesses | SV-COMP's correctness and violation witnesses | traces the prover prints; never stored |
| Implied obligations | Rust's type system: guarantees nobody writes | every block, alert provenance, non-vacuity, tuning |
| Roles (`principal`, `target`, `src`, `observer`) | Google UDM, OCSF actor and target, Sigma's field taxonomy | who did what to whom, on any platform |
| Field names | ECS, which OpenTelemetry is merging into its semantic conventions | the Tide event model, bound to each platform's columns |
| The meaning of every formula | MFOTL with aggregation (MonPoly, VeriMon), stated as Verus `spec` functions in `opentide-semantics` | first-order logic over a finite timed trace |

## Relationships

- [`rule::2.0`](objects/rule-2.0.md): the rule a contract is added to, in `rule::2.1`; `rule.fidelity`, whose entries `when` makes precise
- [Detection MIR](mir.md): the form a contract's behaviours and the queries are compared in
- [Backtest](backtest.md): the alert model behind `alerts`
- [Validation](validation.md): the check that runs `schema`, and later `contracts`
- [RFC 0040](../rfcs/0040-query-contracts.md): why rules need contracts, how a verdict is decided and trusted, and worked examples

## Defaults & overrides

| Key | Default | Notes |
|---|---|---|
| `rule.contract` | none | A rule with no contract still gets every lint. |
| `fidelity.*[].platforms` | every platform | With `when`, the entry excuses only the platforms it names. |
| `assume[].expires` | none | Past its date an assumption no longer counts. |
| `accept[].expires` | required | The last day the waiver holds. |
| An alert's allowances | runs, suppression, ties, cap, letters, estimate | Built into `catches` and `exact`; [What obligations mean](#what-obligations-mean) gives each. |
| Implied obligations | on | They have names, so `accept` can waive a `bounded`, `unknown` or `depends` verdict, and there is no switch. |

## Examples

A signal two platforms detect, a query exclusion the rule declares, and a contract of two obligations. The queries
are left out.

```yaml
rule:
  fidelity:
    false_positives:
      - name: Purple team replays
        when: e.host.name.to_lowercase().starts_with("lab-ws")
  contract:
    spec:
      planted(e): e is Registry
        && (e.event.type.contains("creation") || e.event.type.contains("change"))
        && e.registry.key.to_lowercase().ends_with(r"classes\ms-settings\shell\open\command")
      launched(e): e is Process && e.event.type.contains("start")
        && e.process.name.to_lowercase() == "fodhelper.exe"
      bypass: sequence(planted, launched).by(host.name, user.name).within(1h)
    ensures:
      - exact(bypass)
      - carries(bypass, |a, o| a.registry.data.strings == o.planted.registry.data.strings)
```

[RFC 0040, section 4](../rfcs/0040-query-contracts.md#4-the-contract) has the whole rule with its Sentinel
and Elastic queries. The files of [fixtures/contracts/valid/](../fixtures/contracts/valid/) are contracts a reader
must accept, and those of [fixtures/contracts/invalid/](../fixtures/contracts/invalid/) name the code it must report.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-12-23 | Initial normative spec from accepted [RFC 0040](../rfcs/0040-query-contracts.md): the shape of `rule.contract`, values and formulas, the standard library, obligations, assertions, witnesses, context, summaries and assumptions, verdicts, libraries and hints. No released schema accepts `rule.contract` yet, so 1.0 may be amended in place until `rule::2.1` is registered. |
| 1.0 | 2026-12-24 | Amended: [Exclusions and the proof](#exclusions-and-the-proof). Obligations are proved with every tenant's exclusions applied, whoever wrote them and for every date to come; what an exclusion covers; `proved outside NAME`. |
