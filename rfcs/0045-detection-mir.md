# RFC 0045: The detection MIR

- **RFC:** 0045
- **Title:** The detection MIR: one small language that every detection query lowers to
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-23
- **Accepted:** 2026-12-23
- **Amended:** 2026-12-23: opentide's implementation is proved in full. Section 9 and [the spec's Verification section](../specs/mir.md#verification) say what is proved, against which definition, and what is trusted. Writing the theorems down corrected the position rule and the canonical form.
- **Spec:** [`specs/mir.md`](../specs/mir.md) 1.0 (new, `mir::1.0`), with [`schemas/mir.1.0.schema.json`](../schemas/mir.1.0.schema.json), `fixtures/mir/` and `scripts/mir_reference.py`. Where this RFC and the spec differ, the spec wins.
- **Issue:** [opentidehq/specifications#297](https://github.com/opentidehq/specifications/issues/297)
- **Related:** [RFC 0040](0040-query-contracts.md) (query contracts: it proves rules over this MIR), RFC 0044 (evasion lints, an open draft: [#293](https://github.com/opentidehq/specifications/pull/293)), [RFC 0023](0023-backtesting-and-alert-budgets.md) (the alert model)

## Summary

opentide reads fourteen query languages and can say whether a query is well formed. It cannot say what one means. This RFC defines the **MIR** (mid-level intermediate representation): one small language that every detection
query lowers to, in which each rule a query language leaves unsaid is a written value.

The MIR has four parts: **terms** (values computed from a row), three-valued **predicates**, 22 **plan** nodes (how
rows flow), and an **alert** level (when rows become alerts). What is not known is written down too: an **open value**
where a vendor does not say what its engine does, a **box** where nothing can be computed, and the origin of every
limit.

It is a spec of its own because several tools need it and only one of them proves anything. It adds no key to any rule
file, and no author ever writes it.

## Motivation

### Two queries that look alike are not

Take one idea, *a logon by someone other than `admin`*, on an event that has no user:

| Query | The event with no user |
|---|---|
| ES\|QL: `where user != "admin"` | dropped |
| SPL: `search user!=admin` | dropped |
| SPL: `search NOT user=admin` | kept |
| KQL: `where user != "admin"` | kept |

None of the four says so in its text. The same goes for letter case (`==` and `=~` in KQL, `=` in SPL), for which row
`dedup` keeps, for the time bin a burst falls across, and for the 1,000 rows ES|QL returns when a query names no limit.
A detection engineer who does not know the rule for the language ships a rule with a hole in it, and nothing reports an
error.

### Every tool would have to learn it again

The tools opentide wants next all start from the same question, *what does this query do to an event?*

- **Lints** (RFC 0044): which filter can an attacker step around, and does every alert have to pass it?
- **Contracts** (RFC 0040): does the query catch the behaviour the rule states, on every possible log?
- **Comparing**: did a rewrite, or a port from Splunk to Sentinel, change what the rule detects?
- **Explaining**: an agent that edits a rule needs to be told what the engine will do, not what the text looks like.

Without a shared representation, each of them carries its own reading of each language: the number of tools times the
number of languages, and as many chances to disagree. With one, a language is read once and its reading is tested once.

### Why now, and why apart from the proofs

RFC 0040 describes a MIR as an appendix to its proof method. That ties lints and comparison to a prover they do not
need, and puts the first useful step behind the last. Lowering alone is useful on its first day, it is where the
vendors' undocumented behaviour is found, and the prover cannot start before it is right.

## Detailed design

[`specs/mir.md`](../specs/mir.md) is the normative text. These are the decisions behind it.

### 1. The unsaid is written

A module holds nothing implicit. A test on a text MUST say how it treats letter case, and every test MUST say what it
gives when the field is missing. A group MUST say what a missing key does, and a sequence whether its time limit
includes the edge. The schema refuses a module that leaves one out, so a lowering cannot forget to ask.

### 2. Three values, not two

A test is true, false or unknown, and `settle` turns unknown into false. An earlier design of RFC 0040 settled each
test on its own. That is wrong as soon as a `not` stands outside it: in ES|QL `not (user == "admin")` drops the event
with no user, in SPL `NOT user=admin` keeps it, and the inner test is the same.

### 3. What is not known is part of the module

| | For | A reader must |
|---|---|---|
| **Open value** | what the vendor does not document, or what depends on the tenant (an index mapping) | hold for every candidate |
| **Box** | what nobody can compute from the query: a model, a script, a missing definition | allow every answer its signature allows |
| **Origin of a limit** | who set a number: the query, the rule, a default, or the engine | be able to tell an author what they can change |

A tool that reads a module can be wrong only where it ignores one of these, and never because the lowering guessed.

### 4. Nodes for detection, not for SQL

Detection languages order rows, keep state and look for absence. The MIR has nodes for what they do as they do it:
`sequence` with forbidden steps and EQL's one pending match per key, `session` and `scan` for `transaction` and
`streamstats`, `fill` for the empty bins of a timechart, `path` for process ancestry, and `keep` for every way an
engine cuts rows. The alert level covers schedules, late events, triggers, deduplication, suppression and caps, because
a rule that runs every hour over the last hour can miss what its query would find.

### 5. Three shared readings

**Provenance** (the events behind a row), **lineage** (where a column came from) and **position** (whether every alert
must pass a filter, or one branch, or none) are defined in the spec and computed from the module. RFC 0044's findings and
RFC 0040's counterexamples depend on all three, and two tools that define them apart would disagree.

### 6. A profile for each language

How a language lowers is written down as data: a **profile** with a row for each operator, function and option, its
source, and whether that is documented, measured or open. The spec lists the ten questions each profile answers.
Profiles ship with the lowering that uses them. The spec does not list them, so correcting one row does not revise it.

### 7. Files

| Path | Change |
|---|---|
| `specs/mir.md` | new, normative |
| `schemas/mir.1.0.schema.json` | new: the structure of a module, a trace and an environment |
| `fixtures/mir/valid/` | new: 133 modules, each with a log and the rows or alerts it gives |
| `fixtures/mir/invalid/` | new: 25 modules a reader must refuse, each with the reason |
| `scripts/mir_reference.py` | new: checks a module and runs it on a log. It is the spec made executable, not an engine |
| `scripts/test_mir_fixtures.py` | new: runs every fixture, whatever rows the engine picks among ties, and holds the schema and the text together |
| `rfcs/0040-query-contracts.md` | its own description of the MIR gives way to this spec |

No object, platform, vocabulary or validation code changes.

### 8. Building it

The first step in opentide is a crate that lowers queries and prints the module, with no prover:

1. the module's types, the check, the canonical form and the three readings, held to the fixtures;
2. an evaluator, held to the fixtures and to `mir_reference.py` on generated modules;
3. one language at a time: its profile, its lowering, and a census test that fails when an operator or function of its
   catalog has neither a profile row nor a box. KQL, SPL and ES|QL come first;
4. a way to print a query's module from the command line and MCP.

It is written in Rust and proved in full, as section 9 says. The formal definition of a module's meaning comes before
step 1, because the theorems of every step are stated in it.

RFC 0044's findings are the first use. Its own view of a query's conditions is then produced from the predicates of the
MIR, and running both over the public rules checks one against the other.

### 9. Formal verification

The crate does one thing, and everything stands on it: lints, unit tests, comparison and the proofs of RFC 0040 all
believe what a module says. A wrong canonical form calls two different rules the same. A wrong position reports a
filter as required when an alert can pass beside it. Neither shows in any output. So the whole crate is proved, and no
part of it is a judgement call. The normative text is [Verification](../specs/mir.md#verification); these are the
decisions behind it.

**One definition, in a crate of its own.** `opentide-semantics` holds the meaning of a module as Verus `spec`
functions, and no code that runs. RFC 0040 already gives it that place. Keeping it apart from the code means that a
change to the evaluator cannot also change what the evaluator is proved against. The names (`meaning`, `rows`,
`eval_term`, `eval_pred`, `admits`, `well_formed`) are fixed in the spec because other RFCs state their theorems with
them: the rule unit tests of RFC 0046, `reads` of RFC 0047, the lints of RFCs 0044 and 0048. `meaning` is what RFC 0040
called `alerts_of`.

**What is unknown is quantified over.** The environment is total, and a claim holds for every environment that is
allowed. That is decision 3 as a theorem: an evaluator that picks the first candidate of an open value does not verify.

**The readings are proved right, not only computed right.** That a function returns the position the spec defines says
little if the definition is wrong. So the spec asks for both: the function equals the definition, and the definition
means what it is used for. For position: if no row passes the filter, `main` has no rows. For lineage: columns outside
it can change without changing the value.

**The JSON reader is inside.** Most verified programs trust the parser at their edge. Here the text is the interface
between tools, so a reader that drops a key would undo the rest. JSON is small enough to prove.

**In full means no list of exceptions.** opentide's other verified crates may leave a file out for a stated reason. This
one may not, because the first exception is where the bug will be. The cost is that some functions of the spec come
later: a regex dialect or a time zone whose proved kernel does not exist is refused by name.

**Reals are the hard edge.** Verus does not reason about the results of floating-point arithmetic. The definition uses
its operations without saying what they give, the calls stay in one trusted module, and no theorem depends on them.

**What was tried.** A part of the MIR was written in Verus on opentide's pinned release: three-valued predicates,
`source`, `filter`, `union`, the six kinds of `join` and `group`, with `rows` and `position` over them. Proved, with no
`assume` or `external_body` (15 verified): M7's theorem that an empty position is strict; that combining what two tests
can give is exact, the core of M8; and the shape of M9, an answer only where every candidate agrees. Four planted
mistakes were refused: a union's branch or the input of a `group` without keys read as strict, unknown treated as false,
and an open value answered with its first candidate. For two more, a `left` and an `anti` join read as strict, Verus
found no proof in 80 seconds and gave no answer.

**What it found.** The theorem for position is false as the spec first had it. `stats count()` over no events is one row
with 0, so a filter under it does not stand before every row, and the spec said that it did. A box that may answer
with any table has the same hole. The spec also said that a filter is required *exactly* when its position is empty,
and a filter to the right of a `left` join can still be required by a later one. Stating the canonical form's theorem
found that RFC 8785 writes `1` and `1.0`, and 2^53 and 2^53 + 1, as one number, and that a plan named `at` was dropped.
No fixture had caught any of these.

**What writing the definition found.** The whole definition is written since, from the text of a module to its alerts,
and Verus accepts it: every plan node, aggregate and function, the alert level, the JSON grammar, the schema and the
canonical form. It proves that the definition is total, not that it is right. It had to answer what the text left open:
a number past 64 bits, white space around a number, the text of a duration, the sum of times, the number of a session
in a second partition, and an occurrence that is complete and ruled out. The spec now answers them, and the reference
script had four of them wrong.

**Not done yet:** `lineage`, `decides` and `reads`, which have a name and no definition, though other RFCs rest on them; most of the
theorems about the definition itself; and running it. Two of those theorems are proved: some environment is admitted for every
module, and what the JSON grammar reads always leaves a shorter text. The fixtures and the reference
script are what test it, once an evaluator is proved equal to it.

**Order.** The definition; then M1 to M8, which make the crate useful to lints; then the evaluator (M9); then one
language at a time (M10, then M11 with RFC 0040). Each step merges only when its theorems are proved.

## Evidence

**The text was tested by lowering real rules from it.** Two readers who could not see each other's work lowered each
rule by hand from the spec alone, and the two modules were run on the same logs, changed at random. A difference meant
the text was unclear or a reader had slipped. There were three passes, over 42 public rules in KQL, SPL, ES|QL, EQL,
Lucene, CQL, YARA-L, S1QL, Datadog, Exabeam, Falco and Sigma, and the text was corrected after each:

| Pass | Rules | Points the readers raised |
|---|---|---|
| 1 | 21 | 139 |
| 2 | 21, of which 8 again from pass 1 | 96 |
| 3 | 8, none seen before | 64 |

- In the last pass no rule needed a node that was not there. Its points were about spelling (how a source is named, where
  a time column goes) and are settled in the text.
- In the last pass the pairs gave the same alerts on every log, except where a reader had left a choice open that the
  vendor does not document, and on one log with two values in a column that holds one.
- The last pass still found faults that review had not: which row a deduplication keeps once a list is expanded, how a
  list on both sides of a test is compared, and a window that reaches past what a run reads.

**The nodes were checked against whole catalogs.** For RFC 0040, all 2,293 commands, functions and options in opentide's
catalogs were classified, 1,616 of them in SPL, KQL, ES|QL and EQL. Weighted by what 5,453 public rules use, 90.2% have an exact
meaning and 0.15% are closed boxes. Checking the functions those rules use against this spec's table
added those that had no home: the search over every field, bit tests, trigonometry, two list functions and reversed text.

What this does not show: nothing has been compared with a vendor's engine. The readers were agents, working from the
vendors' documentation. A profile row is only as good as its source, which is why each says what that is.

## Drawbacks

- **Proving all of it costs more than writing it**, and slows each change to the crate. The crate is small, and the spec
  changes rarely once languages lower to it.
- **It is one more language to maintain**, with a version, a schema and an evaluator. It replaces a reading of each
  query language in each tool.
- **Modules are long.** A three-line search is some fifty lines of JSON. People see a printed form or a sentence made
  from it.
- **Writing down every default takes research** for each language, and some answers need a tenant. An open value lets the
  rest go ahead.
- **Accepting it before it is built** risks a correction. New nodes, functions and options come as minor versions, which
  a reader refuses when it does not know them. A change of meaning needs `mir::2.0`.

## Alternatives

- **Keep it inside RFC 0040.** Lints and comparison would wait for a prover.
- **Prove only the hard parts**, as opentide does elsewhere, and test the rest. The reader, the writer and the check would
  be the untested middle: they look too simple to be wrong, and a mistake there changes every answer.
- **Generate the Rust from the definition.** Verus erases specifications, and a generator would itself be trusted.
- **Use an existing plan format.** [Substrait](https://substrait.io/) is the closest: a published format for relational
  plans. It and the plans of DataFusion, Polars, PRQL and Materialize describe SQL. None has word matching with a
  tokenizer, letter case per operator, vendors' regex dialects, several values in one field, sequences with absence, or
  alerts. Each could be extended, and what is left of the original would be the easy part. The shapes of the relational
  nodes are borrowed from them.
- **Lower everything to one query language**, KQL for example. Its hidden rules would become the rules for all.
- **Lower to Sigma.** Its rules describe conditions on one event, and correlations over counts and order. It has no
  computed columns, joins or subqueries.
- **Two-valued predicates**, with each test settled where it stands. Shorter, and wrong under `not` (decision 2).
- **Leave a default out and let the reader know it.** Every reader would then need every language's defaults, which is
  the problem this RFC removes.

## Unresolved questions

None blocks the spec. These are for the work that follows:

1. Which open values matter most. Counting them over the public rules says which to measure on a tenant first.
2. Fuzzy text matching (Lucene's `term~2`) and edit distance are boxes for now. No public rule in the study uses them.
3. YARA reads bytes and not events, and is outside the MIR.

## References

- [opentidehq/specifications#297](https://github.com/opentidehq/specifications/issues/297)
- RFC 0040's [references](0040-query-contracts.md#references): the vendors' documentation behind each language's rules
- [Substrait](https://substrait.io/); [MLIR](https://mlir.llvm.org/), for dialects that lower to a common core
- T. J. Green, G. Karvounarakis and V. Tannen, [Provenance semirings](https://www.cs.ucdavis.edu/~green/papers/pods07.pdf) (PODS 2007); P. Buneman, S. Khanna and W.-C. Tan, Why and Where (ICDT 2001)
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), the JSON canonicalization scheme
