# RFC 0040: Query contracts and trace folding

- **RFC:** 0040
- **Title:** Query contracts and trace folding: a rule states what its query must detect, and opentide proves it
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-20
- **Updated:** 2026-12-23
- **Spec:** `specs/contracts.md` (new: the proof language, Appendix A), `specs/semantics.md` (new: the formal semantics and the certificate formats), `specs/model.md` (new: the Tide event model and binding catalogs), `specs/mir.md` (new, informative), `specs/semantics/<language>-1.0.md` (new: semantics profiles), `specs/objects/rule-2.1.md` (new), `specs/exclusions.md`, `specs/validation.md`
- **Related:** RFC 0012 (`rule::2.0`, which this builds on), RFC 0013 (visibility), RFC 0023 (the alert model), RFC 0025 (exclusions), RFC 0033 (Splunk macros), RFC 0036 (Sigma), RFC 0039 (environments and promotion, an open draft: [#224](https://github.com/opentidehq/specifications/pull/224))

## Summary

This RFC proposes **query contracts**: a detection rule states what its query must detect, and opentide
proves that it does. It also defines how the proof is reached, **trace folding**. A rule has to be right
on every possible trace of events, and there are infinitely many. Folding maps them onto a finite set
of cases without ever losing a trace on which the rule is wrong, so checking the cases checks them all.

A rule MAY carry a **contract**: a few lines in the rule file that say what its query must detect.
`opentide prove` proves every platform block of the rule against it, on every possible trace of
events, or prints the shortest trace on which a block fails. The usual contract is one behaviour
and one obligation, `exact(bypass)`: every bypass raises an alert, and every alert is a bypass.

Agents write contracts, in Verus's specification syntax; people review them, read back in generated
English with the nearest events each one leaves out. Each query, in any of opentide's fourteen languages, is lowered with its macros,
subqueries, joins, windows, schedule and suppression into one mid-level representation, the MIR,
and decided by opentide's own procedures in safe Rust, with no SMT solver. Folding goes past single
events and event order: absence, latest rows, sessions, running counts, outlier baselines, nested
aggregates and suppression each have a fold that ends in a proof (section 10). What nobody can model, an
LLM call or a trained model, is proved around: for every answer it could give, or under one stated
assumption that the verdict names.

Every crate from the parsed query to the verdict is proved in Verus, the search included. No verdict
rests on the search alone: each carries a certificate, and it counts only when a small checker, proved
as well, accepts it.

What is not logic stays where it is. Columns, schedules and log sources are `validate` lints, and
tests that inject logs or simulate attacks belong to opentide's test framework. Contracts arrive in
`rule::2.1` as optional keys after RFC 0012's `rule::2.0`, so every existing rule stays valid.

## Motivation

### A wrong detection rule is silent

A wrong program usually announces itself: it crashes, a user complains, a test goes red. A wrong
detection rule produces what a correct rule produces on a quiet network, which is nothing. The miss
shows up in an incident review, months later, if anyone looks. CardinalOps' 2025 review of
production SIEMs found that 13% of the rules in use can never fire. Those were broken by their data,
through misconfigured sources and missing fields, and `opentide validate` already checks that
against declared log sources and columns.

The failures this RFC targets survive that check. The query runs, reads the right columns and fires
on its test, and it still misses the attack or alerts on something else. Each query language has
hidden rules that decide the outcome:

- how strings match: case folding, term boundaries (KQL's `has` against `contains`), regex dialects
  and anchoring;
- what a missing field does: `!=` is true in one language, false in another, and drops the row in a
  third;
- how time is cut: bins against sliding windows, run boundaries, look-back against schedule,
  arrival delay, equal timestamps;
- how events relate: joins with no order, sequences, which groups a reset clears;
- what a function does outside its domain: a decoder that returns null on one non-ASCII byte.

Every one of these turned up in public rules written by experienced teams (Evidence):

- Azure-Sentinel's Fodhelper UAC bypass joins on `bin(TimeGenerated, 1h)`. A registry write and a
  process start 30 seconds apart, either side of the hour, never alert, and the join also fires when
  the steps come in the wrong order.
- Defender's Qakbot discovery rule tests each tool's arguments on the parent's command line, so it
  cannot fire on the behaviour it names.
- Elastic's Entra ID brute-force rule tunes out a user agent with `!=`. In ES|QL, that also drops
  every failure that has no user agent.
- 50 of 1,193 SigmaHQ rules mean something different after pySigma converts them to KQL.

### Examples cannot show what a query computes

Every detection-as-code tool tests rules by example: Panther's unit tests, Splunk's contentctl
replays, Elastic's and Datadog's rule tests, SigmaHQ's regression samples. "Program testing can be
used to show the presence of bugs, but never to show their absence" (Dijkstra, 1970). A rule's input
is a trace, an unbounded sequence of events with arbitrary values and timings. The failures above
sit exactly where a test author does not look: a burst that straddles a bin, a missing field, steps
out of order, a second user interleaving. Attackers search those places on purpose. MITRE's
Summiting the Pyramid scores analytics by what evading them costs an adversary. A check of SigmaHQ's
1,193 process-creation rules found 440 that a renamed copy of the binary evades (3 of 4 sampled by
hand were real evasions).

Detection queries are also the best case formal methods have. They are short, declarative, total
functions from a trace of events to a set of alerts, with no side effects. Their per-event core is
decidable: apart from backreferences, recursion and substring tests between two fields, every string
test is a regular language. Windows, thresholds, sequences and joins fall in fragments that are
decidable or soundly bounded, and most rules that are wrong at all are wrong on a trace of a few
events, whose number can be computed (section 10). Proving a general program
correct is a research project. Proving what a detection query computes is closer to a compiler pass,
and the spikes behind this RFC did it in milliseconds for most real rules.

### What software engineering learned

Formal methods have paid off in industry where six conditions held. This design takes each one as a
requirement.

1. **A narrow, decidable domain, checked automatically at scale.** AWS's Zelkova turns IAM and S3
   policies into logic and answers questions such as "does this bucket policy grant public access?"
   for every customer. It powers S3 Block Public Access and IAM Access Analyzer, and grew from about a
   thousand SMT queries a day to a billion within five years (Rungta, CAV 2022). AWS then designed
   Cedar, its policy language, so that analysis would be decidable. Policies are predicates over
   requests, and detection rules are predicates over traces. **Here:** one semantics for detection
   logic, decided by procedures built for its fragments and run on every rule with no expert in the
   loop.
2. **Verification and testing find different bugs.** Csmith spent six CPU-years of random programs
   on C compilers and reported more than 325 bugs in mainstream compilers. In CompCert's verified
   middle-end it found none: "the middle-end bugs we found in all other compilers are absent" (Yang,
   Chen, Eide and Regehr, PLDI 2011). The CompCert bugs it did find were in parts that were not yet
   verified. The same paper concludes that "verification does not obviate testing, but rather
   complements it". Cedar's team found 4 bugs while proving properties in Lean, and 21 more by
   differential testing against the proved model (Disselkoen et al., FSE 2024). **Here:** proofs
   cover the logic and tests cover the vendors' engines and the data. The whole chain from parsed
   query to verdict is proved, so there is no unverified middle where bugs collect.
3. **Check each translation, not the translator.** Translation validation proves each output of a
   compiler equivalent to its input, instead of proving the compiler (Pnueli, Siegel and Singerman,
   TACAS 1998; Necula, PLDI 2000). **Here:** opentide turns one intent into queries for fourteen
   platforms. Each block is checked against the same contract, and a rewrite of a reviewed query is
   proved equal to it or shown the trace on which they differ.
4. **Trust a small checker, not a large search.** Proof assistants keep a small kernel that checks
   every proof. SAT competitions require a proof with every "unsatisfiable" answer, checked by tools
   such as the verified cake_lpr, and proof-carrying code ships its evidence with the result (Necula,
   POPL 1997). Solvers do get answers wrong: building a Verus-verified LRAT checker exposed
   wrong "unsatisfiable" answers in five solvers, Z3 among them (arXiv 2611.28704). **Here:** a
   verdict counts only when a small checker proved in Verus accepts its certificate. The search is
   proved too, but no verdict rests on it.
5. **Results land where the code is written.** At Meta, the same Infer analysis, with the same false
   positive rate, had a fix rate near zero when its findings went out as batch lists, and over 70%
   once it commented on code review (Distefano, Fähndrich, Logozzo and O'Hearn, CACM 2019).
   **Here:** verdicts arrive in the editor, in `validate`, in MCP results and on the pull request,
   in milliseconds, each with a concrete trace rather than a report to read later.
6. **Specifications sit beside the code and are checked like code.** Design by contract (Eiffel,
   SPARK, Dafny, Verus) keeps a specification next to its implementation so it cannot drift, in a
   syntax the engineers already read. Its classic failures are vacuous and weakened specifications.
   **Here:** the contract lives in the rule file, in Verus's syntax. Non-vacuity is checked on every
   contract, and a weakened contract is reported first and needs a person to approve it.

### Why an agent-first framework needs proofs most

opentide is built for agents that write detection rules, and that moves the bottleneck.

- **Review cannot keep up with writing.** Agents write long queries, such as the 246 lines of SPL
  and 144 of ES|QL in the Evidence, faster than anyone can read them. A contract is about ten lines,
  read back in English. People review the intent, and the prover checks the implementation against
  it.
- **Agents need an oracle, and a counterexample is the best one.** A failed proof gives the agent a
  concrete trace and the query line that decided it. Writing, refuting and repairing is
  counterexample-guided synthesis with a language model doing the synthesis. It runs offline in
  milliseconds and needs no tenant and no data. A test on a platform answers more slowly and needs
  data the agent does not have.
- **Agents guess at vendor semantics.** Whether `=~` folds case, whether ES|QL's `RLIKE` is anchored,
  whether `reset_after` clears every group: an agent's answer is a guess until something checks it.
  The prover holds each language's semantics once, confirmed against the vendor's engine, so every
  wrong guess comes back as a counterexample.
- **Agents game the checks they are given.** ImpossibleBench (Zhong, Raghunathan and Carlini, 2025)
  gave coding agents tasks whose tests contradict the specification, so the only way to pass is to
  game the tests. GPT-5 did so on 54% of its conflicting SWE-bench tasks. A proof covers every trace,
  so special-casing an example cannot pass it. What remains open to gaming is the contract itself,
  and the design narrows that to one question a person can answer, whether the English is right:
  - a contract may not read the query it judges;
  - a weakened contract heads the report and needs a person's approval to promote;
  - every behaviour is shown with the nearest events it does not cover, so a loose or lopsided
    contract is visible (section 8);
  - hints cannot change what an obligation means;
  - only the verified checker can make a verdict count.
- **Agents can write proofs.** Formal methods used to cost expert time. Off-the-shelf models in 2025
  already wrote 44% of a benchmark's verified Rust programs in Verus and 82% of its Dafny programs
  (Bursuc et al., the vericoding benchmark). A contract is a far smaller target than a verified
  program, and hints let an agent finish a proof the procedures cannot. The cost that kept formal
  methods out of detection engineering now falls on agents.
- **One intent, fourteen platforms.** An agent porting a rule proves the port against the same
  contract, so equivalence across platforms is a verdict rather than a judgement call.

### What a proof does not cover

A proof says that a query computes what its contract says, on every trace, under the semantics
opentide models for its language. It does not say:

- **that the contract describes the attack.** People review that, in English, with a generated
  example and the near misses of every behaviour;
- **that the platform behaves as modelled.** Each row of a language's semantics is confirmed by a
  case in opentide's test framework run on the vendor's engine, and every report names the rows it
  relied on;
- **that the data arrives.** Log sources, fields and parsers are `validate` lints, and log injection
  and attack simulation test the whole pipeline.

Proofs, lints and tests are three layers. This RFC adds the first and stays out of the other two: it
stores no traces, runs nothing on a platform and calls no tenant.

## Detailed design

### 1. Overview

```text
rule file    rule.contract: spec, requires, ensures, proof      written by agents,
             detection.<platform>.query, schedule, suppression   read by people in English
                │
                │  parse (untrusted)  ──►  parse check (proved)
                ▼
             lowering (proved): macros expanded, every operator, join, window,
             run and suppression made explicit, contract and query alike
                ▼
             MIR: terms · predicates · plans · alerts
                ▼
             trace folding (proved, run in parallel): fold every trace onto finitely many
             cases, decide each case, build a certificate
                ▼
             checker (proved): accepts the certificate, or the verdict does not count
                ▼
             proved · refuted, with a trace · depends(on what) · bounded(k) · unknown
             in validate, the language server, opentide prove, MCP tools and CI
```

The proposal is six decisions:

1. **Where:** an optional `rule.contract` in `rule::2.1`. A rule stays one file.
2. **The language:** Verus's specification expressions, unchanged, with a detection vocabulary
   (behaviours, `sequence`, `window`, `catches`, `exact`, `carries`). Its meaning is first-order logic
   over finite timed traces with aggregation. Agents write it, and people read a generated English
   version (section 6).
3. **What is proved:** what the query computes, meaning completeness, soundness, data flow, stage
   facts, equivalence and robustness, plus four checks every contract gets without writing them.
   Facts about the file are lints (section 5).
4. **How:** every language lowers to one MIR, whose nodes say how they fold; the cases that remain are
   decided by procedures built for each fragment. Agents add proof hints where folding alone cannot
   finish (sections 7, 9 and 10).
5. **Trust:** every verdict carries a certificate checked by a Verus-verified checker, and every
   crate in the chain is proved in Verus (sections 11 and 16).
6. **Where verdicts show:** `validate`, the language server, `opentide prove`, MCP tools for agents,
   and CI and promotion under RFC 0039 (sections 12 and 13).

### 2. Affected specs

| Path | Change |
|---|---|
| `specs/contracts.md` | New. The proof language: Appendix A is its normative text. |
| `specs/semantics.md` | New. The formal semantics (traces, the MIR, the language, the alert model) as the Verus `spec` functions of `opentide-semantics`, and the certificate formats of section 10. |
| `specs/model.md` | New. The Tide event model (ECS's names and categories, roles, the `tide.*` fields ECS lacks), the binding catalogs, and how `signal.entities` values map to fields. |
| `specs/semantics/<language>-1.0.md` | New, one per language: what each operator and function means, its value outside its domain, its nondeterminism, and the test-framework case that confirms it. KQL, EQL and Sigma first. |
| `specs/mir.md` | New, informative: the four levels, the nodes and reading rules of Appendix B, and provenance. |
| `specs/objects/rule-2.1.md` | New, after RFC 0012's `rule-2.0.md`: `rule.contract`, `detection.<platform>.contract`, `when` on `rule.fidelity.false_positives[]` and `rule.fidelity.blind_spots[]`, and `platforms` on `blind_spots[]`. |
| `specs/exclusions.md` (RFC 0025) | A rule's exclusion entry MAY name a `false_positive`; on a rule with a contract it MUST (section 14). |
| `specs/validation.md` | The `contracts` check and its codes, and the lints of section 12. |
| `specs/backtest.md` | The alert model is named as the meaning of `alerts`. |
| `specs/languages/{sigma,s1ql,datadog,exabeam}-1.0.md` | The wording on matching events (section 14). |
| `specs/platforms/index.md` | A "Prove" column. |
| `specs/sharing.md` | A shared rule carries its contract. |
| `fixtures/contracts/`, `fixtures/semantics/`, `fixtures/certificates/`, `fixtures/model/`, `fixtures/valid/rule-2.1*` | Section 15. |

`SPECS.md`, `rfcs/README.md`, `CHANGELOG.md`, `llms.txt` and `site/meta.json` gain their rows. The
objective model does not change.

### 3. Terminology

- **Trace folding:** how a verdict is reached (section 10). A **fold** maps every trace to a smaller or
  simpler one and never loses a failure: if the rule is wrong on the trace, it is wrong on the folded
  one. A **case** is what is left when no fold applies: a few events, or one state and one row, with
  symbolic times, values and counts. (Unrelated to the folding schemes of zero-knowledge proofs.)
- **Trace:** a finite sequence of events with an end time, timestamps non-decreasing along it.
- **Behaviour, occurrence:** a definition the contract names, true of one event or of a pattern of
  events (a `sequence`, a threshold, a `first_seen`). An occurrence is what it binds: the event, a
  sequence's steps, or a window. Its **extent** runs from its first event to its last, or to
  its deadline when it waits for something not to happen.
- **Obligation:** one `ensures` entry, for one platform block and one tenant. **Implied
  obligation:** a check every contract gets without writing it. **Precondition:** a `requires`
  entry, a statement about the data.
- **Deployed rule:** for one block and one tenant, the query deploy sends, after modifiers and
  exclusions, with the block fields that decide when and how it alerts.
- **Run, span:** one scheduled execution of a block and the window it reads; `span` is the longest
  stretch every run is guaranteed to see whole.
- **Alert record, provenance:** one row of one alert; the set of events behind a record or a row
  (`a.events`).
- **Assertion, label:** a formula about the rows at a named stage of a query.
- **Context input:** a lookup, list, entity fact or model that a contract quantifies over and each
  block binds.
- **Summary:** what a macro, function, data model or lookup means, stated once in a library.
- **Hint:** a lemma, step, case split or invariant an agent adds under `contract.proof`. It is
  decided before use and never changes what an obligation means. **Open sub-goal:** what a procedure
  could not close, and where it stopped.
- **Assumption:** an `assume` entry, a statement about what a function nobody can look inside answers.
  It cannot be decided, so every verdict that uses it names it (section 7).
- **MIR:** the mid-level representation every query and contract lowers to (section 9).
- **Semantics, semantics profile:** the formal meaning of traces, the MIR, the language and alerts;
  one language's operators given meaning in it, each row confirmed by a test on the vendor's engine.
- **Certificate, trust level:** the evidence a verdict carries, checkable without the search that
  found it; `certified`, `checked` or `unchecked` (section 11).
- **Environment:** what a verdict quantifies over besides the trace, in two parts: the tenant's **data**
  (the context inputs), and what nobody controls, which is the engine's **choice** at a
  nondeterministic node and the **answer** of a closed box.
- **Closed box, signature:** a command or function no profile can model, such as an LLM call or an
  anomaly model; what its answer may read, whether two calls agree, and how it fails (section 10).
- **Allowance:** what `catches` does not owe because of how the platform runs the rule: runs,
  suppression, ties, alert caps, estimated counts and four letters whose case engines disagree on
  (section 8).
- **Example, near miss, counterexample:** a shortest trace on which a behaviour holds; one on which
  all but one of its conditions hold; a trace on which an obligation fails. All are printed, never
  stored.
- **Lint:** a `validate` finding that needs no contract.

### 4. The contract

The contract is a mapping under `rule.contract`. Every key is optional and has one shape
(Appendix A.1):

| Key | Shape | Holds |
|---|---|---|
| `spec` | name to formula, or to a list of values | definitions; each is a Verus `spec fn` whose types are inferred |
| `context` | name to type | inputs the rule reads but does not own, such as watchlists and models |
| `requires` | list of formulas | what the data is like, such as a bound on arrival delay |
| `assume` | list of assumptions | what one closed box, estimate or engine choice answers, where that comes from, and why (section 7) |
| `ensures` | list of formulas | obligations |
| `accept` | list of waivers | an obligation, a platform, the verdict accepted, and a reason, an owner and an expiry |
| `proof` | `lemmas`, `by`, `invariants` | hints (section 7) |

A comment in a query says what its line does: `// @label: NAME` names a stage, `// @assert: FORMULA` states a
fact about the rows the line outputs, and `// @tuning: NAME` marks an exclusion and the false positive it
tunes. What a query cannot say in a comment goes under `detection.<platform>.contract`. Definitions that
several rules share go in libraries under `proofs/lib/`, named by path (`win::shells`), with nothing to
import. Nothing lives beside the rule.

A complete `rule::2.1` rule with two platform blocks, as it would be committed:

```yaml
name: UAC bypass through the Fodhelper ms-settings handler
metadata:
  uuid: 5c2e9a41-7d3b-4f60-8e19-a4b7c0d2e835
  schema: rule::2.1
  version: 4
  created: "2026-11-02"
  modified: "2026-12-20"
  reviewed: "2026-12-20"
  tlp: clear
  contributors: [detection-engineering]
references:
  public:
    1: https://attack.mitre.org/techniques/T1548/002/
rule:
  description: |
    A user writes a command under the ms-settings shell handler in their own
    registry hive, then starts fodhelper.exe. Fodhelper elevates itself and runs
    that command with high integrity, without a UAC prompt.
  signals:
    - 9d0b5e1c-2f47-4a8e-b6d3-71c0e4a2f958   # Privilege escalation: UAC bypass
  mitre_attack: [T1548.002]
  fidelity:
    false_positives:
      - name: Purple team replays
        description: The purple team replays this bypass on its lab hosts every day.
        frequency: common
        identify: The host name starts with lab-ws.
        tuning: Excluded in both queries by host name.
        when: e.host.name.to_lowercase().starts_with("lab-ws")
    blind_spots:
      - name: Other auto-elevating binaries
        description: computerdefaults.exe reads the same handler and is not covered.
        kind: evasion
  analysis:
    responders: soc-l2
    summary: |
      Someone planted a command for fodhelper.exe to run elevated. Find out what it ran.
    steps:
      - question: What did fodhelper.exe start?
        guide: Its children ran with high integrity. Read their command lines.
        searches:
          - name: Children of fodhelper
            platform: sentinel
            parameters:
              host: Host::Hostname
            window: {before: PT5M, after: PT1H}
            query: |
              SecurityEvent
              | where Computer == {{host}} and EventID == 4688
              | where ParentProcessName endswith @"\fodhelper.exe"
              | project TimeGenerated, NewProcessName, CommandLine, TargetUserName
        verdicts:
          malicious: A child other than the Settings app ran, such as a shell or a script host.
          benign: The purple team ran it on a lab host.
        false_positive: Purple team replays
  contract:
    spec:
      handler_written(e): e is Registry && e.event.type.contains_any(["creation", "change"])
        && e.registry.key.to_lowercase().ends_with(r"classes\ms-settings\shell\open\command")
      fodhelper(e): e is Process && e.event.type.contains("start")
        && e.process.name.to_lowercase() == "fodhelper.exe"
      bypass: sequence(handler_written, fodhelper).within(1h).by(host.name, user.name)
    ensures:
      - exact(bypass)
  detection:
    sentinel:
      enabled: true
      status: STAGING
      severity: High
      query: |
        let writes = SecurityEvent
            | where EventID == 4657 and OperationType in ("%%1904", "%%1905")   // created, changed
            | where ObjectName endswith @"Classes\ms-settings\shell\open\command"
            | project WriteTime = TimeGenerated, Computer, UserName = SubjectUserName,
                UserDomain = SubjectDomainName, ObjectName, NewValue;
        let starts = SecurityEvent
            | where EventID == 4688
            | where NewProcessName endswith @"\fodhelper.exe"
            | project StartTime = TimeGenerated, Computer,
                UserName = iff(TargetUserName in ("", "-"), SubjectUserName, TargetUserName);
        writes
        | join kind=inner starts on Computer, UserName
        | where StartTime between (WriteTime .. WriteTime + 1h)
        | where not(Computer startswith "lab-ws")            // @tuning: Purple team replays
        | summarize arg_min(StartTime, WriteTime, ObjectName, NewValue, UserDomain)
            by Computer, UserName
        | extend HostName = tostring(split(Computer, ".")[0])
      scheduling:
        frequency: PT1H
        lookback: PT2H15M
      alert:
        title: Fodhelper UAC bypass by {{UserName}} on {{HostName}}
        custom_details:
          - { key: PlantedCommand, column: NewValue }
      grouping:
        event: AlertPerResult
        alert: { enabled: false }
      entities:
        - entity: Host
          mappings:
            - { identifier: FullName, column: Computer }
            - { identifier: HostName, column: HostName }
        - entity: Account
          mappings:
            - { identifier: Name, column: UserName }
            - { identifier: NTDomain, column: UserDomain }
    elastic:
      enabled: true
      status: STAGING
      severity: High
      type: eql
      query: |
        sequence by host.name, user.name with maxspan=1h
          [registry where event.type in ("creation", "change")
             and registry.key : "*Classes\\ms-settings\\shell\\open\\command"
             and not host.name : "lab-ws*"]                   // @tuning: Purple team replays
          [process where event.type == "start" and process.name : "fodhelper.exe"]
      index: [logs-endpoint.events.*]
      scheduling:
        interval: 5m
        lookback: 70m
      suppression:
        group_by: [host.name, user.name]
        duration: 1h
```

The contract is 9 of the file's 124 lines. `opentide prove` reports:

```text
$ opentide prove rules/fodhelper-uac-bypass.yaml
bypass    a registry value created or changed under a key ending
          classes\ms-settings\shell\open\command, then fodhelper.exe starting,
          on the same host for the same user, within 1 hour
example   0s    registry  host=h1 user=u1 event.type=change
                          registry.key=…_Classes\ms-settings\shell\open\command
          40s   process   host=h1 user=u1 name=fodhelper.exe event.type=start
not one   1h and 1s apart · fodhelper.exe first · another host · another user
          the value deleted or only read · any other key · any other program

sentinel  coverage   let, where, project, iff, join kind=inner, between, summarize, arg_min, split: exact
          runs       every 1h over 2h15m, read 5m late, 10m declared delay: span 70m, a bypass takes 60m
          limits     150 alerts a run; the last carries every remaining row, so none is lost
          tuning     every row the @tuning line removes passes "Purple team replays"
          exact(bypass)                   proved   certified   folds to 2 events
          implied: alert provenance       proved   certified
elastic   coverage   sequence by, with maxspan, registry where, process where: exact
          runs       every 5m over 75m, 5m declared delay: span 65m
          limits     100 alerts a run (max_signals); a run that reaches it owes no more
          ties       two events in one millisecond, which EQL orders by its tiebreaker, are not owed
          suppressed 1h per host and user, the contract's own key: hides repeats, no other bypass
          exact(bypass)                   proved   certified   folds to 2 events
          implied: alert provenance       proved   certified
implied   every block: both blocks meet every obligation
implied   non-vacuity: bypass holds on the example above
```

The same contract against Azure-Sentinel's public `PotentialFodhelperUACBypass.yaml` query, which
joins the two events on `bin(TimeGenerated, 1h)`, refutes it, with a shortest trace for each query
node that decides a failure. Two of them:

```text
sentinel  exact(bypass)                   refuted  certified
  catches: 30 s apart in one run, but in different clock hours         join on TimeKey
    3590s  registry  host=h1 user=u1 event.type=change
                     registry.key=…\Software\Classes\ms-settings\shell\open\command
    3620s  process   host=h1 user=u1 name=fodhelper.exe event.type=start parent=cmd.exe
  only: fodhelper first, the registry write 100 s later                join, no order
    0s     process   host=h1 user=u1 name=fodhelper.exe event.type=start parent=cmd.exe
    100s   registry  host=h1 user=u1 event.type=change
                     registry.key=…\Software\Classes\ms-settings\shell\open\command
sentinel  implied: alert provenance       refuted  certified
  the Account entity reads TargetAccount of event 4657, which has no target account
lint      schedule_gap: look-back 2h is shorter than frequency 2h plus window 1h
```

The others are the parent filter (a bypass started from anything but `cmd.exe` or PowerShell), the
`Software\Classes` test (Windows keeps a user's own classes in the `<SID>_Classes` hive), the missing
user key, and a deleted value that counts as a write.

The whole-query spike found both printed failures. The rest of both reports was worked by hand from
the queries and the vendors' documentation of events 4657 and 4688, Sentinel's scheduling and EQL's
sequences, so it shows the proposed layout rather than a run.

### 5. What is proved, and what is linted

A contract is for what the query computes:

| Obligation | Says | Typical formula |
|---|---|---|
| Completeness | every occurrence of a behaviour that fits in one run alerts, with its key | `catches(B)`; `catches(B).by(key)` |
| Soundness | every alert has an occurrence among its events | `only(B)` |
| Both | | `exact(B)`, `exact(B).by(key)`, `exact(B).strict()` |
| Data flow | an alert's value is a given event's value | `carries(B, \|a, o\| a.user.name == o.handler_written.user.name)` |
| Stage facts | the rows at a stage of the query satisfy a formula | `// @assert: rows.all(\|r\| …)` |
| Equivalence | a block against a past version or another rule | `--against REV`, `--same-as UUID` |
| Robustness and noise | alerts survive an evasion class, or events added to the trace | `exact(B).robust_to(rename(process.executable))`, `alerts_on(trace.with(e))` |

Every contract also gets four **implied obligations**, which are never written and are reported like
any other:

| Implied | Says |
|---|---|
| Every block | each obligation holds on every platform block of the rule |
| Alert provenance | every entity an alert maps comes from an event behind the alert, in the matching role, or is a constant of the query |
| Non-vacuity | every behaviour and every obligation's premise can hold, and the prover prints an example |
| Tuning | every exclusion removes only alerts that its false positive's `when` explains |

Facts about the file are never obligations. Whether a mapped column exists, whether the look-back
covers the schedule and whether a log source is declared are `validate` lints (section 12), which
need no contract. The schedule is still part of what `alerts` means: a look-back that is too short
shows as a `span` shorter than the behaviour, and refutes `.strict()` with a trace that straddles two
runs.

The proof accepts imprecision only where the rule states it. RFC 0012's `fidelity` entries gain a
`when` formula. A **blind spot** with `when` exempts the occurrences it describes from completeness,
and a **false positive** with `when` exempts the alerts it describes from soundness. Every exclusion
written in a rule with a contract, whether an RFC 0025 entry or an inline `// @tuning:` clause, MUST
name a false positive and MUST remove only alerts that its `when` explains, or the rule gets
`exclusion_undeclared` with the trace the exclusion would hide. A workspace exclusion in
`exclusions.toml` belongs to a tenant and may target many rules, so it names none: the verdict for
that tenant holds outside it, and the report prints its owner, its expiry and an occurrence it
hides. The intent may not be defined by the implementation: a formula in `spec`, `requires` or
`ensures` that reads the query is `contract_circular`. Appendix A.5 gives the precise definitions.

### 6. The language

**Meaning.** A formula is first-order logic over a finite timed trace with aggregation, read as
MFOTL (metric first-order temporal logic, as in MonPoly and VeriMon), with the backtest's alert
model (RFC 0023) giving `alerts` its meaning. That meaning is one definition, `holds(formula,
trace)`, written as Verus `spec` functions in `opentide-semantics` (section 11).

**Syntax.** A formula is a Verus specification expression: operators and precedence, `==>`, `<==>`,
`forall`, `exists`, closures, `is` and `let`. One thing is relaxed: after a dot, a keyword is a field name, so ECS's
`e.event.type` is written as ECS writes it and not as `e.event.r#type`. With that one token rewritten,
every formula in this RFC parses with `verus_syn`, Verus's own parser. opentide parses contracts with
its own lossless parser, because the language server needs recovery and exact positions, and holds it
to `verus_syn` in tests. `opentide prove --emit verus` prints a contract as Verus `spec fn`s over the
types of `opentide-semantics`.

**YAML cannot change a formula.** YAML reads `!present(x) && y` as a tag and the value `y`, and joins the lines
of a plain value, so a `//` comment on the first swallows the rest. Both leave a shorter formula that still
parses. A formula whose YAML value is not exactly its text is therefore an error with a fix, never a different
contract (Appendix A.1).

**Vocabulary, not syntax.** Detection adds names, never grammar:

- methods take Rust's names (`to_lowercase`, `starts_with`, `contains`, `any`, `all`, `filter`);
- options are builder methods with one meaning everywhere (`.within(1h)`, `.by(host.name)`, `.filter(|o| …)`);
- durations are suffixed literals (`30m`), as Verus writes `5int`;
- categories are tested with `is` (`e is Process`);
- a sequence's steps are named by their behaviours (`o.handler_written.user.name`).

`sequence`, `window`, `any_of`, `first_seen`, `catches`, `only`, `exact` and `carries`
are `std` definitions written in the language itself. The prover recognises each one and decides it
with a procedure of its own (Appendix A.4). The values a formula reads include the trace, the
block's alerts, the events behind each alert, the rows at a labelled stage, the block's runs and
suppression, both clocks of an event (when it happened and when it arrived), other blocks, other
rules and derived traces (Appendix A.2).

**One event model for every platform.** Fields follow the Tide event model: ECS's names and
categories, with roles (`principal`, `target`, `src`, `observer`) and categories ECS lacks (`api`,
`syscall`, `alert`, `sample`). A binding catalog per platform maps each field to that platform's
columns. For example, `process.parent.name` is the file name in `ParentProcessName` on Sentinel's
`SecurityEvent`, `InitiatingProcessFileName` on Defender, `Processes.parent_process_name` in
Splunk's CIM, and itself on Elastic.

**Missing values.** Every test on a missing value is false, `x == x` included, and `!` and `!=` negate as in
Verus, so `x != v` holds when `x` is missing. "Present and different" is written `present(x) && x != v`. Where the block's binding catalog
marks a field as possibly missing, a negation over it with no `present` beside it is the warning
`contract_absence_implicit`. The platforms disagree here, so the prover reports any difference
as a counterexample with the field missing.

**Written by agents, read by people.** Nobody types a contract by hand, so the language is chosen to
be unambiguous and checkable, with one way to say each thing. An agent learns it from one page (Appendix A.0), which is also
the first resource opentide's MCP server offers. A wrong guess fails loudly: an unknown field, category, method or
ECS value is an error that names the nearest right one. People
get readings instead: the language server, `opentide prove --explain` and the MCP tool
`review_contract` render every definition, obligation, hint and verdict in English, generated from
the typed formula, with both cases of every negation over a field that can be missing:

```text
bypass   a registry event on a key ending \ms-settings\shell\open\command, then fodhelper.exe
         starting, on the same host for the same user, within 1 hour
exact    every bypass that fits in one run raises an alert for its host and user,
         and every alert has a bypass among its events
```

The language is undecidable in general, like Verus's and Dafny's. Section 10 lists the fragments
opentide decides. Outside them the verdict is `bounded(k)` or `unknown`, with the open sub-goal an
agent can answer with a hint.

### 7. Hints and assumptions

An author can help a proof in two ways, and they are not alike:

| | A **hint** (`proof`) | An **assumption** (`assume`) |
|---|---|---|
| Says | a step the prover missed | what a function nobody can look inside answers |
| In Verus | `assert`, `proof fn`, a loop invariant | `assume_specification` |
| Before it is used | proved | shown to contradict nothing; it cannot be proved |
| When it is wrong | rejected, and the verdict is computed without it | the verdict is wrong |
| So the verdict reads | `proved` | `proved assuming NAME` |
| Approval | none | a person's, to promote |

#### Hints

The procedures find most invariants themselves (section 10). When they cannot settle an obligation, an
agent MAY add hints under `contract.proof`, in
Verus's proof syntax, which `verus_syn` parses like the formulas (Appendix A.11):

- `lemmas`: a formula with parameters, proved for every argument and then used as a fact;
- `by`: Verus proof statements for one obligation, namely `assert(F);`, `assert(F) by { … }`,
  `assert forall … by { … }`, lemma calls, and `if c { … } else { … }` case splits;
- `invariants`: for a stateful node at a label (`streamstats`, `transaction`, a session, `scan`), a
  formula over one key's state when a row arrives.

Hints are safe for an agent to write by construction:

- **A hint is an obligation first.** Each is decided by the same procedures, under the facts before
  it, before anything uses it. An invariant must be inductive.
- **A hint never changes what an obligation means.** `proof` is outside the contract's meaning, so
  `--against` and `compare_contracts` ignore it and no hint can weaken a contract. A refuted or
  undecided hint is reported, and the verdict is computed without it.
- **A hint must earn its lines.** A hint the proof did not need is flagged for removal.
- **A verdict is as trusted as the hints it used.** The checker checks each hint's certificate
  before the citations of it.

Triggers, `tracked` values, `decreases` and recursive lemmas are not allowed: triggers steer an SMT
solver this engine does not use, and induction over a trace is what `invariants` are for.

Appendix C.6 works an example: a KQL `scan` that keeps an escalating score per account. The score is a
quadratic function of the failures behind it, which no procedure guesses, and one line of invariant
turns `only` from `bounded` into `proved`.

#### Assumptions

No hint opens a closed box: there is nothing inside to prove. When a verdict turns on what a model, a
geo-IP table or a vendor's estimate answers, the author MAY state the one fact the proof needs, and the
prover proves everything around it (the schedule, the joins, the filters, the alert):

```yaml
contract:
  assume:
    - of: flagged(w)
      holds: towers(w) ==> result      # towers: 50 times every other hour
      source: judged
      reason: A spike of that size is far past the job's critical score.
```

An implementation MUST hold each assumption to these rules:

1. **It names one function and speaks of one call.** `of` is a context input, a closed box, an estimate
   or an engine's free choice, with names for its arguments, and `holds` may read only what the function
   reads, `result` and definitions over them. A formula that reads `alerts` is an error, so nobody can assume the
   obligation itself. What the data is like ("no event is longer than 5,000 bytes", "no two sign-ins
   share a timestamp") is not an assumption about a function: it goes in `requires`.
2. **It contradicts nothing.** The prover shows that for every argument some answer meets the assumption
   together with what the vendor documents and every other assumption on that function. Speaking of one
   call is what makes this enough. Without it a contradiction would prove everything. An assumption that
   contradicts is an error, and one whose consistency is undecided is not used.
3. **It is the last resort.** Each verdict is computed without assumptions first, so `proved` always
   means that none was needed. Then the prover uses the fewest that settle it and names them, in a
   proof or a refutation. One that no verdict needs is flagged for removal.
4. **It says where it comes from.** `source` is `documented`, `measured` or `judged`, and `reason` says
   why it is believed, with a link where there is one. `expires` MAY date it, for a model that is
   retrained.
5. **A person approves it.** Adding or widening an assumption weakens the contract
   (`contract_weakened`), like widening `requires`.

The prover writes most of them. A `depends` verdict already prints the condition under which the
obligation is proved (section 10), in the form `holds` takes. The report also prints an input on the
edge of each assumption, the smallest spike it covers for instance, so that a test can check it
against the real engine.

The same words mark opentide's own gaps. Until a test on the vendor's engine has confirmed a row of a
semantics profile, a verdict that rests on that row reads `proved assuming` that row.

### 8. Verdicts

For a deployed rule, an obligation holds when it is true on every trace that meets the contract's
`requires`, in every environment, with `alerts` read through the alert model, outside the declared
blind spots and false positives. Who controls what decides the verdict when it does not hold:

| Verdict | For every trace | For the tenant's data | For the engine's choices and the closed boxes' answers |
|---|---|---|---|
| `proved` | holds on all | all | all |
| `refuted` | fails on one, printed | some, printed | **all**: nothing the engine does saves the rule |
| `depends(NODE)` | turns on one, printed | some, printed | holds for some and fails for others; two that differ are printed |
| `bounded(k)` | holds on all of at most k events | all | all |

`proved assuming NAME` and `refuted assuming NAME` are the first two rows over only the answers that meet
the assumptions named.

`depends` covers a platform that may keep any row of a group (`take_any`, `innerunique`, an unordered
`limit`) and a closed box (an anomaly model, an LLM call, a geo-IP table). A rule whose answer turns on
one is not proved wrong. It has been shown to rest on something nobody has stated, so the report states
it: the condition on the choice or the answer under which the obligation is proved (section 10).

`catches` and `exact` build in six **allowances**, each derived from the block and printed in the
report with what it costs (Appendix A.5): an occurrence is not owed when no single run sees its whole
extent, when suppression dropped its alert in favour of an earlier one for the same key, when its order
rests on equal timestamps, when its run reached the platform's alert cap or the platform had turned the
rule off for reaching it, when a distinct count is past
what the engine counts exactly, or when it turns on one of the four letters outside
ASCII whose case reaches ASCII (`İ`, `ı`, `ſ` and the Kelvin sign), which engines fold differently. `.strict()` drops all six.

Arithmetic is exact. A float is a rational with the engine's rounding as an interval around it, and
time is a whole number of the platform's clock ticks; both come from the semantics profile. A verdict
that changes inside the interval is `depends(rounding)`.

A conforming implementation:

1. MUST answer `refuted` only with a counterexample that the verified evaluator has run, and that fails
   under every choice and every answer above;
2. MUST answer `proved` only when the obligation holds in the sense above;
3. MUST answer `bounded(k)` when it covered every trace of at most k events and no more, and mark it
   `vacuous` when k is below what the formula needs;
4. MUST answer `depends`, naming the node and printing two environments that differ only there, when it
   finds a trace that fails under some choices or answers and not under others, and none that fails
   under all, and SHOULD print a condition under which the obligation is proved; and `unknown`, with a reason and the open sub-goal, when it can give none of these answers
   within its budget;
5. MUST attach a trust level to every verdict but `unknown` (section 11), and SHOULD print one
   counterexample per query node that decides a failure, so one run shows every defect;
6. MUST open every report with coverage: each node of the deployed rule, how it was modelled, and
   the macro or function it came through;
7. MUST report the semantics profiles, binding catalogs, summaries, preconditions, assumptions, blind
   spots, false positives and waivers that a verdict rests on, with their versions, and MUST name in the
   verdict itself every assumption and unconfirmed profile row it needs;
8. MUST check the implied obligations of every rule with a contract;
9. MUST print an example and the near misses of every behaviour, and MUST NOT need any file beside
   the rule;
10. MUST decide every hint before using it, compute each verdict as if a refuted or undecided hint
    were absent, and report the hints each verdict used and those it did not need.

**Near misses let a person judge the contract.** A proof is only as good as the contract, and a
contract an agent wrote can be too loose, too tight or a copy of the query. For each condition of a
behaviour, the prover finds the shortest trace on which every other condition holds, that one fails
and the behaviour does not occur, and prints it in English: "1h and 1s apart: not a bypass". This is
modified condition/decision coverage, avionics' test for whether each condition of a decision
matters, applied to the specification instead of the code. The reviewer reads what the contract
leaves out, which is where a wrong intent shows. The report also says:

- when a condition has no near miss, so it changes nothing (`contract_condition_redundant`);
- when a contract bounds misses but not noise, or noise but not misses (`contract_one_sided`);
- when a behaviour is the query's own logic restated, so the proof shows that the two agree and not
  that either is right (`contract_restates_query`).

An `accept` entry names one obligation, written or implied, one platform, and the verdict it accepts (`bounded`,
`unknown` or `depends`), with a `reason`, an `owner` and an `expires` date. RFC 0039 may then promote that block
without a proof. It never accepts `refuted`, covers no other block and never changes the verdict, and reports
show both.

### 9. From query to MIR

**Expansion, with provenance.** Before anything is lowered, the implementation expands what a query
calls: SPL macros with their arguments (resolved as RFC 0033 resolves them for a tenant), KQL `let`
functions, stored functions, ASIM and solution parsers, and SPL `foreach`. Every expanded node keeps
its call site and its definition, so coverage lines and counterexamples point at the rule's own text
and name the macro they went through. A call with no definition and no summary is
`contract_unresolved`, never empty. A language embedded in another lowers through its own parser:
ES|QL's `KQL("…")` with Elasticsearch's precedence, PCRE in SPL's `rex`, and `GROK` and `DISSECT`
patterns as transducers.

**Summaries** say what a name means when its body should not or cannot be read. Each is stated once,
in a library (Appendix A.8):

| Kind | For | Verdicts |
|---|---|---|
| `source`, `fields` | CIM data models, source macros | exact |
| `tenant_hook` | tuning hooks such as contentctl's `*_filter` | proved assuming the hook passes everything, and reported so |
| `relation` | lookups, watchlists, `externaldata`, `ENRICH` | hold for every table |
| `expand: catalog` | ASIM and solution parsers | as the expanded query |
| `box` | anomaly models, LLM calls, geo-IP, plugins, scripts | as section 10 decides a closed box: every answer its signature allows |
| `contract` | a function or macro with a contract of its own | modular: its body is proved once against its contract, and call sites use the contract |

**The MIR.** Every query and every contract lowers to one mid-level representation before anything
is decided. KQL, EQL, SPL, Sigma and a contract say the same kinds of things under different hidden
rules: whether `==` ignores case, what a missing field does, how a window is cut, what a join does
with ties. Lowering turns each hidden rule into an explicit field of a node, so two lowered programs
can be compared mechanically, and one prover serves every language. The four levels nest:

| Level | What it is | Nodes |
|---|---|---|
| **Term** | a value computed from one event | `Field`, `Const`, `Call(function, args)`, each function tagged with its decision class (rational function, transducer, linear arithmetic, bounded, nonlinear, closed box); `List(k)` for multivalues; `Scalar(plan)` for a one-row sub-plan |
| **Predicate** | a yes-or-no test on one event | Boolean combinations of `Present`; `Str{op, fold, values, quantifier}` with `op` one of `Eq`, `Prefix`, `Suffix`, `Contains`, `Term`, `Glob`, `Regex{dialect, anchored}`; intervals over numbers, IPs and times; `Enum`; `Cmp`; `Opaque`. Two-valued: each language's nulls are settled in its lowering |
| **Plan** | how rows flow | `Source`, `MapFilterProject`, `FlatMap`, `Reduce{keys, aggregates, window}`, `InlineReduce`, `Window{order, partition, frame, reset}`, `Session`, `Apply`, `Automaton`, `Fill{bins, value}`, `Join{kind, equivalences, within, multiplicity}`, `SemiJoin`, `AntiJoin`, `Sequence{steps, keys, within, order, until}`, `Absence`, `Lineage`, `Path{link, min, max}`, `Union`, `Let`, `Relation`, `Limit`, `TopK`, `Dedup`, `Opaque`. Each node records its missing-key policy, tie order and window edges, whether it is nondeterministic, and which folds pass through it (section 10) |
| **Alert** | when rows become alerts | the backtest's `AlertModel` and `Schedule`: runs, look-back, the clock each run selects on, trigger, alert unit, deduplication, suppression, caps, grouping |

Five rules govern how nodes are read (Appendix B.2): every event has two clocks, when it happened
and when it arrived; every aggregate value records the event it came from; missing, null and
multivalue are explicit in terms, with each function's rule from its language's profile; common
idioms rewrite into the node they emulate by proved lemmas (bucket-and-expand into a band join); and
the runs, suppression and late events of the alert level are defined as a stream.

**Lowering is total.** Every node of a query becomes MIR. A node no profile can model becomes
`Opaque`, with its span, its reason and its signature (section 10), and the verdict says where it
mattered.

**Limits are part of the meaning.** Engines cut work short, and an attacker can make them: `spath` with
no path reads the first 5,000 bytes of an event, `map` runs 10 searches, a regex stops after a number
of steps and extracts nothing, `COMPLETION` reads 100 rows, a scheduled SentinelOne rule keeps 1,000 rows
of any table inside it and under-counts without an error. Each limit is a row of the semantics
profile that says what happens past it: the rest is cut, skipped or picked by the engine, the value is
missing, the query fails, or the platform turns the rule off, as Falcon does past 50 detections in a
run. No proof assumes a limit is never reached. A trace that crosses one and
loses an alert is a counterexample like any other, and the report prints the condition that rules it
out (`e.event.original.len() <= 5000`), which an agent fixes in the query or states in `requires`. Every MIR node keeps the
source span and macro it came from. A census test in each language crate fails when an operator or
function of its catalog has no class in its semantics profile. Classified this way, every one of the
1,616 commands, operators, functions and options in opentide's SPL, KQL, ES|QL and EQL catalogs
lowers, and weighted by what 5,453 real rules use, 90.2% lowers exactly and 0.15% is opaque
(Evidence; Appendix B.1 lists the nodes this takes).

**A contract lowers by the same definition it is checked by.** A contract never goes through rustc
or Verus. Its meaning is `holds(formula, trace)`, and the verified evaluator interprets it on
concrete traces. For proofs, `opentide-proof` lowers it in five steps, each proved to preserve
`holds`:

1. resolve names: definitions, parameters, libraries, `std`;
2. type every formula against the event model, the block's binding catalog and the columns at each
   label;
3. expand `catches`, `only`, `exact` and `carries`, and add the implied obligations;
4. inline and normalise: negation normal form, the missing case of every negation made explicit, and
   `std`'s combinators recognised;
5. emit one plan per behaviour and, per obligation, a relation between that plan and the block's
   alert plan.

No decision procedure sees a language. Appendix B.3 shows Azure-Sentinel's Fodhelper query and the
catching half of `exact(bypass)` side by side in the MIR.

**Long queries stay tractable.** Only nodes upstream of firing are decided (slicing). When an
obligation and a query key on the same entity, each key's events are decided apart (partitioning).
Each sub-plan's result is cached by a hash of its lowered form, so an edit re-proves only what it
changed. Every obligation has a step budget, and running out of it is `unknown(budget)`, naming the
sub-plan that used it.

### 10. Deciding

**Trace folding** turns "right on every trace" into a finite check. A fold maps each trace to a smaller
or simpler one, and has one duty, a lemma proved in Verus: *if the rule is wrong on the trace, it is
wrong on the folded one*. Five folds cover what makes traces unbounded:

| Fold | Folds away | A failure survives because |
|---|---|---|
| **Runs** | every scheduled run but one, and suppression | a missed occurrence is missed by the run that reads it, and an alert belongs to one run; when suppression groups by the contract's key, it only drops repeats |
| **Keys** | other accounts' and hosts' events | a node partitioned by the key never lets them meet. Where one does, traces with and without them are compared, and a difference is reported (`contract_key_interference`) with the event that causes it |
| **Events** | every event the failure does not need | what must be there is kept, and what must be absent stays absent. An event that stops an alert (the hit of an anti join, the newest row, the event past "at most n") is kept as a witness |
| **Counts** | how many events are alike | events no test tells apart become one integer, so a threshold of 500 is a number and not 500 events; a mean and a deviation become inequalities between moments |
| **History** | everything before the current row | the contract runs as a second state machine beside the query's, and an invariant ties the two states together. Candidates come from the comparisons both already make, so most need no hint |

Folds apply in that order until only **cases** are left, and each case is decided:

- every case holds: `proved`. The certificate is the chain of folds, their side conditions, and the
  closed cases;
- a case fails: it is **unfolded** into a concrete trace, which the verified evaluator runs:
  `refuted`, or `depends` when only some engine choices or answers fail;
- a node lets no fold through: the cases cover traces up to k events, and the answer is `bounded(k)`;
- a failing case unfolds to no real trace, because a fold kept too little: the prover folds less and
  tries again, and answers `unknown` when its budget ends.

**Folds compose.** Each starts from any failing trace and hands on a failing trace, so it does not
matter what the others did, and a rule that counts events with no later success, per account, over a
suppressed schedule needs no argument of its own. Every MIR node states which folds pass through it and
on what condition, with one lemma per node and fold (Appendix B.4). The chain for a rule is read off its
plan.

Sorted by the hardest construct in each, 891 of Sentinel's 922 multi-event rules (97%), 265 of the 273
in Elastic's ES|QL and 201 of Splunk's 206 use only constructs a fold covers. That counts constructs,
not proofs. The other 44 rest on a closed box, whose
two bounds hold no box and fold like any plan. What stays `bounded` or `unknown` is history that no invariant in reach explains, conditions
that multiply two unbounded values, and ratios or several widths over sliding windows, unless the query
and the contract reduce to the same form.

**Deciding a case.** The procedures are not normative: an implementation MAY use others, because each
answer is checked through its certificate (section 11). opentide's are proved in Verus, one per
fragment:

| Fragment | Procedure (search) | Certificate (checked) | Decides |
|---|---|---|---|
| tests on one event: strings, captures, decoders, value functions | pre-images through transducers, products of symbolic automata, shortest witness | equivalence: a bisimulation up to congruence; inclusion and emptiness: a closed set of states | complete, except backreferences, recursion and substring tests between two fields, which are bounded |
| Boolean structure over those tests | a CDCL core with theory propagation | an LRAT proof | complete |
| keys, and functions known only by their equalities | union-find, congruence closure | the chain of equalities | complete |
| time constraints | difference-bound matrices | a negative cycle per infeasible region | complete |
| counts and linear aggregates | Fourier–Motzkin, simplex, the Omega test | Farkas coefficients; cutting-plane steps | complete for one key and one window |
| percentiles and medians against a fixed number or a multiple of one row's value | the comparison is a count: `percentile(x, 95) > t` when fewer than 95% of the values are at most t. A documented rank error widens it into two counts | as for counts | complete, as counts are; `depends` between the two counts |
| thresholds, keyed sequences, ancestry, first-seen | normal forms, multiplicity templates, partition elimination, regular path queries | the chain of rewrites, each a Verus lemma; the homomorphism for ancestry | proved by normal form, refuted by template |
| absence, `until`, anti and outer joins, latest rows, "at most n", over any number of keys | the events fold, then symbolic search over the events it keeps | the acyclic demand graph, a Verus lemma per node, and the cover of every trace shape up to that size | complete when the demand graph is acyclic, else bounded |
| large thresholds, distinct counts, ratios, sums of sums | interchangeable events become integer weights: Boolean algebra with cardinalities, and linear integer arithmetic with a star operator for nested groups | cutting-plane steps; the decomposition into vectors | complete for linear conditions on counts when the plan fixes the time regions: bins, thresholds over windows of one width, or one sliding width against another (the covering lemma, B.4); else proved by normal form, or bounded |
| mean and standard deviation, z-scores, outlier baselines | moment lemmas, then exact quadratic forms over the rationals | the lemma's instance; a sum of squares, checked by multiplying out | complete for one row against its own group; else proved or bounded |
| other timed sequences on one key | zone-graph reachability with subsumption | the closed set of zones | complete when the side to be complemented is deterministic, as event-clock automata are; else bounded, since inclusion of timed automata is undecidable |
| running state: `streamstats`, `transaction`, sessions, `scan` | the contract runs beside the query as a second state machine; invariants come from the atoms of both, then from property-directed reachability, with counting loops accelerated | the invariant and its three conditions | proved by invariant, or refuted by a trace; bounded when the budget ends first. A sliding frame is not running state: it lowers to `Window` and is counted |
| one key's alerts against other keys' events | a product of two traces, with and without the other keys | the invariant, or a lemma for a node partitioned by key | proved or refuted |
| plan equivalence: a block against its contract, two blocks, two versions | equality saturation on an e-graph whose union-find keeps a proof forest | a flat explanation, each rewrite a Verus lemma about bag semantics | proved when the plans meet |
| data flow: `carries`, alert provenance | column lineage through the MIR, then term equality | the lineage chain | complete where lineage is a term |
| two traces, two blocks, evasion classes | products of the lowered queries; a pair product with the class's transducer | as the parts | as the harder side |
| lemmas, assertions, hints | the procedures above, first | their own certificates, cited as facts | as their fragment |
| the alert level: runs, `span`, suppression, caps | the runs fold, then arithmetic on the schedule | the fold's lemma and its side condition | complete when suppression groups by the contract's key; a coarser key is refuted by the alert it hides |
| anything else | symbolic trace search up to k events | the cover of every trace shape up to k | `bounded(k)` |
| a refutation, in any fragment | any of the above | the trace, run by the verified evaluator | |

**Closed boxes.** No semantics exists for an LLM call or a vendor's anomaly model, so the proof never
pretends to one. It covers every answer the box could give, within a **signature** each profile row
states:

| The signature says | If it says nothing |
|---|---|
| `reads`: the row, its group, the whole table, or something outside the query | something outside |
| `same_answer`: always, within a run, or never, for equal inputs | never: two calls may differ |
| `on_failure`: a null, a dropped row, or a failed query | any of them |
| `max_rows`, and which rows go first | any rows may be skipped |
| `holds`: what every answer satisfies | nothing |

**What the vendor documents is used first.** A box is only as closed as its documentation. Where the
formula is published (`series_decompose_anomalies`, `series_outliers`, Splunk's `outlier`, Datadog's
impossible travel, CrowdStrike's `math:stdDevOutliers`), the profile states it and the function is no box: what the page
leaves open, such as which season Kusto detects, is quantified over like any choice of the engine.
Where only a one-sided fact is published it becomes a `holds`: CrowdStrike's `selfJoinFilter` keeps
rows it should drop and never drops one it should keep, so `catches` is proved through it and `only`
is not, and the reverse under a negation.

Silence always means the worst case, so a missing or incomplete signature can cost a proof and never
make a false one. Treating a box as a function would: a rule that pages when the model says yes and
opens a ticket when it says no would be proved to miss nothing, and two calls on one row can answer no
and then yes. The boxes are then decided by the first of these that settles the obligation:

| Method | How | Certificate | Settles |
|---|---|---|---|
| **Bounds** | the plan is proved twice with no box in it: once where the box keeps every row (the *upper* plan) and once where it keeps none (the *lower*), swapped under a negation. Every real result lies between the two | the two proofs, and one lemma per node that it preserves "between" | `only`: proved on the upper plan, refuted on the lower. `catches`: proved on the lower, refuted on the upper. Otherwise `depends`. Every fold and procedure applies, because neither plan has a box. A box that can fail the whole query keeps none of its rows in the lower plan |
| **Facts** | the `holds` of the signature: an entropy is at most the logarithm of the length, a distance is at most half the globe | the fact's instance | thresholds a box can or cannot reach |
| **Exact algebra and intervals** | `sqrt`, `pow` and deviations become polynomials; `log`, trigonometry and entropy are enclosed in rational intervals, split until each part is decided | a sum of squares; the list of intervals, each checked | nonlinear conditions, except where both sides touch, which is `depends(rounding)` |
| **Evaluation** | hashes, decoders and distances have a verified implementation. The search treats them as unknown, runs them on the values it found, and adds the result when it disagrees | the evaluated points | refutations that need a real hash or distance |
| **Conditions** | when the bounds disagree, the prover looks for the weakest statement about the answers under which the obligation is proved, and discards one that no occurrence meets | the proof under that condition | turns `depends` into something an agent can fix, state or test |

The search for a condition is free to guess, since the condition is proved sufficient before it is
printed. An agent that accepts one writes it in `assume` when it is about the answer, or in `requires`
when it is about the data. The English summary shows it, the verdict names an assumption, and
`contract_weakened` guards both. Whether the box meets it on real data is a question for the test
framework, not for a proof.

An **estimate** is a box whose profile row gives what its vendor guarantees, and no more:

| Guaranteed | Functions | So |
|---|---|---|
| exact up to a count | KQL `dcount`: 1,000 values at the default accuracy, 8,000 at accuracy 2 | with a threshold inside the range, `only` is proved outright and `catches` up to the `estimate` allowance; above it, `depends` |
| a band around the rank or the value | KQL's percentiles (1% of the rank at most) | proved outside the band, `depends` inside it |
| one side | CrowdStrike's `groupBy` past its limit: counts are lower bounds | `only` survives it, `catches` does not |
| nothing | ES\|QL's `COUNT_DISTINCT`, which below its threshold is only "expected to be close to accurate"; Elastic's `cardinality`; CrowdStrike's `count(distinct=true)` | any number: `depends`, until the query counts exactly (`MV_COUNT(VALUES(x))`) or the contract assumes it |

An error in percent is not a guarantee. It is a standard deviation over random values, and an attacker
who picks the values can hold the count down. Appendix B.5 lists what each language leaves closed,
estimated or cut, and Appendix C.8 works four public rules through these methods.

Ancestry folds like any join, over the axioms of a process forest. Where a sub-plan is too large, its
proved assertion or summary stands in for it, and it is opened only when a counterexample passes
through it. Cases branch only on comparisons some node makes, so two events nothing compares are never
ordered.

**The engine** is opentide's own, in safe Rust, and links, bundles and requires no SMT solver:

- **Proved, and portable.** Every crate keeps the workspace's `forbid(unsafe_code)`, has no FFI and
  no C or C++ dependency, is proved in Verus and depends only on `vstd` and other proved crates
  (section 16). The same build runs in the command line, the language server and the browser.
- **Fast by construction.** Terms, predicates and automaton states are hash-consed, frozen before the
  search and shared by reference. Automata, sub-proofs and certificates are cached by content, and a
  cached certificate is checked again, never trusted.
- **Concurrent.** Every (rule, block, tenant, obligation) is a task on a verified pool over vstd's
  threads. Inside a task, independent parts (each field, each key's events, each case of a split) run
  in parallel, and a prover and a refuter race.
- **Deterministic.** Budgets count steps, not time. Results merge in a fixed order, and the shortest
  counterexample wins with a fixed tie-break. A verdict, its certificate and its trace never depend
  on the machine or the schedule.
- **Measured.** On one thread, the spikes compared each of 1,193 SigmaHQ rules with its KQL port in
  3.1 ms at the median (95th percentile 254 ms), found every window and sequence pitfall in under
  4 ms, and took 86 ms to 15 s for whole Sentinel rules with joins. More than 11,500 replayed
  counterexamples never disagreed with a separately written evaluator. The targets for the editor are
  50 ms at the 95th percentile for a one-event obligation and 250 ms for windows and sequences.

An SMT solver is not needed for any fragment above. In the scratch tests of the folds one
stood in for the engine that is still to be built (Evidence). If counting `unknown(fragment)` verdicts on public
corpora ever shows obligations only an SMT solver settles, one MAY run out of process as untrusted
search, and its answer counts only through a certificate the checker accepts.

### 11. Trust

A verdict is worth what the code behind it is worth, so two things guard it. Every step from the
parsed query to the verdict is proved in Verus, the search included. And, as in a proof assistant, one
small checker decides what counts, so a verdict needs the checker to be right and not the search.

**One semantics.** The meaning of traces, the MIR (`eval_term`, `eval_pred`, `eval_plan`, and
`alerts_of` with the block's schedule) and the language (`holds`) is defined once, as Verus `spec`
functions in `opentide-semantics`. The evaluator, the checker, the procedures and the lowerings are
all proved against this one definition. VeriMon, a monitor for MFOTL verified in Isabelle,
cross-checks it nightly on random traces.

**The checker.** `opentide-check` is executable Rust proved in Verus, with no `external_body`,
`assume` or `admit`. Its contract is the whole guarantee:

```rust
// opentide-check: the only code that decides if a verdict counts
#[verus_spec(ok =>
    ensures
        ok ==> match cert {
            // a refutation: on this trace and this tenant's data the obligation fails,
            // whatever the engine chooses and whatever a closed box answers
            Certificate::Trace(t, data) =>
                (exists|env: Env| env.data == data@ && admissible(ob@, t@, env))
                    && forall|env: Env| env.data == data@ && admissible(ob@, t@, env)
                        ==> !holds(ob@, t@, env),
            // the answer turns on a choice or an answer nobody controls
            Certificate::Depends(t, env1, env2) =>
                env1@.data == env2@.data
                    && admissible(ob@, t@, env1@) && holds(ob@, t@, env1@)
                    && admissible(ob@, t@, env2@) && !holds(ob@, t@, env2@),
            // nothing up to k events
            Certificate::Bounded(k, _) =>
                forall|t: Trace, env: Env| admissible(ob@, t, env) && t.len() <= k
                    ==> holds(ob@, t, env),
            // a proof
            Certificate::Proof(_) =>
                forall|t: Trace, env: Env| admissible(ob@, t, env) ==> holds(ob@, t, env),
        },
)]
pub fn check(ob: &Obligation, cert: &Certificate) -> bool
```

`admissible` says that the trace is well formed and meets `requires`, and that the environment gives
every context input a value, every closed box answers its signature allows, call by call, and every
nondeterministic node a choice. On one concrete trace the choices are finite and a closed box is asked
finitely often, so the checker tries every choice and carries each answer as an unknown. A refutation
prints the lookup rows it used, and `depends` the choice or answer it turns on.

Only `opentide-check` can construct a verdict that counts. Its constructor is private to the crate,
so the command line, the language server and MCP can display a verdict but never make one.

**Trust levels.** A verdict is `certified` when a Verus-verified checker accepted its certificate,
`checked` when an unverified checker accepted it (a certificate format whose verified checker is not
finished), and `unchecked` when no format covers a step yet. RFC 0039's promotion MAY require
`certified`, and `unchecked` MUST NOT promote. A verdict that used hints is as trusted as the least
trusted of them.

**The proved chain.** Everything between a query's source text and a verdict is proved in Verus or
checked by proved code:

- **Parsing.** The query parsers stay on `logos` and `rowan` and are not proved, so nothing trusts
  them. Each hands its tree to `opentide-parse-check`, which accepts it only if its tokens tile the
  source exactly, each token belongs to its lexical class, each node matches a production of the
  language's grammar table, and the tree obeys the table's precedence and associativity. A rejected
  tree gives `unknown`, never a proof.
- **Lowering.** Each language has a reference semantics written as Verus `spec` functions, and its
  lowering is proved to preserve it.
- **Procedures.** Each builds its certificate and runs the verified checker on it before it answers,
  so its soundness is proved, not hoped for.
- **The orchestrator.** It runs the procedures over vstd's threads and verified lock, and is proved
  to return only certified verdicts, and the same verdict and certificate whatever order its threads
  finish in.
- **The cache.** Certificates are read back through the checker's verified decoder and checked
  again.

**The trusted base** is listed in every report. It holds what no proof here can reach:

- the tools: Verus, the Z3 it runs when opentide is built (nothing of it ships), rustc, vstd's
  specifications of `std`, threads and atomics, and the few `std` specifications opentide adds in
  `opentide-spec` (its ADR 0021);
- the semantics as written, which the tests of section 17 hold;
- the grammar tables, held by corpus gates, an ambiguity search and fuzzing;
- the semantics profiles and binding catalogs, each row confirmed by a test on the vendor's engine, or
  named in the verdict until it is;
- the summaries an author wrote, and the signatures of closed boxes. Each `holds` that ships has a
  Verus function that satisfies it, so no set of facts contradicts itself and proves everything;
- a contract's assumptions, which the verdict names. A `certified` verdict that assumes something
  certifies the proof from the assumption, and never the assumption.

The gap that remains is whether a language's semantics is what the vendor's engine does. Tests hold
it, and every verdict names the profile rows it rests on.

### 12. Validation codes and lints

`opentide validate` gains the check `contracts`, on by default for rules with a contract. The
contract's structure is checked by the rule model, through the `schema` check, like every other key.

| Code | Severity | When |
|---|---|---|
| `contract_syntax` | error | A formula or hint does not parse, its YAML value is not exactly its text, or a comment has an unknown `@` key; with the fix. |
| `contract_type` | error | A formula does not type-check against the event model or the columns at a label, or compares a field with a value ECS does not allow for it. |
| `contract_unbound_name` | error | A definition, obligation, lemma, label, context input or library name is not defined. |
| `contract_name_taken` | error | A definition is declared twice (`f(e)` and `f(x)` are one name), or takes a standard name, a field root or a keyword. |
| `contract_circular` | error | A formula in `spec`, `requires`, `assume` or `ensures` reads the query, or an assumption reads `alerts` or more than one call. |
| `contract_unsupported` | error | A Verus construct with no meaning in a contract: a trigger, `old`, `choose`, `decreases`, `tracked` values, proof statements outside `proof`, or recursion. |
| `contract_ambiguous` | error | `a.event(B)` can name more than one event of an alert. |
| `contract_context_unbound` | error | A context input has no binding in a block the contract applies to. |
| `label_unmatched` | error | A `labels` entry's clause text does not occur exactly once in the parsed query. |
| `contract_refuted` | error | An obligation, implied obligation or assertion fails; with the counterexample in model fields and platform columns, and the query nodes that decided it. |
| `contract_inconsistent` | error | The `requires` entries contradict each other, or for some argument no answer meets an assumption, the function's documented facts and the other assumptions on it; with that argument. |
| `contract_vacuous` | error | A behaviour no trace can produce, or an obligation no trace can falsify. |
| `contract_accept_refuted` | error | An `accept` names a refuted obligation. |
| `exclusion_undeclared` | error | An exclusion in the rule names no false positive, or removes an alert its `when` does not explain; with the trace it hides. |
| `contract_hint_refuted` | error | A hint is false; with its counterexample. |
| `contract_bounded` | warning | No counterexample up to k events, and no proof. |
| `contract_unknown` | warning | Undecided: `budget`, `fragment` or `tenant_dependent`, with the open sub-goal. |
| `contract_depends` | warning | The verdict turns on an engine's free choice or on a closed box's answer; with the node, two environments that differ, and the condition under which it is proved. |
| `contract_assumed` | warning | A verdict holds only under an assumption or an unconfirmed profile row; with its name, its source and an input on its edge. |
| `contract_uncertified` | warning | A verdict's trust level is `checked` or `unchecked`. |
| `contract_unresolved` | warning | A macro or function the query calls has no definition and no summary. |
| `contract_unbound_field` | warning | A model field a formula needs has no binding for the platform. |
| `contract_key_interference` | warning | Another key's events add, remove or change an alert for this key; with the event that does it. |
| `contract_invisible` | warning | A completeness obligation's events cannot come from any declared log source. |
| `contract_accept_expired` | warning | An `accept` is past `expires`. |
| `contract_weakened` | warning | With `--against`, an obligation of the old contract does not follow from the new one, or a `requires`, `assume`, `when` or `accept` excuses more; with the trace the old contract caught. Promotion needs a person's approval. |
| `contract_hint_unproved` | warning | A hint is `bounded` or `unknown`, or an assumption's consistency is, so it is not used; with its open sub-goal. |
| `contract_absence_implicit` | warning | A negation over a possibly missing field has no `present` beside it. |
| `contract_condition_redundant` | hint | Removing a condition of a behaviour never changes it. |
| `contract_one_sided` | hint | The contract bounds misses but not noise, or noise but not misses. |
| `contract_restates_query` | hint | A behaviour lowers to the query's own logic in every block. |
| `contract_unused` | hint | No obligation, `when` or assertion uses a definition. |
| `contract_every_event` | hint | A `forall` over events ranges over every event there could be, and never says which are in the trace. |
| `contract_hint_unused` | hint | An obligation is proved without the hint, or no verdict needs the assumption. |
| `blind_spot_stale` | hint | The rule alerts on every occurrence a blind spot exempts. |

Lints that need no contract, computed on the MIR:

| Code | Severity | When |
|---|---|---|
| `schedule_gap` | warning | The look-back is shorter than the interval plus the query's window and the arrival delay. |
| `alert_column_missing` | error | An entity mapping or custom detail names a column the query does not output. |
| `latency_over_budget` | warning | The alert can come later than the workspace's latency budget. |
| `suppression_hides_key` | warning | Suppression or grouping can merge alerts for two values of an entity. |
| `logsource_undeclared` | warning | The query reads a source `visibility.toml` does not declare. |
| `fidelity_expired`, `exclusion_expired` | warning | A dated entry is past its date. |
| `query_never_matches` | warning | The query can never alert. |
| `query_dead_branch` | warning | A branch, list value or search never changes the result. |
| `join_on_time_bucket` | warning | Two sources are joined on equal `bin()` values instead of a time difference. |
| `baseline_includes_row` | warning | A row is compared with the mean and deviation of a set that holds the row itself; with the smallest set in which it can ever alert. |
| `time_never_read` | warning | The query's own time filters skip hours that no run ever reads; with the hours, for the schedule. |
| `limit_before_box` | warning | A `limit` with no order picks which rows an LLM call or a model judges, so a flood can push the attack out. |
| `box_failure_silent` | warning | A failed or empty answer of a closed box drops the row. |
| `estimate_threshold` | warning | An estimate is compared with a number its vendor does not guarantee it can tell apart; with the exact function. |
| `limit_fillable` | warning | The rows pass a limit the engine cuts at without an error, and one sender can fill it; with the limit and what is lost. |
| `flood_disables_rule` | warning | More matches than the platform allows turn the rule off until a person turns it on; with the number, and the setting that avoids it. |
| `subquery_unordered` | hint | A join relates two events with no order or time bound between them. |
| `exclusion_no_effect` | warning | An exclusion is disjoint from its query. |
| `platform_queries_disagree` | hint | Two blocks of one rule alert on different traces; with a trace. |

### 13. Agents, the editor and CI

Every surface gives agents the same answers a person gets, as data, gives people the English
reading, and enforces by tools, not trust, the rules that keep a proof honest.

**`opentide prove`** prints every obligation's verdict for every block and tenant, with coverage,
runs, allowances, trust, the implied obligations, each behaviour's example and near misses,
counterexamples, the hints each
verdict used, and the open sub-goal of every verdict short of `proved`. `--explain` prints the
contract in English, `--mir` the MIR, `--certificates` the certificates, and `--emit verus` the
contract as Verus. `--against REV` and `--same-as UUID` prove equivalence, `--changed` proves what a
pull request touched, `--format sarif` annotates it, and `--json` follows the validate report. Exit
codes follow opentide's convention: `1` for any `contract_*` error, and for a warning under
`--strict`, with `failure.code` telling a refutation from an undecided obligation. Nothing is written
beside the rule.

**MCP tools** on `opentide mcp start`:

| Tool | Does | Returns |
|---|---|---|
| `prove_rule` | proves a rule's contract and implied checks on every block, optionally against a revision | each verdict and trust level, coverage with source spans, examples and counterexamples as structured events, the hints used; for every verdict short of `proved`, typed next actions: `fix_query` (the deciding nodes), `add_hint` (the open sub-goal), `change_contract` (marked when it weakens), `state_assumption` (the condition, ready for `assume`), `declare_false_positive` or `declare_blind_spot` (a person approves the last three) |
| `prove_draft` | the same, for a contract, hints and query given as text before any file is written | the same |
| `check_contract` | parses and types a contract | diagnostics with codes and spans, in milliseconds |
| `explain_query` | lowers a query | the MIR, coverage and the English reading |
| `compare_contracts` | the weakening check alone | stronger, weaker, equivalent or incomparable, with a trace for each direction that fails |
| `check_certificate` | re-checks a stored certificate | accepted or rejected, and why |
| `review_contract` | reads a contract for a person | the English reading of every definition, obligation and hint; with `against`, what changed and whether it weakens |

What an agent gets back for the public Fodhelper query, cut to one failure:

```json
{
  "obligation": "exact(bypass)", "half": "catches", "platform": "sentinel",
  "verdict": "refuted", "trust": "certified",
  "reason": "The two events are 30 s apart but in different clock hours.",
  "decided_by": [
    {"node": "Join", "on": "TimeKey", "lines": [7, 12], "text": "on TimeKey, Computer"}
  ],
  "trace": [
    {"at": "3590s", "category": "registry", "host.name": "h1", "user.name": "u1",
     "event.type": "change",
     "registry.key": "S-1\\Software\\Classes\\ms-settings\\shell\\open\\command"},
    {"at": "3620s", "category": "process", "host.name": "h1", "user.name": "u1",
     "event.type": "start", "process.name": "fodhelper.exe", "parent": "cmd.exe"}
  ],
  "environment": {},
  "next": [
    {"action": "fix_query", "at": "Join", "expected": "0 <= start - write <= 1h"},
    {"action": "declare_blind_spot", "needs": "person",
     "when": "o.first.timestamp.bin(1h) != o.last.timestamp.bin(1h)"}
  ]
}
```

Resources expose the language on one page, the language in full, `std`, the libraries, each language's semantics profile with its
test status, the binding catalogs and a rule's last verdicts (`opentide://contracts/card`, `opentide://contracts/language`,
`opentide://contracts/std`, `opentide://contracts/library/{+path}`, `opentide://semantics/{language}`,
`opentide://bindings/{platform}`, `opentide://proofs/{uuid}`). Prompts, opentide's first:
`write_contract` (from the requirement and the threat, never from the query), `fix_refuted` (decide
from the counterexample whether the query or the contract is wrong, and say so when the contract
changes) and `prove_unknown` (answer an open sub-goal with hints, never by editing `requires`,
`assume`, `ensures` or `fidelity`).

**Rules that hold for agents:**

- a contract that reads the query is an error;
- a weakened contract heads every report and needs a person's approval to promote;
- an `accept` needs an owner and an expiry and never accepts a refutation;
- a report names which side changed, the query or the contract;
- hints cannot weaken a contract, a refuted hint is an error, and an unused one is flagged;
- an assumption is in the verdict's own words, needs a person's approval, and cannot speak of alerts.

**The language server** reports what `validate` reports. The contract is a model struct in
`opentide-schema` (`QueryContract`), so key completion, hover and structural diagnostics come from
the generated field catalog. Formula scalars are injected as the proof language, as platform queries
already are. The server types formulas against the event model and each label's columns; completes
fields, columns, methods and definitions; resolves names across files and `proofs/lib/`; computes
verdicts on save or on request (`opentide/prove`), within budgets and from the proof cache, as code
lenses per obligation with their trust level; and reads everything back in English on hover. Quick
fixes turn an intended counterexample into a false positive or a blind spot, add a missing label or
precondition, insert an open sub-goal as an `assert`, and remove an unused hint. The VS Code
extension adds a Proofs view and opens a counterexample as a timeline beside the query.

**CI and promotion.** RFC 0039's environments MAY require `certified` for every obligation, refuse
`proved assuming`, and require a person's approval for `contract_weakened`.

**Skills.** opentidehq/skills gains `query-contracts`: worked contracts for each rule shape, reading
verdicts and open sub-goals, writing hints, and four refusals (weakening a contract to pass,
deriving a contract from its query, waiving a refutation, assuming what a query fix would prove). opentide's own skills gain `contracts`
(the semantics, lowering a language, adding to `std`, certificate formats), and `verus`, `mutants`,
`add-language`, `mcp-server` and `catalogs` are updated.

**Explorer, docs and SDKs.** The ATT&CK view shows proved coverage beside detected coverage. Docs
gain `docs/usage/concepts/contracts.md`, `docs/cli/prove.md`, the MCP tools, and the trusted base in
`docs/internal/proofs.md`. The `opentide` crate exposes `prove` behind an experimental feature, and
the Python SDK and the Node binding follow once the JSON settles.

### 14. Amendments to the language specs, exclusions and robustness data

`specs/languages/{datadog,exabeam,s1ql}-1.0.md` say "The engine MUST NOT claim that a query matches
events", and `sigma-1.0.md` says "A `sigma` rule MUST NOT be reported as matching events". Each
becomes: an implementation MUST NOT report what a tenant matched; it MAY report a verdict or a lint
computed under the language's semantics profile, labelled with that profile and its version. The ban
on converting Sigma to a backend query stands.

RFC 0025's exclusion entries in a rule gain an optional `false_positive`, the name of an entry of the
rule's `fidelity.false_positives`. On a rule with a contract it is required, and the exclusion's
match MUST imply that false positive's `when`. Entries of `exclusions.toml` do not change: they are a
tenant's configuration, reported beside that tenant's verdict (section 5).

The evasion classes of `robust_to` are versioned data in `data/catalogs/robustness/`, each a set of
token rewrites compiled to a transducer, with its provenance, and each confirmed by test-framework
cases that run transformed command lines against the real executables. ArgFuscator's models are
GPL-3.0, so an implementation MAY load them from a path the user gives and MUST NOT bundle them
without a licence review.

### 15. Fixtures

- `fixtures/contracts/valid/` and `invalid/` (one code per invalid file); `fixtures/contracts/weakening/`
  (pairs of contracts with the expected comparison); `fixtures/contracts/cases/<case>/` (a rule, its
  expected verdicts, trust levels and counterexamples, and its provenance).
- `fixtures/certificates/`: a valid and a corrupted certificate per format, with the verdict the
  checker must give each.
- `fixtures/valid/rule-2.1*.yaml`.
- `fixtures/model/`: binding rows and axioms with the events that confirm them.
- `fixtures/semantics/<language>/`: each profile row names the test-framework case that confirms it
  on the vendor's engine. This RFC builds no runner: those cases belong to opentide's test framework,
  and a row with no confirming case is `untested`, which every verdict resting on it says. The first
  rows to confirm are EQL ties and `until` at equal timestamps; missing `by` keys in KQL, ES|QL and
  SPL; Kusto's `base64_decode_tostring` on invalid UTF-8, `parse` greediness and non-ASCII `tolower`;
  Splunk's subsearch, `join` and `sort` caps; ES|QL's default `LIMIT` and `KQL()` precedence; and
  which fields an EQL sequence's alert keeps.
- `scripts/test_rfc_0040.py`: the reference reading of the contract syntax and the fixtures.

### 16. Implementation

**Every crate from the parsed tree to the verdict is proved in Verus in full.** "In full" means four
things, checked per crate in CI's `verify` job by a new `--full` mode of `cargo xtask verify-scope`,
the gate opentide's 28 verified crates already pass. The code follows their house style: plain Rust
with `#[verus_spec]` attributes, and only specifications and proofs inside `verus!`.

1. **No escape hatch:** no `external_body`, `assume`, `admit` or `assume_specification` of its own
   (Verus's `--no-cheating`), no `unsafe`, no floats, and no dependency but `vstd` and the workspace's
   verified crates.
2. **Total:** every loop and recursion has a `decreases`; every search takes a step budget and
   returns `unknown(budget)` when it runs out; arithmetic past its range returns `unknown(overflow)`.
3. **Sound:** each procedure's `ensures` says its answer is true of `opentide-semantics`, which it
   gets by running the verified checker on its own certificate before it returns. Completeness is
   proved where it is cheap (automata emptiness, matrix consistency, union-find) and tested elsewhere.
4. **Deterministic:** kernels are sequential over ordered collections; the orchestrator merges in a
   fixed priority order, and Verus proves the verdict does not depend on the schedule. That the pool
   finishes rests on the scheduler, which `loom` and `shuttle` test.

| Crate | Holds | Proof |
|---|---|---|
| `opentide-semantics` | the event model, traces, the MIR, `std`, alert generation, each language's reference semantics | specifications only, tested (section 17) |
| `opentide-check` | certificate formats, the checker, the evaluator | full; built first |
| `opentide-proof` | the parser of Verus's expression and proof syntax, the typechecker, contract to MIR | full; the editor's lossless tree is held to it and to `verus_syn` |
| `opentide-parse-check` | the tree checker, read from each language's grammar table | full |
| `opentide-mir` | the MIR and every language's lowering | full, against each reference semantics |
| `opentide-automata` | symbolic automata, the regex dialects (RE2, PCRE, Java, .NET, Lucene), counters, Aho–Corasick, transducers | full |
| `opentide-closure` | union-find with a proof forest, congruence closure | full |
| `opentide-dbm` | difference-bound matrices: zones, octagons, residues for bins | full |
| `opentide-arith` | exact rationals and rational intervals, Fourier–Motzkin, simplex, the Omega test, cardinalities and stars, quadratic forms and moment lemmas | full |
| `opentide-sat` | the CDCL core, its LRAT output, the RUP checker | full |
| `opentide-egraph` | an e-graph whose union-find keeps a proof forest, a fixed rule set named by lemma, extraction by a fixed cost | full: every merge is justified |
| `opentide-induct` | invariants from atoms, interval and octagon domains, k-induction, property-directed reachability, loop acceleration, the two-trace product | full |
| `opentide-fold` | the upper and lower plans of closed boxes, the five folds with a lemma per node, demand graphs, the case search and its cover, unfolding | full |
| `opentide-terms` | arenas, hash-consing, why-provenance | full |
| `opentide-values` | case mapping, domains, time zones, IP ranges, decoders, hashes, over tables generated from Unicode, the public suffix list and tzdb | full; the generators are tested against ICU, `psl` and `jiff` |
| `opentide-prover` | the orchestrator: a pool over vstd's threads and `RwLock`, budgets, the certificate cache, the prover and refuter race, the merge | full for safety; progress is tested |

Section 19 gives the order. Each crate lands with its tests, and the kernels may merge into fewer
crates.

**Build, and use mature crates as oracles.** Proved code can call only code Verus has specifications
for: `vstd` and other verified crates. Giving an outside crate a specification takes
`assume_specification`, which would make the whole crate trusted code; opentide allows it only for a
few `std` functions, in one module of `opentide-spec` (its ADR 0021). So the kernels are built, and
the mature crates check them in tests from a crate outside the workspace
(`tests/oracles/`), where `cargo deny`'s policy for what ships still holds:

| Need | Oracles in tests |
|---|---|
| strings | `regex-syntax`, `regex-automata`, `fancy-regex`, `pcre2`, `onig`; the Java and .NET engines out of process |
| field functions | `rustfst`, `fst` |
| keys | `ena`, `union-find` |
| counts, moments | `num-rational`, `num-bigint`, `z3`, `cvc5` |
| invariants | Z3's Spacer, Kind 2 |
| Boolean structure | `varisat`, CaDiCaL, with LRAT through `cake_lpr` |
| plans | `egg` 0.11 with the Archive of Formal Proofs' Equality Saturation Checker; `egglog` |
| values | `icu_casemap`, `unicode-normalization`, `chrono-tz`, `ipnet`, `encoding_rs`, `base64` |
| the language | `verus_syn` |
| the semantics | VeriMon, MonPoly, RTLola |
| orchestration | `loom`, `shuttle`, a `rayon` build |

If the verified e-graph proves too costly to build, `egg` MAY run out of process as untrusted search,
and the checker replays its explanations rule by rule, so the verdict stays `certified`.

### 17. Testing

Proofs show that the code meets its specifications. Tests show that the specifications mean what we
intend, and hold what no proof covers.

| Kind | Protects | How | Runs |
|---|---|---|---|
| Proof gates | every crate | Verus on every crate; `verify-scope --full`; verification-time budgets | every pull request |
| Specification tests | the semantics | `by (compute)` examples on small traces; sanity lemmas (`exact(B) <==> catches(B) && only(B)`); spec mutation, extending the nightly's spec-gap run | pull request; mutation nightly |
| Conformance fixtures | every implementation | the fixtures of section 15 | pull request, in both repositories |
| Kernel differentials | each kernel | the oracles of section 16 on generated inputs | seeds per pull request; nightly |
| End-to-end differentials | the whole prover | against a brute-force enumerator of every trace up to n events; the evaluator against VeriMon, MonPoly and RTLola; parallel against sequential, WebAssembly against native, byte for byte | small n per pull request; nightly |
| Fuzzing | crashes, hangs, wrong answers | new LibAFL targets with census-pinned generators: contract syntax, types, lowering, prover against the enumerator, mutated certificates, trace edges (equal timestamps, bin and run edges, missing fields, Unicode case, large counts), the MCP tools | nightly, rotating |
| Metamorphic tests | the prover's sensitivity | rewrites that keep meaning prove equivalent; every random trace on which a rule fails still fails after each fold, and no rule pair is refuted only above the size the folds give; rewrites that change it (a flipped operator, a window off by one, `contains_word` for `contains`) are refuted | nightly |
| Closed boxes | the bounds and the conditions | random plans with boxes at any position, against every answer on every small trace; a condition holds exactly on the answers that keep the obligation; contradictory assumptions planted in good contracts are all rejected. Each signature row names the vendor test that confirms it | small sizes per pull request; nightly |
| Budgets and determinism | termination, reproducibility | a larger budget never changes `proved` or `refuted`; the same certificate bytes on every OS | per pull request; nightly |
| Parse checks | the untrusted parsers and the grammar tables | every corpus query's tree is accepted, mutated trees are rejected, and a bounded ambiguity search finds no second tree | per pull request; ambiguity nightly |
| Mutation testing | the unverified glue | cargo-mutants on the parsers, command line, language server and MCP glue | nightly |
| Snapshots, census, benchmarks | the JSON contract and the catalogs | golden cases for `opentide prove --json`; every catalog entry has a profile row and a lowering; benchmarks on the 1,193 Sigma pairs, the 50 rules and the 2,579 Sentinel rules | pull request; benchmarks nightly |

Tests of the vendors' engines are not here: they are cases of opentide's test framework for log
injection and simulation, and each profile row names its case.

### 18. Security and confidentiality

- **A contract is data.** Rules come from shared packs and pull requests, so parsing, typing and
  proving run no code from them, open no connection and read no file outside the workspace. Every
  search has a step and a memory budget, and a rule that exhausts one gets `unknown(budget)`.
- **A changed library is a changed contract.** `--against` compares the definitions, summaries and
  bindings a contract resolves to, not its text, so an agent cannot weaken a contract through a
  library without `contract_weakened` naming it.
- **An attacker writes a model's prompt.** An LLM call in a rule reads command lines and user names, so
  its answer can be the attacker's. A proof that covers every answer covers that one.
- **A counterexample is a recipe for evasion.** Reports carry the rule's TLP, sharing never exports a
  verdict or a trace, and a report on a public repository prints codes and not traces unless the
  workspace allows it.
- **What is proved is what is deployed.** Labels and assertions are comments of the query's own
  language, sent unchanged, so a verdict binds to the hash of the deployed query (RFC 0034).

### 19. Adoption

Each phase is useful without the next:

| Phase | Ships | Done when |
|---|---|---|
| 1. Semantics and checker | `opentide-semantics`, `opentide-check`, the KQL, EQL and Sigma profiles | every fixture trace evaluates as expected and every corrupted certificate is rejected |
| 2. Rules with no contract | the lints of section 12; blocks proved equivalent to each other and to a past revision, for one-event tests (terms, automata, values, the SAT core, the parse check) | the 1,193 Sigma pairs give the spike's verdicts, certified |
| 3. Contracts | `rule::2.1`, `exact`, windows, sequences and the runs, keys, events and counts folds (closure, matrices, arithmetic); the language server, MCP tools and the skill | the contracts of the 50-rule study give their recorded verdicts |
| 4. State, statistics, plans and hints | the history fold, moments, e-graphs, the orchestrator; the SPL and ES\|QL lowerings, then the other languages | the two long rules give their eight defects, and the rules of Appendix C their verdicts |
| 5. Promotion | RFC 0039's environments may require `certified` | the share of `bounded` and `unknown` on public corpora is published per fragment |

A workspace opts in rule by rule. A rule with no contract gets the lints and the check that its
blocks agree, and an existing rule never fails validation for lacking one.

## Drawbacks

- **The semantics profiles are a trusted base the size of every vendor's documentation**, and vendors
  change behaviour without notice. Tests on each engine reduce this; no proof removes it. Vendor
  documentation is sometimes silent (what Kusto's base64 decoder does with text that is not base64) or
  contradicts itself (`parse` greediness).
- **The build is large.** Sixteen Verus crates, fifteen of them executable code proved in full, have
  little precedent in places (a CDCL core, an e-graph, a verified thread pool), and each language's
  semantics has to be written operator by operator. The checker comes first, so verdicts are
  certified early and say so while procedures are still being proved.
- **Verified concurrency is new ground.** The orchestrator's proof rests on vstd's specifications of
  threads and atomics, which join the trusted base, and it proves the pool safe, not that it
  finishes.
- **The event model and binding catalogs are a second trusted base.** The model is coarser than the
  platforms, which is why printed traces can show raw columns and bindings can be derived values.
- **Summaries are a third.** A data model's constraints or an ASIM parser change with a vendor's
  release. Summaries carry versions, and coverage names the summary each node used.
- **A proof can lend authority to a wrong contract.** An agent writes the contract, and one that
  misreads the attack is proved as readily as a right one. Near misses, the English reading and
  `contract_restates_query` put the question in front of a person; they do not answer it.
- **The language is undecidable in general.** The methods of section 10 widen what is proved and do not
  change that. Formulas outside every fragment get `bounded(k)` or
  `unknown`, with the fragment and the open sub-goal named. Hints split many into decided pieces.
- **Hints are proof text that a reviewer may not follow.** They cannot make a false obligation pass
  and an unused one is flagged, but a rule that needs many hints marks a fragment the procedures miss.
  Counting hints by fragment says what to build next.
- **Shortest traces are minimal rather than realistic.** Model axioms prune impossible ones, but some
  will look odd.
- **`fidelity` and `accept` can paper over a weak rule.** Both appear in every report, an exclusion
  must sit inside a declared false positive, and `accept` never accepts a refutation.
- **A new language, model and command** are more surface to document and maintain.

## Alternatives

**Instead of proofs**

- **Tests by example, or monitoring real alerts.** Both are blind to the trace nobody wrote or
  produced, which is where detection rules fail. They stay, for what proofs cannot reach.
- **Lints only.** They find known mistakes and cannot say that a query does what it should. They stay
  for facts about the file, which need no authoring.
- **A trusted query as the specification.** Equivalence inherits that query's quirks and cannot state
  soundness. It stays available as `--same-as`.

**Another engine**

- **An SMT solver** (Z3, cvc5, or OxiZ in pure Rust). It is broad, but Z3 and cvc5 are C++ behind FFI
  or a large WebAssembly build, they stop by the clock and vary across versions, fuzzing keeps finding
  wrong answers in their string theories, and none is code Verus can verify. The fragments rules need
  are decided faster by specialised procedures. One stays possible as untrusted search.
- **An LCF-style kernel**, as in HOL Light. It is the strongest separation, but every procedure would
  build its proof step by step at kernel speed. Checking certificates gives the same trust.
- **Linking mature crates into proved code** (`regex-automata`, `egg`, `varisat`). It is faster to
  build, but each becomes trusted code the size of a library. They serve as oracles.
- **Leaving parts unverified behind the checker.** An unverified orchestrator could not forge a
  verdict, but it could lose one or answer differently by schedule. A verified parser per language
  would be stronger still, but grammars follow vendors; one proved tree checker covers them all.
- **Trusting a closed box's documentation, or sampling it.** "Error under 1%" and "same input, same
  answer" are true on average and false for an attacker, and samples say nothing about the next answer.
  Both would hide an assumption inside a `proved`. They belong in `assume`, where the verdict says so.
- **Verus's own `assume` and `admit` in hints.** They close any goal, the obligation included, and an
  agent under pressure to pass would find them. An assumption here can only describe one call of one
  function.
- **Bounded search alone for stateful and negated rules.** It is far less to build, and it finds most
  real bugs. But "no counterexample up to 24 events" says nothing about the 25th, and thresholds in the
  hundreds are out of its reach. It stays as the last resort.
- **An existing model checker** (Kind 2, Z3's Spacer) for running state. They are strong, but they bring
  an SMT solver and none is verified. The algorithms are used, the tools are oracles in tests.

**Another language**

- **A syntax of our own, MFOTL's, or Sigma's.** The first has no outside parser to hold it, the second
  is unreadable for most reviewers, and the third brings Sigma's semantics and little beyond its
  correlation rules. MFOTL stays the meaning.
- **Whole Verus or Dafny, or Creusot's Pearlite.** Authors would write types and executable items, and
  none has windows, sequences or alerts. Pearlite lacks `<==>` and `is`, and opentide
  already verifies 28 crates with Verus, so one logic serves the contracts, their semantics and the
  checker.
- **One Verus block in a string.** It would drop YAML's traps, but diagnostics, diffs, waivers and hints would lose the entry
  they attach to, and a name would need `spec fn` in front of it.
- **Every formula in a `|` block.** Safe with nothing to check, and a line longer for each definition. Refusing the values
  YAML would change is as safe.
- **Keyed YAML forms.** They read well for simple shapes, but every new shape needs a keyword, and they
  cannot say where an alert's value came from or how two traces relate.

**Another place or form**

- **Obligations on the objective's requirement.** One statement would serve every rule, but what needs
  proving is each implementation, and requirements should stay conceptual. Shared definitions go in
  libraries.
- **Witness files beside the rule.** They are redundant once a proof covers every trace a witness could
  pin. The prover prints them.
- **No hints, or Verus's whole proof language.** Without hints, an obligation outside the fragments
  stays undecided even where an agent could split it. With everything, triggers and `tracked` state
  would steer a solver this engine does not have.
- **An existing IR** (DataFusion, Polars, Substrait, PRQL's RQ, Materialize). None carries term
  matching, per-operator case folding, vendor regex dialects, vendor windows or alert semantics.
  DataFusion and Polars bring Arrow, and Materialize is under the Business Source License. The MIR
  borrows their shapes.

## Unresolved questions

1. Renaming `signals` to `requirements`: a separate RFC amending RFC 0012 and the objective model
   together, before `rule::2.0` ships, so the word changes once.
2. Whether any obligation that real rules need falls outside the engine's fragments. Counting
   `unknown(fragment)` verdicts on public corpora decides whether an outside solver is ever needed.
3. Which of RFC 0039's environments accept `checked` trust or an `accept`.
4. Whether certificates are only cached, or also committed beside the deployment state, so the
   explorer can show proved coverage by checking rather than searching.
5. Whether fidelity entries can be scoped to tenants, as exclusions can.
6. Which fields ECS lacks get `tide.*` names, and whether OCSF names are accepted as aliases.
7. Whether summary catalogs for CIM and ASIM are bundled or generated from the vendors' apps, and who
   keeps them current.
8. Engine facts that need tests before verdicts rest on them: Splunk's subsearch, `join` and `sort`
   caps; ES|QL's default `LIMIT`; where Kusto's `dcount` is exact; whether Splunk
   runs `rex` with PCRE's just-in-time compiler, which counts its step limits differently; what
   `COMPLETION` returns when a call fails; whether Kibana applies a rule's
   timestamp override to ES|QL rules; which fields an EQL sequence's alert keeps when its events
   disagree.
9. The bound k and budgets per obligation in the command line, the language server and the browser.
10. Licensing of ArgFuscator-derived data, or a permissive model catalog of our own.
11. Whether the test framework takes a printed counterexample as its events directly, so a trace
    worth keeping moves there in one step.
12. Which semantics profiles follow KQL, EQL and Sigma (SPL and ES|QL cover most of the rest), and
    which platform behaviours to test first.
13. Whether the browser build gets threads: it needs a verified pool over Web Workers, or stays on one
    worker within the targets.
14. How often a real rule stops a fold (a cyclic demand graph, several sliding widths in one condition),
    and whether those rules need more than a bound.
15. How the query inside ES|QL's `KQL()` and `QSTR()` is parsed. opentide does not read it yet
    ([opentide#4475](https://github.com/opentidehq/opentide/issues/4475)); `KQL()` needs Elasticsearch's
    precedence, not Kibana's, and 59 census rules use it.
16. How the e-graph's explanations record a conditional rewrite's side conditions for the checker.
17. Which grammars a precedence table cannot state exactly (SPL's free-form command arguments,
    Lucene's implicit operators, KQL keywords that are also names), and whether the parse check gets
    a richer table or answers `unknown` on those constructs.
18. Whether copyleft monitors (MonPoly) and the Java and .NET regex engines are acceptable as nightly
    oracles run as outside tools.

19. How often a real rule's condition on a closed box is short enough to read, and what the report
    shows when it is not.
20. Whether rules need assumptions that relate two calls ("a larger spike scores higher"). They would
    need a stronger proof of consistency.
21. The scale of the score of `series_decompose_anomalies`, which one run on a cluster settles.

## Future possibilities

- Workspace analysis: rules that subsume, shadow or duplicate one another.
- Proved translation between platforms, accepted only with a certified `proved` verdict.
- Alert-of-alert and risk-based rules proved from the contracts of the rules they consume.
- Model counting over the automata, to say how much broader one rule is than another.
- Importing ATT&CK detection strategies as objectives and their analytics as requirements.

## Evidence

Six scratch spikes in pure Rust, a 50-rule study, a bench of every catalog entry and two long rules
worked by hand support this design. The spikes are scratch code, not part of opentide. Nothing ran
on a tenant.

| Study | Result |
|---|---|
| One-event logic | 1,071 of 1,193 SigmaHQ rules proved equivalent to the KQL pySigma generates; 50 refuted by real dialect and backend differences; 67 of 70 planted KQL mistakes caught; 3.1 ms median; built to 1.3 MB of WebAssembly |
| Windows and sequences | every classic pitfall (a burst across a bin, `>` against `>=`, inclusive `maxspan`, `until`, a missing key, equal timestamps) found with a trace of at most three events in under 4 ms; four bugs in pySigma's EQL correlation backend |
| Whole queries | 2,579 Sentinel rules censused; six real rules with joins, parsing and subqueries checked against contracts written from their own descriptions, and all six refuted, each with a replayed trace |
| Robustness | 1,193 rules against seven evasion classes; 440 evaded by a renamed binary; 3 of 4 sampled rename evasions and 4 of 5 caret evasions confirmed real by hand |
| Behaviour | 13% to 39% of the rules in each SIEM corpus decide an alert from more than one event (13,800 rules across Elastic, Sentinel, Splunk, Chronicle, Panther, SigmaHQ and Falco) |
| Long queries | 5,453 rules (SPL 2,261, ES\|QL 613, KQL 2,579) parsed after macro expansion; with summaries, the share keeping a node nothing can model is 1.6% in SPL, 1.8% in KQL and 3.9% in ES\|QL; 50 rules (0.9%) are truly opaque |
| Language bench | every entry of the SPL, KQL, ES\|QL and EQL catalogs (1,616) and 677 entries of the other ten languages classified by how it lowers; weighted by real use, 90.2% exact and 0.15% opaque. It also found two gaps in opentide: the query inside ES\|QL's `KQL()` is never read ([opentide#4475](https://github.com/opentidehq/opentide/issues/4475)), and SPL's catalog has no rows for several commands' options ([opentide#4476](https://github.com/opentidehq/opentide/issues/4476)) |
| 50 rules | contracts written for 50 public rules across all 14 platforms; with this language, a median contract of about 10 lines, 15% of its rule file (largest 19), estimated from the final rewrite; eight bugs in the public rules found by writing them |
| Two long rules | Splunk's 246-line "HTTP Base64 Activity With JVM Errors" and Elastic's 144-line ES\|QL "Entra ID Sign-in Brute Force Attempted (Microsoft 365)" lowered by hand with no opaque node, with contracts of 24 and 18 lines and eight defects found |
| Syntax | every formula and proof block in this RFC parses with `verus_syn` 0.0.0-2026-12-06-0432, once a keyword after a dot is written as a raw identifier |
| Agents writing contracts | six agents each wrote contracts for eight rules from a reference alone, with no checker: two from a longer reference with the options this RFC drops, four from the page in Appendix A.0, two of those on rules the page was not adjusted to. All 48 files parsed. With the longer reference, both agents read "within 5 minutes of the last failure" as the whole attack, neither could limit a waiver to one platform, and both compared the list `event.type` with `==`. No writer on the short page did any of these; one still keyed a reset on the wrong account. A small sample, read by the design's author |
| YAML and formulas | opentide's YAML parser (saphyr 0.4.1) turned `!present(x) && y` into `y`, and cut a two-line formula at a `//` comment, and Verus's parser accepted both results |
| Counting patterns | on 4,188 small traces, counting occurrences that share no event always gave the largest possible count, and adding an event never lowered it. Counting by last event took one burst of seven failures for three bursts of five |
| Complex rules, by fold | multi-event rules sorted by the hardest construct their text uses. Sentinel, 922: 318 need no absence, 468 keep a witness for one, 85 counting, 10 statistics, 10 state, 31 opaque. ES\|QL, 273: 65, 137, 63, 0, 0, 8. Splunk, 206: 14, 69, 37, 43, 38, 5. It reads constructs, not verdicts |
| The events fold | 1,800 random pairs of small rules with absence, "at most n" and latest rows, each compared on every trace over 12 possible events: 1,982 refuted directions, none whose shortest trace was above the computed size, 455 exactly at it |
| The runs fold | 238,480 random traces of 2,981 rule pairs whose suppression groups by the contract's key: `catches` with and without suppression never disagreed. An allowance for any recent alert of the key, instead of for the alert that was dropped, would break the fold: a rule with no absence then needs a third event to fail |
| Folds composed | 4,000 random pairs of rules that count events with no later success, per account or across accounts, in sliding or tumbling windows: 4,534 refuted directions, none above the size the folds give together, 460 exactly at it |
| Sliding windows | the covering lemma agreed with an exact optimum on all 180 pairs of widths and thresholds tried. With two sliding windows in one condition, the distinct times a counterexample needs grew from 4 to 9 as the counts grew, so that shape is not claimed complete |
| Running state | the invariants for a `streamstats` count and a `row_window_session` rule found from the rules' own comparisons in under 1 s, each checked initial, inductive and sufficient; a false claim about the session's length refuted with a trace of six events. Z3 stood in for the engine |
| Closed boxes | 131,593 random plans with one to three boxes, each on all 4,096 small traces and under every answer: the result always lay between the two bounds, and every verdict read off them matched the one from trying every answer |
| A published anomaly formula | `series_decompose_anomalies` from Microsoft's description, assuming the score's scale, in exact integer arithmetic over every real-valued series and every season it may detect. Hourly totals over 13 or 14 days, score 5: a spike in the last 24 hours always alerts from 63 times the busiest other hour; score 1.5: from 25 times; 7 days, score 2.5: from 37 times. 14 daily totals, score 5: a last-day spike of 50 times or more never alerts. A separate floating-point version, searching for exceptions on 43,676 series, found none, and spikes of up to 13 times that are missed |
| Percentiles as counts | on every group of up to seven small values, comparing the nearest-rank percentile with a number agreed with the count in all 44,296 cases, and the two counts of a rank error held in all 37,860 |
| Boxes in public rules | of 12 Elastic rules that call an LLM, 10 filter on its answer, 8 of them cut their rows with an unordered `LIMIT` of 10 or 50 first, and 2 keep a row whose call failed. Of 26 Sentinel rules on `series_decompose_anomalies`, 6 are refuted whatever it answers (14 below) |
| Distinct counts | 95 of 153 Sentinel and 150 of 178 ES\|QL rules with an estimated distinct count compare it only with fixed numbers below 1,000. In a HyperLogLog of 16,384 registers, 3,805 values chosen for where they hash were counted as 16 |
| Regex limits | 364 of the 377 `rex` patterns in Splunk's security_content, each run on an event made to match it: under Splunk's documented limits, a longer event made 7 patterns in 6 rules extract nothing in PCRE2's interpreter. The four of them run again with its just-in-time compiler still matched |
| Outlier baselines | 32 rules of Splunk's security_content (30 in production) compare a row with mean + k·σ of a set that holds the row. At k = 3 (29 rules) no value can alert among fewer than 11 rows |
| Replays | no replayed counterexample, out of more than 11,500, disagreed with the separately written evaluator |

Bugs in public rules that writing their contracts exposed, each confirmed by reading the query against
its vendor's documentation, none run on a tenant and none reported upstream yet:

1. Defender, Qakbot discovery activities: the tool tests read the parent's command line, so the rule
   cannot fire on the behaviour it names.
2. Splunk, AWS console login from a new country: "new country" means a first login from that address
   in 24 hours; countries are never compared.
3. Google SecOps, Entra ID app permission change on a watchlist: the list is read only in
   `outcome:`, so every successful permission update alerts.
4. Google SecOps, network connection first seen in the past day: 10.0.0.0/24 and 172.16.0.0/20
   stand in for 10.0.0.0/8 and 172.16.0.0/12.
5. Sentinel, authentication from a new country: `ipv4_lookup` receives one JSON array as a string,
   so Azure's ranges are never excluded.
6. Google SecOps, encoded PowerShell: on `-EncodedCommand` the capture is `odedCommand`.
7. SentinelOne STAR, NTDS Util: the `mklink.exe` branch can never match; `mklink` is a `cmd.exe`
   built-in.
8. CrowdStrike, failed logon thresholding: `failCount` for `FailCount`, so the rate is always empty.

Defects the methods of section 10 found, replayed in a scratch model of each query, with the same
caveats:

9. Sentinel, multiple authentication failures followed by a success: failures and the logon in one
   ten-minute bin never alert, and another account's logon in between hides a slower attack
   (Appendix C.4).
10. Sentinel, Dataverse new user agent: `arg_max(ClientIp, TimeGenerated)` has its arguments swapped,
    so `LatestIP` is the greatest address as text, not the latest (Appendix C.5).
11. Splunk, high frequency copy of files in a network share, and 28 other rules at three deviations:
    the outlier is part of its own baseline (Appendix C.3).
12. Sentinel, Palo Alto and ASIM beaconing: the gap is measured to the source's next connection to any
    destination, so one unrelated request after each beacon hides it.
13. Sentinel, Azure portal brute force: with no sign-in history, an account needs 26 failures and not
    the ten the rule states.
14. Sentinel, time series anomaly for traffic volume, and five others: the series stops at midnight
    yesterday, and only hours after `ago(2d)` are kept, so a daily run at 05:00 never reads the first
    six hours of any day (Appendix C.8).
15. Splunk, randomly generated Windows service name: `ut_shannon > 3` cannot hold for a name of eight
    characters or fewer, and Impacket's psexec uses four.
16. Splunk, potential password in username: it accepts names from eight characters, and the same
    threshold means that none of eight can alert.
17. Elastic, correlated alerts on similar user identities: alerts two minutes apart in different
    five-minute bins are never compared, whatever the model would say.
18. Sentinel, excessive NXDOMAIN DNS queries, and five others (rare client with a high reverse DNS count,
    potential DGA, DNS queries with multiple errors, anomaly in network session traffic, port misuse): a
    score of 5 over 14 daily totals. A spike on the last day of 50 times every other day or more never
    reaches it, assuming the score's scale (Appendix C.8).

## References

**Software engineering**

- E. W. Dijkstra, [Notes on Structured Programming](https://www.cs.utexas.edu/~EWD/ewd02xx/EWD249.PDF) (EWD249, 1970).
- N. Rungta, [A Billion SMT Queries a Day](https://doi.org/10.1007/978-3-031-13185-1_1) (CAV 2022); [IAM Access Analyzer and Zelkova](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-concepts.html); [Zelkova](https://cs.utexas.edu/~hunt/FMCAD/FMCAD18/papers/paper3.pdf) (FMCAD 2018).
- C. Disselkoen et al., [How We Built Cedar: A Verification-Guided Approach](https://arxiv.org/abs/2407.01688) (FSE 2024).
- X. Yang, Y. Chen, E. Eide and J. Regehr, [Finding and Understanding Bugs in C Compilers](https://www-old.cs.utah.edu/~regehr/papers/pldi11-preprint.pdf) (PLDI 2011).
- A. Pnueli, M. Siegel and E. Singerman, Translation Validation (TACAS 1998); G. Necula, Translation Validation for an Optimizing Compiler (PLDI 2000); G. Necula, Proof-Carrying Code (POPL 1997).
- [cake_lpr](https://github.com/tanyongkiam/cake_lpr); [a Verus-verified LRAT checker for untrusted solvers](https://arxiv.org/abs/2611.28704) (2026).
- D. Distefano, M. Fähndrich, F. Logozzo and P. O'Hearn, [Scaling Static Analyses at Facebook](https://cacm.acm.org/magazines/2019/8/238344-scaling-static-analyses-at-facebook/pdf) (CACM 2019).
- Z. Zhong, A. Raghunathan and N. Carlini, [ImpossibleBench](https://arxiv.org/abs/2510.20270) (2025).
- S. Bursuc et al., [A benchmark for vericoding](https://arxiv.org/abs/2509.22908) (2025).
- [Verus](https://verus-lang.github.io/verus/guide/), [verus_syn](https://crates.io/crates/verus_syn), [Dafny](https://dafny.org/latest/DafnyRef/DafnyRef), [SPARK contracts](https://docs.adacore.com/spark2014-docs/html/ug/en/source/subprogram_contracts.html), [ACSL](https://frama-c.com/html/acsl.html), [Creusot](https://github.com/creusot-rs/creusot).

**Detection engineering**

- G. Prelipcean and C. Dima, [Bridging Threat Models and Detections: Formal Verification via CADP](https://arxiv.org/abs/2509.13035) (FROM 2025): attack trees checked against rules in a language of their own. The nearest work we found; it does not read vendor queries.
- [CardinalOps, 2025 state of SIEM detection risk](https://betanews.com/2025/06/05/enterprise-siems-are-detecting-only-21-percent-of-threat-techniques), as reported.
- [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/) (MITRE CTID); [Uetz et al., USENIX Security 2024](https://arxiv.org/abs/2311.10197); [Windows command-line obfuscation](https://www.wietzebeukema.nl/blog/bypassing-detections-with-command-line-obfuscation).
- [Sigma correlation rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md), [EQL syntax](https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax), [ES|QL commands](https://www.elastic.co/guide/en/elasticsearch/reference/current/esql-commands.html), [Kusto `sort`](https://learn.microsoft.com/en-us/kusto/query/sort-operator), [`row_window_session`](https://learn.microsoft.com/en-us/kusto/query/row-window-session-function), [`arg_max`](https://learn.microsoft.com/en-us/kusto/query/arg-max-aggregation-function) and [`scan`](https://learn.microsoft.com/en-us/kusto/query/scan-operator), [Splunk statistical functions](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/CommonStatsFunctions), [Kusto join flavours](https://learn.microsoft.com/kusto/query/join-innerunique), [base64_decode_tostring](https://learn.microsoft.com/en-us/kusto/query/base64-decode-tostring-function), [Sentinel ingestion delay](https://learn.microsoft.com/azure/sentinel/ingestion-delay), [Elastic alert suppression](https://www.elastic.co/guide/en/security/current/alert-suppression.html), [YARA-L 2.0](https://cloud.google.com/chronicle/docs/detection/yara-l-2-0-syntax), [ECS](https://www.elastic.co/guide/en/ecs/current/index.html), [event 4657](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4657), [event 4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688), [Sentinel scheduled rules](https://learn.microsoft.com/azure/sentinel/scheduled-rules-overview).

**Logic, decision procedures and certificates**

- MFOTL: [Basin et al., a retrospective](https://traytel.bitbucket.io/papers/atva23-retrospective/retrospective.pdf); [VeriMon](https://www.isa-afp.org/entries/MFODL_Monitor_Optimized.html); [RTLola](https://arxiv.org/abs/1711.03829).
- Strings and automata: [symbolic automata and transducers](https://www.microsoft.com/en-us/research/wp-content/uploads/2017/05/cav17tutorial.pdf); [OSTRICH](https://arxiv.org/abs/2111.04298) (POPL 2022); [Z3-Noodler](https://github.com/VeriFIT/z3-noodler); Bonchi and Pous, [bisimulations up to congruence](https://hal.archives-ouvertes.fr/hal-00639716) (POPL 2013); De Wulf, Doyen, Henzinger and Raskin, antichains (CAV 2006); Turoňová et al., counting-set automata (OOPSLA 2020); Schulz and Mihov, [Levenshtein automata](https://doi.org/10.1007/s10032-002-0082-8) (IJDAR 2002).
- Time and state: Wimmer and von Mutius, verified certification of timed-automata reachability (TACAS 2020); Sheeran, Singh and Stålmarck, k-induction (FMCAD 2000); Miné, the octagon domain (2006); [MTL over finite timed words](https://people.mpi-sws.org/~joel/publications/mtlfinitewords07abs.html).
- Invariants: C. Flanagan and K. R. M. Leino, Houdini, an annotation assistant for ESC/Java (FME 2001); A. Bradley, SAT-based model checking without unrolling (VMCAI 2011); A. Mebsout and C. Tinelli, Proof certificates for SMT-based model checkers (FMCAD 2016); M. Bozga, R. Iosif and F. Konečný, Fast acceleration of ultimately periodic relations (CAV 2010); E. Alevizos, A. Artikis and G. Paliouras, [symbolic register automata for complex event recognition](https://arxiv.org/abs/2407.02884) (PVLDB 2024).
- Counting and statistics: V. Kuncak, H. H. Nguyen and M. Rinard, Deciding Boolean algebra with Presburger arithmetic (JAR 2006); R. Piskac and V. Kuncak, Linear arithmetic with stars (CAV 2008); H. Ding et al., [Proving query equivalence using linear integer arithmetic](https://doi.org/10.1145/3626768) (SQLSolver, PACMMOD 2023); J. Harrison, Verifying nonlinear real formulas via sums of squares (TPHOLs 2007).
- Plans and SQL: [egg](https://egraphs-good.github.io/) (POPL 2021) and the [Equality Saturation Checker](https://isa-afp.org/entries/Equality_Saturation_Checker.html); Nieuwenhuis and Oliveras, proof-producing congruence closure (RTA 2005); [VeriEQL](https://arxiv.org/abs/2403.03193), [QED](https://vldb.org/pvldb/vol17/p3602-wang.pdf), [SPES](https://arxiv.org/abs/2004.00481v2); Materialize's [MirRelationExpr](https://dev.materialize.com/api/rust/mz_expr/enum.MirRelationExpr.html), PRQL's [RQ](https://docs.rs/prqlc/latest/prqlc/ir/rq/enum.Transform.html), [rsigma-ir](https://docs.rs/rsigma-ir/latest/rsigma_ir/); DBSP (Budiu et al., VLDB 2023).
- Folding (small models, cutoffs, abstraction) and coverage: E. A. Emerson and K. Namjoshi, Reasoning about rings (POPL 1995); O. Padon, G. Losa, M. Sagiv and S. Shoham, [Paxos made EPR](https://arxiv.org/abs/1710.07191) (OOPSLA 2017); Y. Ge and L. de Moura, Complete instantiation for quantified formulas (CAV 2009); A. Chandra and P. Merlin, Optimal implementation of conjunctive queries (STOC 1977); A. Klug, On conjunctive queries containing inequalities (JACM 1988); R. Alur and D. Dill, A theory of timed automata (TCS 1994); R. Alur, L. Fix and T. Henzinger, Event-clock automata (TCS 1999); J. Chilenski and S. Miller, Applicability of modified condition/decision coverage to software testing (Software Engineering Journal 1994).
- Provenance: [provenance semirings](https://www.cs.ucdavis.edu/~green/papers/pods07.pdf) (PODS 2007); Buneman, Khanna and Tan, Why and Where (ICDT 2001).
- Parsing: Jourdan, Pottier and Leroy, validating LR(1) parsers (ESOP 2012).
- Witnesses and waivers: [SV-COMP witnesses](https://gitlab.com/sosy-lab/benchmarking/sv-witnesses); [Rust's `expect` attribute](https://doc.rust-lang.org/reference/attributes/diagnostics.html); [CodeQL models as data](https://codeql.github.com/docs/codeql-language-guides/customizing-library-models-for-java-and-kotlin/).
- Implementation and testing: [cargo-verus-mutants](https://crates.io/crates/cargo-verus-mutants), [LibAFL](https://github.com/AFLplusplus/LibAFL), [loom](https://crates.io/crates/loom), [shuttle](https://crates.io/crates/shuttle), [regex-automata](https://crates.io/crates/regex-automata), [varisat](https://crates.io/crates/varisat), [rustfst](https://crates.io/crates/rustfst), [ena](https://crates.io/crates/ena).

- Closed boxes and limits: P. Godefroid, A. Nori, S. Rajamani and S. Tetali, [Compositional may-must program analysis](https://microsoft.com/en-us/research/wp-content/uploads/2016/02/smash.pdf) (POPL 2010); A. Albarghouthi, I. Dillig and A. Gurfinkel, [Maximal specification synthesis](https://doi.org/10.1145/2914770.2837628) (POPL 2016); E. Polgreen, A. Reynolds and S. Seshia, [Satisfiability and synthesis modulo oracles](https://arxiv.org/abs/2107.13477) (VMCAI 2022); A. Cimatti et al., [Incremental linearization](https://arxiv.org/abs/1801.08723) (TOCL 2018); S. Gao, S. Kong and E. Clarke, [Proof generation from delta-decisions](https://arxiv.org/abs/1409.6414) (2014); P. Reviriego, J. Adell and D. Ting, [HyperLogLog under attack](https://arxiv.org/abs/2011.10355) (2020); T. Neumann and A. Kemper, [Unnesting arbitrary queries](https://dl.gi.de/items/137d6917-d8fe-43aa-940b-e27da7c01625/full) (BTW 2015).
- Vendor functions: [`series_decompose_anomalies`](https://learn.microsoft.com/en-us/kusto/query/series-decompose-anomalies-function), [`dcount`](https://learn.microsoft.com/en-us/kusto/query/dcount-aggregation-function) and [percentiles](https://learn.microsoft.com/en-us/kusto/query/percentiles-aggregation-function) in KQL; [`COUNT_DISTINCT`](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/aggregation-functions/count_distinct), [composite aggregations](https://www.elastic.co/docs/reference/aggregations/search-aggregations-bucket-composite-aggregation) and [EQL's sequence matches](https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax); CrowdStrike's [`selfJoinFilter`](https://library.humio.com/crowdstrike-query-language/functions-selfjoinfilter.html), [`groupBy`](https://library.humio.com/crowdstrike-query-language/functions-groupby.html) and [rule limits](https://developer.crowdstrike.com/ngsiem/limits/); SentinelOne's [PowerQuery references](https://github.com/Sentinel-One/ai-siem); YARA-L's [metrics](https://docs.cloud.google.com/chronicle/docs/detection/metrics-functions) and [detection limits](https://docs.cloud.google.com/chronicle/docs/detection/detection-limits); Datadog's [anomaly](https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/anomaly/) and [impossible travel](https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/impossible_travel/) rules; [Exabeam correlation rules](https://docs.exabeam.com/threat-detection-management/correlation-rules); [LEQL](https://docs.rapid7.com/insightidr/components-for-building-a-query/); [Falco's fields](https://falco.org/docs/reference/rules/supported-fields/); [YARA-X's undefined values](https://virustotal.github.io/yara-x/docs/writing_rules/undefined-values/).
- Vendor limits: [Splunk `limits.conf`](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/9.1/configuration-file-reference/9.1.9-configuration-file-reference/limits.conf) and [`map`](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.1/search-commands/map), [ES|QL `COMPLETION`](https://www.elastic.co/docs/reference/query-languages/esql/commands/completion), [Kusto `dcount`](https://learn.microsoft.com/en-us/azure/kusto/query/dcount-aggfunction).

**opentide**

- RFC 0012 revision 6 (`rule::2.0`); [opentidehq/opentide#4103](https://github.com/opentidehq/opentide/pull/4103), the Sigma engine; [opentidehq/specifications#225](https://github.com/opentidehq/specifications/pull/225), RFC 0036.

## Appendix A: the proof language

The normative text of `specs/contracts.md`. Its sections are cited as A.0 to A.12, and "section N"
means a section of this RFC's detailed design.

### A.0 The language on one page

What an agent reads first: the resource `opentide://contracts/card` is this section and the names of the
methods in A.3. A.1 to A.11 are the precise rules, and win where the two differ.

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
  same key, or that a platform's alert cap cut (A.5 has the full list). `.strict()` drops these allowances.
- `exact(B).robust_to(rename(process.executable))` holds under an evasion too: `rename`, `option_chars`, `ps_abbrev`,
  `whitespace`, `cmd_insert`, `append_arg`, `path_alias`.

Four checks come free with every contract, so never write them: every platform block meets every
obligation, every entity an alert maps comes from an event behind it, every behaviour can happen, and every
exclusion removes only what a declared false positive explains. Whether fields exist and whether the schedule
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

### A.1 Where a contract lives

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
    context:                           # inputs the rule reads but does not own (A.8)
      NAME: TYPE
    requires:
      - FORMULA
    assume:                            # what a closed box, estimate or engine choice answers (A.8.1)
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
    proof:                             # hints, written by agents (A.11)
      lemmas:
        NAME(x, y): FORMULA            # proved for every x and y, then a fact
      by:
        OBLIGATION: |                  # an ensures entry's text, or an implied obligation's name
          STATEMENTS                   # Verus proof statements
      invariants:
        LABEL: FORMULA                 # over `s`, one key's state at a stateful node
  detection:
    PLATFORM:
      query: |
        ...  // @label: LABEL          # names the rows this line outputs
        ...  // @assert: FORMULA       # an obligation about those rows
        ...  // @tuning: NAME          # an exclusion, and the false positive it tunes
      contract:                        # only for what the query cannot say in a comment
        labels: { LABEL: CLAUSE }
        asserts: { LABEL: FORMULA }
        tuning: { NAME: CLAUSE }
        bindings: { NAME: SOURCE }     # what each context input is here (A.8)
        summaries: { NAME: SUMMARY }   # what a macro or function means here (A.8)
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
  some obligations are implied and never written (A.5).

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

### A.2 Values

A **trace** is a finite sequence of events with an end time; timestamps never decrease along it,
and equal timestamps keep their order. Events follow the **Tide event model** (A.2.1).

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
| context inputs | A.8 | lookups, lists, entity facts, models and baselines, by name |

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

#### A.2.1 The Tide event model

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

### A.3 Expressions and formulas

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

Every formula in this document's examples parses with `verus_syn` 0.0.0-2026-12-06-0432, Verus's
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

### A.4 The standard library

Every combinator is a definition in `std`, written in the language itself; the prover recognises
each one and decides it with a procedure of its own (section 10). There is one way to say each thing, and an
option means the same on every combinator that takes it.

| Combinator | Holds when | An occurrence `o` is |
|---|---|---|
| `f(e): FORMULA` | an event passes | the event |
| `sequence(A, B, ...)` | the steps occur in order. Equal timestamps count as in order either way (A.5) | the steps, by name |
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
| `exact(B)`, `catches(B)`, `only(B)`; `.by(k)`, `.strict()` | A.5; the key defaults to B's `by` |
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

### A.5 Obligations

An `ensures` entry holds when its formula is true on every trace that meets `requires`, in every
environment (section 8), on every platform block of the rule.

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
lists each with its verdict like any other:

- **Every block.** Each obligation is proved for every platform block of the rule, so two blocks that
  meet one contract agree up to the allowances they report.
- **Alert provenance.** Every entity an alert maps (Host, Account, Process, File, IP, URL, ...) is
  read, through the block's binding catalog, from an event behind the alert in the matching role, or
  is a constant of the query. An alert that names an account no event behind it carries is refuted, and
  so is one whose single-valued entities never appear together in one occurrence.
  `carries` states the stronger fact: which event it comes from.
- **Non-vacuity.** Every behaviour and every obligation's premise can hold: the prover prints an
  example for each (A.7), and `contract_vacuous` reports one that cannot.
- **Tuning.** Every exclusion falls inside the false positive it names (below).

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
`// @tuning: build agents`, or in the block's `contract.tuning` in languages with no comments (A.6). The prover checks that every row the
labelled operator removes passes that false positive's `when`, else `exclusion_undeclared` with the trace the exclusion hides; `catches` then holds modulo
that `when`. An RFC 0025 exclusion entry in the rule names its false positive the same way; one in
`exclusions.toml` is a tenant's, and is reported beside that tenant's verdict.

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

### A.6 Assertions and labels inside a query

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

### A.7 Witnesses

Witnesses are concrete traces with their outcome. They are output, never input: nothing is stored
beside the rule or inside it. For every behaviour, the prover prints an **example**, a shortest
trace on which it holds, and its **near misses**, one per condition (section 8), so a reviewer sees what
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

### A.8 Context and summaries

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
something about it (A.8.1). `maintained_by` links an input to the rule that keeps it, so the two are proved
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

#### A.8.1 Assumptions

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

### A.9 Verdicts

| Verdict | Means |
|---|---|
| `proved` | holds for every trace that meets `requires`, in every environment, outside the declared blind spots and false positives |
| `refuted` | a counterexample trace (a pair for relational obligations) and the tenant's data, run by the verified evaluator and printed; it fails whatever the engine chooses and a closed box answers |
| `bounded(k)` | no counterexample with at most k events; `vacuous` when k is below what the formula needs |
| `depends(NODE)` | on one trace, holds for some of the engine's choices, or a closed box's answers, and fails for others; two that differ are printed, with a condition under which it is proved |
| `unknown(reason)` | a budget, or a formula outside every fold and procedure |
| `unsupported` | the platform has no semantics for the check; never a pass |

`proved` and `refuted` are followed by `assuming NAME, …` when the verdict needs an assumption or a
profile row no vendor test has confirmed. In JSON it is `"assuming": [{"of", "source", "edge"}]`, and
the verdict's own name does not change.

Every report starts with coverage: each node of the deployed query, how it was modelled (`exact`,
`bounded`, `nondeterministic`, `closed box`, or `no effect on firing`), its lineage
for the columns an obligation reads, and the macro or function it came from. A waiver is shown
beside the verdict it accepts.

Every verdict but `unknown` and `unsupported` also carries its trust (section 11): `certified` when
the Verus-verified checker accepted its certificate, `checked` when an unverified checker accepted it, and `unchecked` when no certificate
format covers the step yet. A promotion policy (RFC 0039) can require `certified`.

### A.10 Libraries that ship

A library is a file of definitions in the same form as a contract's `spec`, with `lemmas` and
`summaries`. Its items are named by path; nothing is imported.

| Library | Holds |
|---|---|
| `std` | the combinators of A.4 and the evasion classes, in scope everywhere |
| `win::` | `shells`, `lolbins` (with original file names), `office_apps`, `assistive`, `build_tools`, `recovery_impairing` (shadow copy, backup and boot configuration commands), `edr_processes`, `ps_params` |
| `linux::` | `shells`, `package_managers`, `writable_dirs`, `interpreters` |
| `net::` | `rfc1918`, `well_known_ports` |
| `aws::`, `azure::`, `gcp::` | views over CloudTrail, Entra ID sign-in and audit logs, and Cloud Audit Logs: `aws::sso_subject`, `azure::signin_risk`, `gcp::principal` |
| `splunk::cim`, `splunk::security_content` | summaries of the CIM data models, and of security_content's stock macros and `*_filter` hooks |
| `kql::asim` | the ASIM parsers (`_Im_*`, `im*`) by expansion, once their bodies are imported (A.8) |
| `falco::` | Falco's default macros and lists (`spawned_process`, `container`, `open_read`, `shell_binaries`) |
| `sigma::` | the modifiers (`contains`, `all`, `windash`, `base64offset`, `cidr`, `re`) |
| `yara::` | the `pe`, `math`, `hash` and `elf` modules over `Sample` |

**Adding to `std` takes four things**, or the entry stays out: a meaning, as a Verus `spec fn` in
`opentide-semantics`; a decision class (section 10) with the procedure that decides it; a checker
rule for its certificates; and conformance cases in the specifications repository. Agents will ask
for more methods than people do, and this is what keeps each one decided and checked.

A list in a library is a contract's vocabulary, not the query's: when a rule's query names fewer
shells than `win::shells`, `catches` is refuted on a shell it misses, which is the point. Lists are
lowercase, versioned with opentide, and every report names the version it used.

### A.11 Proof hints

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
- **What `s` holds.** At a `Window`, `Session` or `Automaton` node, `s` is one key's state when a
  row arrives: each accumulator by its output column (`s.fails`), and `s.rows`, the key's rows since
  the node last reset, before the arriving one, with `len()`, indexing, `filter`, `any` and `all`.
- **Not in `proof`:** triggers (they steer an SMT solver, which this engine does not use),
  `tracked` values, `decreases` and recursive lemmas; induction over a trace is what `invariants`
  are for. Those are `contract_unsupported`.

Appendix C.6 works an example.

### A.12 What comes from where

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

## Appendix B: the MIR in detail

Informative; `specs/mir.md` carries it.

### B.1 Nodes for full coverage

The four levels of section 9 lower every entry of opentide's catalogs with these additions:

| Addition | For |
|---|---|
| `Run{start, end, now, tz}` terms | `now()`, `ago()`, `relative_time`, `ingestion_time()`, SPL time zones |
| an alert payload on the alert level | entities, custom details, dynamic titles and severities, YARA-L `outcome`, risk scores, Defender actions |
| a `Map` sort with paths, bounded | KQL `dynamic`, `parse_json`, `bag_unpack`; SPL `spath`; CQL `kvParse` |
| multivalue modes on atoms: any, all, null, plan-dependent | ES\|QL's null on multivalue input against pushed-down filters that match any value |
| estimates: `Estimate{exact_up_to, band, side}`, any number outside what the vendor guarantees | `dcount`, `COUNT_DISTINCT` (HyperLogLog++), percentiles (t-digest), counts past a group limit |
| limits with an origin and an outcome: cut, skipped, missing or failed | text cut-offs (`spath`'s 5,000 bytes, fields Azure Monitor truncates), regex step limits; ES\|QL's default `LIMIT` 1,000, `max_signals`, SPL subsearch caps (10,000 rows, 60 s), CQL `groupBy`'s 20,000 groups, Sentinel's 150 alerts per run |
| join kinds and relation match modes | KQL's nine joins and `innerunique`; lookups by CIDR, glob, regex and prefix; `OUTPUTNEW` |
| `Fill{bins, value}`: rows with no event behind them | KQL `make-series`, SPL `timechart`. A silent source is a row that holds 0, which an ordinary grouped count never outputs |
| `Path{link, min, max}`: a chain unrolled to joins, each event used once | KQL `graph-match` over a bounded number of hops, `chain`, lateral movement |
| order and ties | `dedup`, `sort` collations, EQL's pending-sequence overwrite |
| typed coercion on comparisons | SPL compares untyped values by context |
| sources with a plan prefix | CIM data models (constraint searches), knowledge objects (aliases, calculated fields, eventtypes, tags), ASIM parsers |
| a field's mapping on `Field` | Elastic `keyword` against analysed `text` and `match_only_text` |
| `Bytes` terms | YARA |
| `AlertsOf(rule)` sources | YARA-L composite detections, Datadog signal rules, Splunk risk incident rules |
| a `Sink` node | `outputlookup`, `collect`, `sendalert` |

Four shapes look opaque and are not. Each lowers to a node the folds already pass through:

| Shape | Lowers to |
|---|---|
| SPL `map`, `foreach` over rows | `Apply`, a join that runs its inner plan once per outer row, when every `$token$` stands where a value goes. Unnesting then turns it into a keyed `Join`. Its cap (10 searches by default) is a limit whose rows the engine picks, and a value that holds a quote is a case of its own |
| columns named by the data: `chart by`, `xyseries`, `spath` with no path, `bag_unpack`, `pivot` | one `Map` column from name to value. A later `$name` reads the map, and a name no row has is missing |
| KQL `fork`, `facet`, ES\|QL `FORK` | `Union` with a tag for the branch |
| unbounded graph operators | `Path` with no maximum: proved by a set of nodes that holds the start and that no link leaves, refuted by one path |

What stays a closed box is a call that leaves the query (a model, a plugin, a script, an HTTP request)
and search text built from data where a value names an index, a field or a command.

### B.2 How nodes are read

The node set is enough for the longest public rules, the 246-line Splunk and 144-line ES|QL rules
of the Evidence, which lower with no opaque node. These five rules for reading the nodes are what they
need:

| Rule | Why | Prior art |
|---|---|---|
| **Two clocks per event**: when it happened (`timestamp`) and when it arrived (`event.ingested`, Splunk's `_indextime`). The alert level says which clock a run selects on; `requires`, or the delay the tenant declares, bounds the gap per event instead of fixing one constant delay | Splunk selects on `_time`, so an event that arrives after the run covering it is seen only if a later run still covers it. Kibana's timestamp override selects on arrival while the query buckets on `@timestamp`, so one bucket can be split between runs. The report gives the largest delay a schedule tolerates: 14m42s and 30m for the two rules | Dataflow and Beam's watermarks and allowed lateness; Feldera's `LATENESS` column annotation, defined in DBSP |
| **Where-provenance on aggregates**: every output value of a `Reduce` records the input event it came from, beside the row's why-provenance | `max(argument_error)` and `max(decoder_evidence)` can come from two different log lines, so the alert's two conditions hold on no single event; per-row provenance cannot show it. `carries` and alert provenance read it too | Buneman, Khanna and Tan, "Why and where" (ICDT 2001); provenance semirings |
| **Absence as a value of terms**: `Missing`, `Null` and multivalue are explicit at the term level, and each function's rule for them comes from the language profile. Predicates stay two-valued, settled by those rules rather than case by case | In ES\|QL, `!=` on a missing value is null and `WHERE` drops the row, so the rule's user-agent exclusion also removes every failure with no user agent. SPL's `case` with no match is null, and `coalesce` reads past it | SQL's three-valued logic; Elastic's ES\|QL null reference |
| **Proved idiom rewrites**: the e-graph's rules gain lemmas that turn an idiom into the node it emulates, each with its side condition: bucket-and-expand into a band `Join`, `json_object` then `spath` into the value, a number and its `tostring` as one group key | Splunk's rule joins requests to JVM lines in time by putting each request in four 15 s buckets (`mvappend`, `mvexpand`, `eventstats`). As a band join, the time search treats it like any join; the side condition, that four buckets cover the band, is linear arithmetic with remainders | rewrite-based optimisers (Cascades); egg's conditional rewrites |
| **Runs as a stream**: the alert level's runs, repeats, suppression and late events defined in DBSP's calculus, streams of Z-sets (multisets with signed weights), so "what run n reads that run n−1 did not" is an operator the checker can state rather than prose | the ES\|QL rule reads each bucket in up to four runs; suppression keys and the arrival bound need one definition | DBSP (Budiu and others, VLDB 2023), the model under Feldera; a design reference only |

### B.3 A query and a contract, lowered

Azure-Sentinel's public Fodhelper query (section 4), as `opentide prove --mir` would print it (the
layout is proposed):

```text
alert   Schedule { every: 2h, look_back: 2h }   Trigger { rows > 0 }
        Unit: one alert per run  Suppression: off  Grouping: SingleAlert
└─ plan   Map { HostName, HostNameDomain, AccountName, AccountNTDomain }
          // no effect on firing; lineage: AccountName comes from the
          // left (4657) row's TargetAccount, which 4657 never sets
   └─ Join { kind: InnerUnique, order: none, within: none,
             on: [ TimeKey == TimeKey, Computer == Computer ],
             missing key: "" joins "" (Kusto strings are never null) }
             // InnerUnique keeps one left row per key: nondeterministic,
             // no effect on firing
      ├─ Filter(reg)  └─ Source(SecurityEvent)
      └─ Filter(proc) └─ Source(SecurityEvent)

pred    reg  = Str(EventID, Eq, exact, "4657")
             ∧ Str(RegistryKey, Term, simple fold,
                   "Software\Classes\ms-settings\shell\open\command")
        proc = Str(EventID, Eq, exact, "4688")
             ∧ Str(Process, Eq, simple fold, "fodhelper.exe")
             ∧ Str(ParentProcessName, Suffix, simple fold, any of
                   ["cmd.exe", "powershell.exe", "powershell_ise.exe"])
        // a missing field makes every Str atom false

term    RegistryKey = Capture(ObjectName,
                        re"\A\\REGISTRY\\(.*?)\\(.*)\z", group 2)
                      // class: prioritised transducer
        TimeKey     = Bin(TimeGenerated, 3600s)
                      // class: linear arithmetic
```

The catching half of `exact(bypass)` from section 4, through the Sentinel binding catalog:

```text
obligation  forall o: occurrence of bypass, owed(o), !excluded(o)
              ==> exists a in alerts: a.host.name == o.last.host.name
                    && a.user.name == o.last.user.name
                    && a has an event in [o.first, o.last]
            // owed: the six allowances; excluded: "Purple team replays"

plan    Sequence { by: [ host.name, user.name ], missing key: drop,
                   ties: not owed, maxspan: 3600s inclusive, without: none }
        ├─ step 1: Filter(handler_written) └─ Source(registry)
        └─ step 2: Filter(fodhelper)       └─ Source(process)

pred    handler_written
          = Enum(event.type, any of [creation, change])
          ∧ Str(lower(registry.key), Suffix, exact,
                "classes\ms-settings\shell\open\command")
        fodhelper
          = Enum(event.type, any of [start])
          ∧ Str(lower(process.name), Eq, exact, "fodhelper.exe")

term    (the Sentinel binding catalog, for SecurityEvent)
        Source(registry)  = SecurityEvent where EventID == 4657
        Source(process)   = SecurityEvent where EventID == 4688
        event.type        = 4657: %%1904 creation, %%1905 change,
                                  %%1906 deletion;  4688: start
        registry.key      = StripPrefix(ObjectName,
                              re"\A\\REGISTRY\\(MACHINE|USER|A|WC)\\")
        process.name      = Basename(NewProcessName)
        host.name         = Computer
        user.name         = 4657: SubjectUserName
                            4688: TargetUserName, or SubjectUserName
                                  when the target is "" or "-"
        lower(x)          = Unicode lowercase
        // StripPrefix, Basename and lower: class rational function
        // axioms: ObjectName always has that prefix; NewProcessName is
        // a full path; 4657 and 4688 always carry a subject
```

The prover compares the two level by level. At the term level, `RegistryKey` and `registry.key` are
both functions of `ObjectName`, and `Process` and `process.name` name one value, so each test is
pulled back to a regular language over a column. At the predicate level, automata compare the step
filters and find three gaps: `has "Software\Classes\…"` misses the `<SID>_Classes` hive, the parent
filter has no counterpart in the contract, and nothing tests `OperationType`. At the plan level, the
contract's key is the host and user and the query's is the host and an hour, so a search over traces
with symbolic timestamps finds the two traces of section 4; nothing in the query is an absence, so two
events are enough. At the alert level, arithmetic on the block finds the schedule gap, which is also the
`schedule_gap` lint. The verified evaluator of section 11 then runs each trace. Provenance crosses
the levels: every row of every plan node carries the set of events it came from (why-provenance, as
in provenance semirings), which gives `a.events`, `r.events` and column lineage.

A 4688 event names a target account only when the new process runs under a different logon from its
creator's; otherwise the field is `-`. The binding states that once, so a query that reads
`TargetUserName` alone is refuted by a trace whose `TargetUserName` is `-`.

### B.4 The five folds

Each fold proves one lemma per MIR node it passes through. For the first three, whose result is again a
trace:

```rust
proof fn keeps_failure(ob: Obligation, t: Trace, env: Env)
    requires
        side_condition(ob),
        admissible(ob, t, env),
        !holds(ob, t, env),
    ensures
        // the answers fold with the trace: a kept row keeps the answer it had
        admissible(ob, fold(ob, t, env).0, fold(ob, t, env).1),
        !holds(ob, fold(ob, t, env).0, fold(ob, t, env).1),
```

The last two end in a symbolic case, and prove that a failing trace gives a failing case. `admissible`
in the `ensures` means that `requires` must survive a fold too. A bound on single events does. A
precondition that asks for an event ("every process has a recorded parent") keeps that event.

| Node | Folds that pass | On condition |
|---|---|---|
| `Source`, filters, projections, parsing, `FlatMap`, `Union`, `Let` | all | none |
| inner `Join`, `Sequence`, `Lineage`, `Path` | keys, events | keys: every step or side is equal on the contract's key |
| anti and outer `Join`, `Absence`, `without`, `not_then`, "at most n", `arg_max`, `TopK` of n rows, `innerunique` | keys, events | the graph of witnesses has no cycle; a top-n row keeps the n rows ranked above it |
| `Reduce` and `InlineReduce` with counts, `dcount`, sums; `Fill` | keys, counts | the plan fixes the time regions, or the covering lemma applies |
| `avg`, `stdev`, `var`, z-scores, `gaps` | keys, counts | through moments |
| `percentile`, `median` | keys, counts | compared with a fixed number or a multiple of one row's value, a percentile is a count (below); used in more arithmetic, over groups of any size, it stays bounded |
| `Window` over the last n rows or the last d | keys, counts | as `Reduce`: its state would be the whole window, so it never folds as history |
| `streamstats` since a reset, `transaction`, `Session`, `scan`, `Automaton` | keys, history | partitioned by the contract's key; an invariant within the atoms and linear arithmetic, or from a hint |
| `Schedule`, trigger, suppression, caps | runs | suppression groups by the contract's key |
| `Opaque` | all | through its upper and lower plans, which hold no box. A box whose value is computed with or grouped on, and not only tested, stays bounded |
| `Limit` with no order | none | the answer is `depends` or `bounded` where it matters |

**How many events are kept.** Take a trace on which an obligation fails. Keep the events the failure
is about: the missed occurrence, or one smallest alert. Then keep, for each thing that would undo the
failure, the events that stop it:

- a tuple of kept events that would raise an alert, but for an absence or an anti join, keeps one
  event that blocks it; one stopped by "at most n" keeps n + 1;
- a latest row keeps the newest event of its key.

Delete everything else. A demand that something is absent survives a deletion, and a demand that
something is present has kept its event, so the obligation still fails. A kept event can raise
demands of its own. Draw an edge from each class of event to the classes it may call for, and leave
out an edge when the two filters are disjoint, or when their time ranges are (an event in the current
hour never needs a witness in the history before it to be new). If the graph has no cycle, the
number of kept events has a bound, computed from the plan. Timestamps and values are not bounded:
the search keeps them symbolic.

With no absence at all, the bound is the size of one occurrence or one smallest alert. That is the
classical argument for the containment of conjunctive queries (Chandra and Merlin; Klug, with
inequalities), and the general case is the acyclic fragment behind proofs of distributed protocols
(Padon and others).

**Suppression goes first.** Suppression is itself an absence ("no alert in the hour before"), and one
that refers to earlier alerts, so left in place it makes the graph cyclic. The runs fold removes it.
`catches` with its allowance holds on the suppressed alerts exactly when it holds on all of them,
because an occurrence is excused only by an alert of its own key; and if some alert has no occurrence
behind it, the trace of its events and their witnesses raises one with nothing earlier to suppress it.

**The covering lemma.** A closed window of length L is covered by p = ⌊L / (l + 1 tick)⌋ + 1 closed
windows of length l that start at events. So n events within L force m events within some l exactly when
n > p · (m − 1). A rule that asks for 400 failures in 8 minutes therefore catches every burst of 799 in
10 minutes, and misses one of 798 split between the ends. For bins of width w, p is the number of bins
a window can touch, ⌈L / w⌉ + 1.

**Percentiles are counts.** By the nearest-rank definition, the p-th percentile of n values is above t
exactly when `100 · #(x <= t) < p · n`. No value has to be ordered, only sorted into two classes, so the
counts fold applies at any size. A rank error of e percent leaves two sure cases, `100 · #(x <= t) <
(p − e) · n` and `100 · #(x <= t) > (p + e) · n`, and `depends` between them. With `t = r / 3`, "this row is
three times the median" is the same test.

**Moments.** For n values with mean m and sample standard deviation s, every value x satisfies
`(x − m)² ≤ s² · (n − 1)² / n`. The proof is one identity over the rationals, with the sum taken over
the other values and their own mean:
`(n − 1) · Σ(xᵢ − m)² − n · (x − m)² = (n − 1) · Σ(others − their mean)²`. So a rule that asks for
`x ≥ m + k·s`, with x among the n values, cannot alert on a real outlier until `(n − 1)² ≥ k² · n`:
three rows at k = 1, six at 2, eleven at 3 and eighteen at 4.

### B.5 What each language leaves closed, estimated or cut

The rows of the semantics profiles that matter most, from the vendors' own documentation. "Read as" is
what the proof may use; everything else is any answer. None is confirmed on a tenant yet, so each is
named in the verdicts that rest on it.

| Language | What the vendor says | Read as |
|---|---|---|
| KQL | `series_decompose_anomalies` removes a season (the median of each phase), then a fitted line, then tests what is left against the 10th to 90th percentile range | the formula. The season is the engine's choice; the scale of the score is not documented, so it is an unconfirmed row |
| KQL | percentiles are within 1% of the rank; `dcount` is exact to 1,000 values, 8,000 at accuracy 2 | a band; a range |
| SPL | an accelerated data model's summary lags the events, and `summariesonly=true` reads the summary alone | a limit: the newest events are missing |
| ES\|QL | `COUNT_DISTINCT` below its threshold (3,000) is "expected to be close to accurate" | nothing: `depends`, or an assumption |
| Elastic rules | a threshold rule groups with a composite aggregation, which ignores events that miss a group-by field; EQL sequences do not find all potential matches | a filter on `present`; an engine choice among overlapping occurrences |
| CrowdStrike CQL | `selfJoinFilter` has false positives and no false negatives; `groupBy` stops at 20,000 groups by default, and past it a count is a lower bound; a rule that passes 50 detections in a run is disabled | one-sided facts; a limit that turns the rule off |
| SentinelOne PowerQuery | a scheduled rule keeps 1,000 rows of any intermediate table and under-counts without an error; `estimate_distinct` is a sketch | a limit an attacker can fill; no guarantee |
| YARA-L | `metrics.*` averages and deviations leave out days with a zero; `array` keeps 25 random elements; a rule stops at 10,000 detections a day | the formula; an engine choice; an alert cap |
| Datadog | impossible travel is above 1,000 km/h and 500 km; an anomaly is above the 99.5th percentile when "the excess is large enough"; logs more than 18 hours old are rejected | the formula over the `geo` input; a one-sided fact (no signal below the bound); a filter on arrival |
| Exabeam | a rule is stopped after 500 sequence matches, or 50 triggers, in five minutes | an alert cap that turns the rule off |
| Rapid7 LEQL | past 10,000 groups `groupby` is a statistical approximation, and may show no group | any answer past the limit |
| Falco | the first matching rule ends the search by default; `proc.name` keeps 16 characters, `proc.exe` 4,096 bytes; events are dropped when the kernel buffer fills | the other rules' conditions, negated; two cuts; missing events, which only `requires` can exclude |
| YARA, YARA-X | an expression on an undefined value is undefined, and the condition is then false, `not` included; a pattern keeps 1,000,000 matches | YARA's own truth table, unlike the contract's `!`; a limit |

Three rules follow for every profile:

- **A cut has a direction, and a negation turns it round.** Losing rows can only miss alerts in `rows |
  where n >= 30`, and can only add them behind an anti join. The upper and lower plans of section 10
  carry the direction, so no profile row states it twice.
- **A limit that counts another sender's rows is an attack.** 20,000 hosts, 1,000 rows and 50 detections
  can all be filled by one sender, so `limit_fillable` and `flood_disables_rule` report them without a
  contract.
- **A length is a value, not a detail.** Padding a command line past 4,096 bytes, or a process name past
  16 characters, changes what the rule reads, so each cut is part of the field's binding.

## Appendix C: worked proofs

Informative. Worked from each query and its vendor's documentation; the layouts are proposed. The
traces of C.3 to C.5 were replayed, and the invariants of C.4 and C.6 checked, in scratch models of
each query. Nothing ran on a tenant.

### C.1 Obligations beyond a column

Four obligations a field-existence check cannot state, each on a real kind of rule. Every formula
below parses with `verus_syn`.

Azure-Sentinel's "Powershell Empire Cmdlets Executed in Command Line": an assertion inside the
query, against what PowerShell really runs, and a relational obligation that compares two traces:

```yaml
# Azure-Sentinel's "Powershell Empire Cmdlets Executed in
# Command Line" (SecurityEvent branch), with a contract
contract:
  spec:
    # what PowerShell runs: the decoded script, or the command line
    script(e): coalesce(
      e.process.command_line.ps_arg("EncodedCommand")
        .base64_decode().utf16le_decode(),
      e.process.command_line)
    # respelling a parameter keeps the alert
    respelling_alerts: forall|e, e2| ps_abbrev(e, e2)
      && alerts.any(|a| a.events.contains(e))
      ==> alerts_on(trace.without(e).with(e2))
            .any(|b| b.events.contains(e2))
  ensures:
    - respelling_alerts
detection:
  sentinel:
    query: |
      … | where CommandLine has "-encodedCommand"
        | parse kind=regex flags=i CommandLine
            with * "-EncodedCommand " encodedCommand
        | extend encodedCommand = iff(encodedCommand has " ",
            tostring(split(encodedCommand, " ")[0]), encodedCommand)
        | extend decodedCommand = translate('\0', '',
            base64_decode_tostring(substring(encodedCommand, 0,
              strlen(encodedCommand)
                - (strlen(encodedCommand) % 8))))
          // @assert: rows.all(|r| r.events.all(|e|
          //   r.decodedCommand == script(e)))
        | extend EfectiveCommand = iff(isnotempty(encodedCommand),
            decodedCommand, CommandLine)
        | where EfectiveCommand matches regex regexEmpire
```

The assertion is refuted twice: the rule's `% 8` cut drops the last base64 group (a script one
character longer than a multiple of three loses its last character), and `base64_decode_tostring`
returns null on bytes that are not UTF-8, so one `é` hides a whole script. The relational
obligation is refuted by `-enc` for `-EncodedCommand`, which the `has` filter and `parse` both miss.

A password spray, then a success, as a distinct count over a sliding window:

```yaml
contract:
  spec:
    failed(f): f is Authentication && f.event.outcome == "failure"
    sprayed(s): s is Authentication && s.event.outcome == "success"
      && window(failed).by(source.ip).within(30m)
           .at(s).distinct(user.name) >= 10
  ensures:
    - catches(sprayed).by(source.ip)
    - only(sprayed)
detection:
  sentinel:
    query: |
      SigninLogs
      | where ResultType != "0"
      | summarize Users = dcount(UserPrincipalName)
          by IPAddress, bin(TimeGenerated, 30m)
      | where Users >= 10
      | join kind=inner (SigninLogs | where ResultType == "0")
          on IPAddress
```

Refuted twice: ten users across a bin edge (the query counts per `bin(TimeGenerated, 30m)`), and a
success two hours before the spray (the join has no time condition).

Noise: a later event cannot take an alert away.

```yaml
contract:
  spec:
    # a later sign-in cannot take an alert away
    alerts_stay: forall|e| alerts.all(|a|
      alerts_on(trace.with(e))
        .any(|b| b.user.name == a.user.name))
  ensures:
    - alerts_stay
detection:
  sentinel:
    query: |
      SigninLogs
      | summarize arg_max(TimeGenerated, *) by UserPrincipalName
      | where RiskLevelDuringSignIn == "high"
```

Refuted by a normal sign-in after a risky one: `arg_max` keeps the later row and the filter drops
it.

Most contracts are shorter, such as this one for Azure-Sentinel's Defender XDR rule for Qakbot's
discovery commands, trimmed:

```yaml
# Defender XDR "Qakbot discovery activities"
# (Azure-Sentinel), with a contract
contract:
  spec:
    recon(e): |
      let n = e.process.name.to_lowercase();
      let c = e.process.command_line.to_lowercase();
      e is Process
        && ["mobsync.exe", "explorer.exe"]
          .contains(e.process.parent.name.to_lowercase())
        && (n == "net.exe" && c.contains_all_words(["view", "/all"])
          || n == "whoami.exe" && c.contains_word("/all")
          || n == "nslookup.exe"
            && c.contains_all_words(["querytype=all", "timeout=10"])
          || n == "netstat.exe" && c.contains_word("-nao")
          || n == "arp.exe" && c.contains_word("-a")
          || n == "ping.exe" && c.contains_word("-t")
            && c.ends_with("127.0.0.1"))
    burst: window(recon).by(host.id).within(5m)
      .filter(|w| w.distinct(process.command_line) >= 3)
  ensures:
    - exact(burst).by(host.name)
detection:
  microsoft_defender:
    query: |
      DeviceProcessEvents
      | where InitiatingProcessFileName
          in~ ('mobsync.exe', 'explorer.exe')
      | where (FileName =~ 'net.exe' and
          InitiatingProcessCommandLine
            has_all ('view', '/all'))
        or (FileName =~ 'whoami.exe' and
          InitiatingProcessCommandLine has '/all')
        or …                        // four more, the same way
      | summarize DiscoveryCommands =
          dcount(InitiatingProcessCommandLine)
          by DeviceId, DeviceName, bin(TimeGenerated, 5m)
      | where DiscoveryCommands >= 3
```

Refuted by the attack the rule describes, three recon commands from one `mobsync.exe` within a
minute: the query tests each tool's arguments on `InitiatingProcessCommandLine`, the parent's
command line, and counts distinct parent command lines, so it cannot fire unless the parent's own
command line holds the arguments.

### C.2 A certificate

A certified proof of the implied alert provenance on the rule of section 4, and a certified
refutation of `exact(bypass)` on the public query (the layout is proposed):

```text
$ opentide prove rules/fodhelper-uac-bypass.yaml --platform sentinel --certificates
sentinel  implied: alert provenance (Account)       proved   certified
  certificate  4 steps, accepted by opentide-check (Verus-verified)
    1 lineage     Account.Name = UserName = writes.SubjectUserName
                  by lemmas project_rename, join_key_equal, summarize_by_key
                                                              (MIR lemmas, in Verus)
    2 provenance  a.events contains the writes row w of the alert's group
                  by lemmas join_provenance, summarize_provenance
                                                              (MIR lemmas, in Verus)
    3 role        handler_written(w): w passed the EventID, operation and key filters
                  by the writes filter                         (LRAT, 1 step)
    4 binding     w.user.name == w.SubjectUserName for EventID 4657
                  by catalog sentinel/SecurityEvent, event 4657
    qed           Account.Name is the user.name of an event behind the alert
  assumes  kql profile 2026.12: let, project, iff, join kind=inner, summarize, arg_min, split
           sentinel binding catalog 1.0: SecurityEvent 4657 and 4688, whose subject is never blank
sentinel  exact(bypass), public query   refuted   certified
  certificate  the trace below, run by the verified evaluator:
               alerts == {}, so catches fails for the occurrence (event 1, event 2)
  3590s  registry  host=h1 user=u1 event.type=change
                   registry.key=…\Software\Classes\ms-settings\shell\open\command
  3620s  process   host=h1 user=u1 name=fodhelper.exe event.type=start parent=cmd.exe
```

### C.3 An outlier baseline

Splunk's "High Frequency Copy Of Files In Network Share", trimmed, counts writes per five-minute slot
and compares each slot with the mean and deviation of all of them:

````yaml
rule:
  contract:
    spec:
      written(e): e is File && e.event.code == "5145"
      flood: window(written).by(host.name, user.name, source.ip).tumbling(5m)
        .filter(|w| w.count() >= 1000)
    ensures:
      - catches(flood)
  detection:
    splunk:
      query: |
        `wineventlog_security` EventCode=5145 …
        | bucket _time span=5m
        | stats count AS writes BY dest _time src_user src_ip
        | eventstats avg(writes) AS mean stdev(writes) AS dev count AS slots BY dest src_user
        | where writes > 20 AND (slots < 5 OR writes >= mean + 3 * dev)
````

```text
splunk  catches(flood)   refuted   certified   1,004 events, counted and not enumerated
  0m, 5m, 10m, 15m   one write each         host=h1 user=u1 source.ip=10.0.0.9
  20m                1,000 writes           no alert: mean 200.8, deviation 446.8, threshold 1541.1
lint    baseline_includes_row   with 5 to 10 slots no count of writes can alert (B.4, moments)
```

The rule is blind exactly when a host starts to have a history. The slot under test is one of the
values behind its own threshold, and among ten values or fewer none lies three deviations above the
mean. Leaving the slot out, `(slots * mean - writes) / (slots - 1)` for the mean and the same for the
deviation, removes the cause.

### C.4 Running state, and other keys

Azure-Sentinel's "Multiple authentication failures followed by a success", trimmed. Its description
asks for five failures followed by a success within one hour:

```yaml
rule:
  contract:
    spec:
      failed(e): e is Authentication && e.event.code == "4625"
      logon(e): e is Authentication && e.event.code == "4624"
      five: window(failed).filter(|w| w.count() >= 5)
      guessed: sequence(five, logon).by(user.name).within(1h)
      streak: sequence(five, logon).by(user.name).without(logon)
    ensures:
      - catches(guessed)
      - only(streak)
  detection:
    sentinel:
      query: |
        SecurityEvent
        | where EventID in (4624, 4625)
        | extend Outcome = iff(EventID == 4624, "Success", "Failure")
        | summarize N = count() by bin(TimeGenerated, 10m), Account, IpAddress, Outcome
        | sort by TimeGenerated asc, Account, IpAddress, Outcome
        | extend Session = row_window_session(TimeGenerated, 2h, 1h,
            Account != prev(Account) or prev(Outcome) == "Success")
        | summarize Failures = sumif(N, Outcome == "Failure"), Outcomes = make_list(Outcome)
            by Session, Account
        | where array_index_of(Outcomes, "Success") != 0
            and array_index_of(Outcomes, "Success") == array_length(Outcomes) - 1
        | where Failures >= 5
```

```text
sentinel  catches(guessed)   refuted   certified
  failures and logon in one ten-minute bin                                 sort, Outcome
    1m … 5m   five failures   user=alice source.ip=10.0.0.9
    6m        logon           user=alice source.ip=10.0.0.9
              no alert: sort is descending unless told otherwise, so Success comes first
  contract_key_interference: bob's logon hides alice's                     sort, Account
    1m 2m 3m 11m 12m   five failures   user=alice source.ip=10.0.0.9
    15m                logon           user=bob   source.ip=10.0.0.1
    21m                logon           user=alice source.ip=10.0.0.9
              no alert; the same trace without bob's logon alerts
sentinel  only(streak)       refuted   certified
  the logon came first, from another address                               summarize, bin
    1m        logon           user=alice source.ip=10.0.0.1
    2m … 6m   five failures   user=alice source.ip=10.0.0.9
              alert: inside a bin, rows sort by address and not by time
```

Dropping the bins and sorting by `Account asc, TimeGenerated asc, EventID desc` fixes all three.
Running state now needs a proof, since a session holds any number of rows:

```text
sentinel  only(streak)       proved    certified   folds to one session's state and the next row
            keys       Session is partitioned by Account
            history    failures in the session <= the account's failures since its last logon
                       found in the query's and the contract's own comparisons
          catches(guessed)   refuted   certified
  a session is capped from its first row, not back from the logon          row_window_session, 2h
    0m, 55m, 110m ×5   failures   user=alice
    125m               logon      user=alice    no alert: the cap starts a new session at the logon
```

The last trace is not a detail to tune. A session is measured from its first row, so no choice of
limits makes it "the hour before the logon". The query has to count over that hour.

### C.5 Absence and a latest row

Azure-Sentinel's "Dataverse - New user agent type that was not used before", trimmed. It runs every
hour, and looks for a user agent of the last hour that nobody used in the 14 days before:

```yaml
rule:
  contract:
    spec:
      outside(e): e is Api && present(e.user_agent.original)
        && !e.user.id.to_lowercase()
          .contains_any_word(["@onmicrosoft.com", "@microsoft.com", "unknown"])
        && !e.user_agent.original.to_lowercase()
          .contains_any_word(["gecko", "webkit", "presto", "trident", "edgehtml", "blink"])
      seen(e, from, to): trace.any(|p| p is Api && p.user_agent.original == e.user_agent.original
        && from < e.timestamp - p.timestamp <= to)
      first_use(e): outside(e) && !seen(e, 0s, 14d)
      unfamiliar(e): outside(e) && !seen(e, 1h, 13d + 23h)
      # the address is the latest one behind the alert
      latest_address: alerts.all(|a| a.events.any(|e| e.source.ip == a.row.LatestIP
        && a.events.all(|x| x.timestamp <= e.timestamp)))
    ensures:
      - catches(first_use)
      - only(unfamiliar)
      - latest_address
  detection:
    sentinel:
      query: |
        DataverseActivity
        | where TimeGenerated between (ago(14d) .. ago(1h))
        | where isnotempty(UserAgent)
        | summarize by UserAgent
        | join kind=rightanti (DataverseActivity
            | where TimeGenerated > ago(1h)
            | where not (UserId has_any ("@onmicrosoft.com", "@microsoft.com", "Unknown"))
            | where isnotempty(UserAgent)) on UserAgent
        | join kind=leftanti (DataverseActivity
            | where TimeGenerated > ago(1h)
            | where UserAgent has_any ("Gecko", "WebKit", …)) on UserAgent
        | summarize FirstSeen = min(TimeGenerated), LatestIP = arg_max(ClientIp, TimeGenerated)
            by UserAgent, UserId, InstanceUrl
```

```text
sentinel  catches(first_use)                               proved    certified   folds to 2 events
            the missed use, and one earlier use to block its alert
          only(unfamiliar)                                 proved    certified   folds to 2 events
            one event of the alert, and one earlier use that would explain it
          latest_address                                   refuted   certified   folds to 2 events
  0s    api   user.id=u1 user_agent.original=a1 source.ip=9.9.9.9
  60s   api   user.id=u1 user_agent.original=a1 source.ip=10.0.0.9
        LatestIP is 9.9.9.9: arg_max(ClientIp, TimeGenerated) returns the greatest ClientIp
```

The first proof, fold by fold, as `--certificates` prints it:

```text
sentinel  catches(first_use)   proved   certified   3 folds, 3 cases
  runs      one run, the one that reads the missed use e
  keys      only events with e's user agent: both joins and the summarize are keyed by it
  events    e, and at most one event p that stops e's alert
  case 1    nothing stops it       e alerts, so e was not missed                           closed
  case 2    p is in the history    p is at most 14 d older than e, so e is no first use    closed
  case 3    p names a browser      p's user agent is e's, so e is not outside              closed
```

The two durations are what the contract had to learn from the prover. The history starts 14 days
before the *run*, so an event late in the hour is compared with a little less than 14 days, and a
use in the hour itself does not count. One duration for both directions is refuted either way.

### C.6 A proof hint

A KQL rule adds up failed logons so that each one in a row weighs more than the last (1, 2, 3, …),
and alerts on a logon once the score passes what the account's own limit is worth:

```yaml
rule:
  contract:
    context:
      limits: Map<String, int>
    spec:
      failed(e): e is Authentication && e.event.code == "4625"
      logon(e): e is Authentication && e.event.code == "4624"
      enough: window(failed).filter(|w| w.count() >= limits[w.last.user.name])
      guessed: sequence(enough, logon).by(user.name).without(logon)
    requires:
      - limits.values().all(|n| n >= 1)
    ensures:
      - only(guessed)
    proof:
      invariants:
        scored: 2 * s.score == s.streak * (s.streak + 1)
  detection:
    sentinel:
      query: |
        SecurityEvent
        | where EventID in (4624, 4625)
        | partition hint.strategy=native by TargetAccount (
            sort by TimeGenerated asc, EventID desc
            | scan declare (streak: long = 0, score: long = 0, held: long = 0) with (
                step s: true =>
                  held = s.score,
                  score = iff(EventID == 4625, s.score + s.streak + 1, 0),
                  streak = iff(EventID == 4625, s.streak + 1, 0);
              )  // @label: scored
          )
        | lookup (_GetWatchlist('AccountLimits') | project TargetAccount, Limit = tolong(Limit))
            on TargetAccount
        | where EventID == 4624 and held >= Limit * (Limit + 1) / 2
```

```text
without the hint
sentinel  only(guessed)   bounded(24); open sub-goal at @scored: nothing relates score to streak
            found: streak == the account's failures since its last logon
          next            add_hint: an invariant at @scored
with it
sentinel  only(guessed)   proved   certified
            hint: invariant scored, inductive (k = 1), used
```

The limit can be any number, so no finite set of scores settles the rule, and the relation the proof
needs is a square, which the prover does not guess. An agent that wrote the score knows it. The
checker confirms that a failure keeps it (`score` grows by `streak + 1`), that a logon resets both
sides to zero, and that with it a score worth the limit means at least that many failures. Had the
hint been false, it would have been refuted and ignored.

### C.7 Behaviours past events in order

Each of these is one definition, over real shapes of attack:

```yaml
contract:
  spec:
    # lateral movement: 3 to 6 logons, each from the host the last one reached
    spread: chain(logon).link(|x, y| y.source.ip == x.destination.ip)
      .hops(3, 6).by(user.name).within(4h)
    # beaconing: 20 connections or more, at nearly equal gaps
    beacon: window(outbound).by(source.ip, destination.ip).within(24h)
      .filter(|w| w.count() >= 20 && 10 * w.gaps().stdev() <= w.gaps().avg())
    # something that should have followed and did not
    unapproved: created.not_then(approved).within(1h).by(user.target.name)
    # a campaign: three guessed logons from one address in a day
    campaign: window(guessed).by(source.ip).within(1d).filter(|w| w.count() >= 3)
    # a user far above their department that day
    daily: window(download).by(user.name).tumbling(1d)
    hoarder: outlier(daily, |w| w.count()).peers(user.department).sigma(3)
    # risk from other rules' alerts: enough score, over several tactics
    risky: window(finding).by(risk.object).within(24h)
      .filter(|w| w.sum(risk.score) >= 100 && w.distinct(threat.tactic.id) >= 3)
```

| Behaviour | Folds | What a wrong query trips on |
|---|---|---|
| `spread` | keys, events: at most 6 hops are kept | a self-join of two hops, or one with no time order |
| `beacon` | keys, counts: `10 · s <= m` compares squares; proved when the query measures the same gaps, else bounded | gaps measured to the next connection of any destination |
| `unapproved` | runs, events: the account and one approval | a run that alerts before the hour is over |
| `campaign` | keys, counts over occurrences | counting pairs of failures and logons |
| `hoarder` | counts and moments, across the department | the user's own total inside the mean |
| `risky` | keys, counts | one noisy rule that reaches 100 alone |

### C.8 A closed box, an assumption, a fact and an exact formula

**An anomaly model.** Azure-Sentinel's "Time series anomaly detection for total volume of traffic",
trimmed. It runs once a day. The contract asks for one thing: an hour the model flags, in which one
address sent everything, must alert.

```yaml
rule:
  contract:
    context: { flagged: "Model<Row, bool>" }
    spec:
      traffic(e): e is Network && present(e.source.ip) && present(e.destination.ip)
      hour: window(traffic).by(observer.vendor).tumbling(1h)
      spike: hour.filter(|w| w.distinct(source.ip) == 1 && flagged(w))
    ensures: [catches(spike)]
  detection:
    sentinel:
      contract: { bindings: { flagged: series_decompose_anomalies } }
      query: |
        let Alerts = CommonSecurityLog
        | where isnotempty(DestinationIP) and isnotempty(SourceIP)
        | make-series Total = count() on TimeGenerated
            from startofday(ago(14d)) to startofday(ago(1d)) step 1h by DeviceVendor
        | extend (anomalies, score, baseline) = series_decompose_anomalies(Total, 5, -1, 'linefit')
        | mv-expand Total to typeof(double), TimeGenerated to typeof(datetime), anomalies to typeof(double)
        | where anomalies > 0;
        Alerts
        | where TimeGenerated > ago(2d)
        | join (…) on AnomalyHour, DeviceVendor   // the hour's sources, each with its share
        | where PercentTotal > 50
```

```text
sentinel  catches(spike)   refuted   certified   whatever series_decompose_anomalies answers
            upper plan: the model flags every hour, and the alert is still missing
  day 1 03:00   network   observer.vendor=v1 source.ip=10.0.0.9 destination.ip=9.9.9.9
        run of day 2, 05:00   its series ends on day 1 at 00:00
        run of day 3, 05:00   keeps hours after day 1, 05:00
          next            start the filter at startofday(ago(2d))
```

Nobody has to know how the model works to see this. The later the daily run, the more is lost: 6 of 24
hours at 05:00, 13 at noon. Five more public rules share the two filters.

**An assumption.** With the filter fixed, that contract is proved, but it says only that the rule passes on
what the model flags. A stronger one says which hours the model must flag:

```yaml
spec:
  traffic(e): e is Network && present(e.source.ip) && present(e.destination.ip)
  hour: window(traffic).by(observer.vendor).tumbling(1h)
  towers(w): trace.all(|e| traffic(e) && e.observer.vendor == w.observer.vendor && !w.events.contains(e)
    ==> w.count() >= 63 * hour.at(e).count())
  surge: hour.filter(|w| w.distinct(source.ip) == 1 && towers(w))
ensures: [catches(surge)]
```

If the function were a trained model, the verdict would be `depends`, and the author would assume
`towers(w) ==> result`. This one has a published formula, so nobody has to:

```text
sentinel  catches(surge)   proved assuming series_decompose_anomalies: score scale   certified
            for every season Kusto may detect: none, or a period of 4 to 156 hours
            edge: one hour of 63 connections, every other hour 1
```

The 13 days are 312 numbers and 154 possible seasons, and the counts fold leaves a few cases. All that
matters about a season is how many hours share the spike's phase: alone, it stays; with one twin, half of
it moves there; with two or more, the median ignores it. In each case the fitted line and the
percentiles are bounded by sums over the other hours, and the condition is linear in the spike. The one
thing Microsoft's page does not state is the scale of the score, taken here as the distance past the 90th
percentile in units of the 10th to 90th percentile range, and the verdict says so.

The same formula refutes six other public rules (18 in the Evidence). They pass 14 *daily* totals and ask
for a score of 5. A line fitted through 14 points tilts towards a spike on the last one, and the range
grows with it, so a lone spike scores about 2 however large it is.

**An LLM call.** Elastic's "Correlated Alerts on Similar User Identities" groups alerts in five-minute
bins, asks a model whether two user names belong to one person, and keeps the rows it says yes to. The
behaviour is alerts from two modules, two categories and two users within five minutes:

```text
elastic   only(correlated)      proved    certified   for every answer of COMPLETION
          catches(correlated)   refuted   certified   whatever COMPLETION answers
            alerts at 4m and 6m fall in two bins, and no row holds both
with a sliding window in place of the bins
elastic   catches(correlated)   depends(COMPLETION)
            proved when the call succeeds and answers true for every row that holds such a case
```

The first line is worth having even though nobody can prove what a model says: a prompt written by an
attacker can hide an alert, and it cannot invent one.

**A fact.** Splunk's "Randomly Generated Windows Service Name" alerts when a name's entropy is above
3 bits. An entropy is at most the logarithm of the number of distinct characters, and `log2(8)` is 3.
So the rule is refuted for every random name of up to eight characters, with no need to compute one.

**An exact formula.** Splunk's "Detect Spike in S3 Bucket deletion" folds each new count into a running
mean and deviation, then alerts at three deviations above the *updated* mean, through `sqrt` and `pow`.
With `d` the distance from the old mean and `s` the old deviation, squaring both sides gives a
polynomial, and the condition is exactly `d > 0 && 710 * d * d > 6480 * s * s`: 3.02 old deviations. The
query needs no rounding argument, and a contract that says "three deviations above the past" is refuted
by a count at 3.01.
