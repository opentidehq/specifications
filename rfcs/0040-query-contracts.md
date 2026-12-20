# RFC 0040: Query contracts

- **RFC:** 0040
- **Title:** Query contracts
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-20
- **Spec:** `specs/contracts.md` (new: the proof language, Appendix A), `specs/semantics.md` (new: the formal semantics and the certificate formats), `specs/model.md` (new: the Tide event model and binding catalogs), `specs/semantics/kql-1.0.md`, `specs/semantics/eql-1.0.md`, `specs/semantics/sigma-1.0.md` (new: semantics profiles), `specs/objects/rule-2.1.md` (new: `rule.contract`, `contract.asserts`, `fidelity.*.when`), `specs/exclusions.md` (`false_positive`), `specs/validation.md`
- **Related:** RFC 0012 (the rule document shape, `rule::2.0`, which this builds on), RFC 0013 (visibility), RFC 0023 (backtesting, whose alert model this reuses), RFC 0025 (exclusions, which name the false positive they tune), RFC 0033 (Splunk search macros, whose resolution this reuses), RFC 0036 (Sigma language), RFC 0039 (environments, whose promotion can require certified proofs)
- **Precedent:** Verus (its specification expressions, unchanged, and `verus_syn`, its parser) and Dafny (`spec fn`, `requires`, `ensures`, `assert`, lemmas), k-induction and zone graphs (Wimmer and von Mutius, TACAS 2020) for windows and timed sequences, e-graphs and their explanations (egg, Willsey et al., POPL 2021, as the oracle; the Equality Saturation Checker in Isabelle's Archive of Formal Proofs) for plans, proof assistants' small trusted kernels and certifying algorithms (untrusted search, checked answers), validated parsing (Jourdan, Pottier and Leroy, ESOP 2012: CompCert's parser, checked by a verified validator), Verus's verified concurrency (vstd's `thread`, `RwLock` and ghost atomics), cake_lpr and CakePB (proof checkers verified to machine code), a Verus-verified LRAT checker for untrusted solvers (arXiv 2611.28704), provenance semirings (the events behind a value), MonPoly and VeriMon (MFOTL over logs), OSTRICH and Z3-Noodler (string constraints decided by automata), counting-set automata, antichains and bisimulation up to congruence (the engine's string procedures), VeriEQL (bounded counterexamples for SQL), SV-COMP (witnesses as printed traces), CodeQL models as data and Verus `assume_specification` (summaries), Rust `#[expect(lint, reason)]` (accepted verdicts)

## Summary

A rule MAY carry a **contract** (`rule.contract`, from `rule::2.1`, the first revision after RFC
0012's `rule::2.0`): what its queries must do, proved against every platform block it has. The
contract is written in a **proof language** (Appendix A) whose formulas are **Verus's specification
expressions, unchanged**: every formula in this RFC parses with `verus_syn`, Verus's own parser.
`spec` maps each definition's name, with its parameters, to a formula, so `fodhelper(e): …` is the
Verus `spec fn fodhelper(e: Event) -> bool` and nothing repeats `spec fn`. Formulas use `forall` and
`exists` over the events of a trace,
the block's alerts as values, the events behind each alert (provenance), the rows at any labelled
stage of a query, the block's runs and suppression, lookups and other context, other blocks, other
rules and derived traces; options are builder methods (`sequence(A, B).within(1h).by(host.name)`),
as Rust writes them. YAML only names things: an obligation is one formula, optionally with a name.
Most contracts need one: `exact(bypass)` says that every occurrence of the behaviour
`bypass` that fits in one run alerts, keyed on `bypass`'s own `by` (its host), and that every alert
has an occurrence behind it, on every platform block. A platform block MAY carry **assertions** about the rows at a stage of its query, proved and
then used downstream, as Verus uses an `assert`. RFC 0012's `fidelity` entries gain a `when`
formula, so a declared false positive relaxes soundness and a declared blind spot relaxes
completeness, and every exclusion, whether an RFC 0025 entry or an inline clause labelled
`// @tuning:`, names the false positive it tunes. Four checks are **implied** by every contract and
never written: each obligation holds on every block, every entity an alert maps comes from an event
behind it (alert provenance), every behaviour can happen (non-vacuity), and every exclusion stays
inside its false positive. A rule is **one file**: the prover prints an example for every behaviour
and every counterexample, and stores nothing. The objective does not change: a requirement says
what to build and stays conceptual.

The language was tested by writing contracts for 50 public rules from all 14 platforms, twice
(Evidence). Draft 0.8 cut the median contract from 56 lines to 19.5, counting the writers'
comments; without them it is 12.5 lines, 19.5% of the rule file. Draft 0.9 implies the checks every
contract repeated and states values in one `carries` line, for an estimated median of 10 lines and
15% of the file. Writing the contracts exposed eight bugs in the public rules. Draft 0.10 keeps those
shapes and takes Verus's syntax for them; a whole `rule::2.0` rule with two platform blocks and its
contract is in section 3, where the contract is 9 of the file's 122 lines.

Every entry of opentide's catalogs for SPL, KQL, ES|QL and EQL, 1,616 commands, operators,
functions and options, was classified by how it lowers (section 9, Evidence). Every one lowers:
exactly, up to a bound, through a summary or as an opaque node. Weighted by what 5,453 real rules
use, 90.2% lowers exactly and 0.15% is opaque.

What needs no proof is not written. Whether a mapped column exists, whether a look-back covers its
schedule, whether a log source is declared: `opentide validate` checks those as lints, with no
authoring. The contract is for the logic.

A **proof** is what an implementation produces. It expands every macro and function of the whole
deployed rule, lowers every operator, subquery, join and parse step of each platform's query, and
the block's schedule, look-back, trigger, grouping and suppression, per tenant after modifiers and
exclusions, to one mid-level representation with four levels (terms, predicates, plans, alerts) and
provenance, and decides each obligation. The answer is `proved`, `refuted` with a counterexample
trace, `bounded(k)`, or `unknown` with a reason, starting with a coverage report.

The search is opentide's **own engine**, in safe, concurrent Rust with no SMT solver: one
procedure per kind of fact (automata for strings, union-find for keys, difference bounds and zones
for time, linear integers and k-induction for counts and windows, e-graphs for plans) under a small
CDCL core, on a work-stealing pool, deterministic by step budgets (section 11). It is **untrusted**. Every `proved`, `refuted` and
`bounded(k)` verdict carries a **certificate**, and counts as `certified` only when a checker written
in Verus-verified Rust has checked it against one formal semantics of traces, the MIR and the
language. The engine's procedures, the orchestrator that runs them in parallel and each language's lowering are verified in Verus as well, and a verified checker confirms every tree the query parsers build. The one gap no proof closes, whether a language's reference semantics is what
the vendor's engine does, is held by tests on each platform and named in every report.

Proofs do not replace tests. A proof checks the logic on every trace, offline, under each language's
semantics; tests that inject logs into a platform, and simulations, check the semantics, the data and
the pipeline on some traces. Those belong to opentide's test framework, not to this RFC, which stores
no traces, runs nothing on a platform and calls no tenant (section 16).

The prover is built to the standard it holds rules to (sections 17 to 19). Every crate from the
parsed tree to the verdict is **proved in Verus in full**, the parallel orchestrator included: no `external_body`, `assume` or `admit`, total
under step budgets, and depending on nothing but `vstd`. Each procedure checks its own certificate
with the verified checker before it answers, so its soundness is proved, not hoped for. Mature
crates (`regex-automata`, `egg`, `varisat`, ICU) serve as test oracles rather than dependencies.
Eleven kinds of tests hold what proofs cannot: that the semantics means what we intend, that the
grammar tables and profiles behave, and that verdicts are deterministic; fuzzing runs on opentide's
existing engine. Agents get the prover through MCP tools, resources and prompts and a
`query-contracts` skill, and a contract that an agent weakens to make a proof pass is reported
first and needs a person's approval to promote.

## Motivation

Every detection-as-code tool in use tests rules by example: Panther's unit tests, Splunk's
contentctl replays of attack data, Elastic's and Datadog's rule tests, Google SecOps' runs over
past events, SigmaHQ's regression samples. A test shows behaviour on the events someone thought
of. Rules fail on the ones nobody did, and the language server, which checks that tables, columns
and functions exist, cannot see them either. Six feasibility spikes (pure Rust, 2026-12-20, kept
with this proposal) show what a semantic check finds and what it must handle:

- **Whole queries.** Six real Sentinel analytic rules with parsing, joins and subqueries were
  checked against specs written from their own descriptions. All six were refuted on at least
  one clause, each with a replayed trace: joins on `bin(TimeGenerated, 1h)` that miss a registry
  write and a process start falling in different clock hours, joins that fire in the wrong order,
  `has` where `contains` was meant, PowerShell flag spellings the regex misses, a case-insensitive
  `startswith`. The two Sentinel rules that decode PowerShell's `-EncodedCommand` strip the
  UTF-16 NULs correctly, and both still miss any script that contains one non-ASCII character,
  because `base64_decode_tostring` returns null on bytes that are not valid UTF-8.
- **Long queries.** In 5,453 real rules (2,261 Splunk security_content detections, 613 Elastic ES|QL
  queries, the 2,579 Sentinel analytic rules), every Splunk detection calls macros, and all but 4
  resolve. With summaries for data models, lookups, tuning hooks and parsers, the rules that keep
  a node nothing can model fall from 52.8% to 1.6% in SPL, from 8.4% to 1.8% in KQL, and from 4.2%
  to 3.9% in ES|QL. What stays opaque (anomaly models, LLM calls, SPL `map`) is 50 rules, 0.9%.
- **Coverage.** Of the 2,579 Sentinel rules, every node of 50.5% is decidable exactly at the term
  or plan level, 6.1% more add only nondeterministic nodes (`innerunique` joins, `arg_max` ties),
  and 35.0% need bounded checks with nothing opaque.
- **Behaviour.** Between 13% and 39% of the rules of each SIEM corpus decide an alert from more than
  one event (13,800 rules surveyed across Elastic, Elastic Endpoint, Sentinel, Splunk, Chronicle,
  Panther, SigmaHQ and Falco). Every classic window, threshold and sequence pitfall (a burst
  straddling a bin, `>` against `>=`, inclusive `maxspan`, `until`, a missing key, equal timestamps)
  was found with a trace of at most three events in under 4 ms. pySigma's EQL backend turned out to
  convert Sigma correlations wrongly in four ways (an off-by-one threshold, a distinct count joined
  on equal values, a dropped time span, invalid output), each shown with a trace.
- **Robustness.** Over 1,193 SigmaHQ process-creation rules, 440 can be evaded by copying the binary
  under another name and 35 of the rules that name `cmd.exe` by inserting carets, each with an
  event pair (by reading the sources, 3 of 4 sampled rename witnesses and 4 of 5 caret witnesses
  are real evasions). At least five rules that already use Sigma's `windash` are still evaded by
  dashes `windash` does not list, according to ArgFuscator's models (U+2212 for certutil, U+2010
  for findstr, U+FE63 for reg).
- **Per event.** 1,071 of 1,193 SigmaHQ rules were proved equivalent to the KQL pySigma generates
  from them; 50 were refuted by real dialect and backend differences; 67 of 70 seeded KQL mistakes
  were caught. The median check took 3.1 ms; the solver builds for the browser.

No replayed counterexample in any spike disagreed with its independent evaluator.

opentide's premise is spec-driven development for agentic detection engineering. Agents write long
queries; a contract says what such a query must compute, and the prover either proves it or hands
the agent a concrete trace to act on. The loop of writing, refuting and repairing is
counterexample-guided synthesis with a language model as the synthesiser, and an agent's rewrite of
a reviewed query is proved equivalent to it or shown the event on which it differs. That only works
if the logic is expressive enough to say what a long query computes, if authors never write
obligations for facts a lint can check, and if a `proved` can be trusted without trusting the
search that found it.

## Detailed design

### 1. Affected specs

| Path | Change |
|---|---|
| `specs/contracts.md` | New. The proof language, obligations and implied obligations, assertions, printed witnesses, summaries, verdicts, fragments, trust levels. Appendix A is its normative text. |
| `specs/semantics.md` | New. The formal semantics (traces, the MIR, the language, the alert model) that the checker, the evaluator, the procedures and the lowerings are proved against, as the Verus `spec` functions of `opentide-semantics`; the certificate formats of section 12. |
| `specs/model.md` | New. The Tide event model: ECS's field names and categories, the `tide.*` fields ECS lacks, types and axioms; the binding catalogs; the mapping of `signal.entities` values to fields. |
| `specs/semantics/<language>-1.0.md` | New, one per language with a profile: the reference semantics of each operator and function, its value outside its domain, its nondeterminism, and the test-framework cases that confirm it. KQL, EQL and Sigma first. |
| `specs/mir.md` | New, informative. The four levels, the additions of Appendix A section 16, and provenance (section 9), for implementers and for `--mir`. |
| `specs/objects/rule-2.1.md` | New, after RFC 0012's `rule-2.0.md`: `rule.contract`, `detection.<platform>.contract.asserts`, `detection.<platform>.labels`, `detection.<platform>.context`, `rule.fidelity.false_positives[].when`, `rule.fidelity.blind_spots[].when`. Nothing is added beside the rule file. |
| `specs/exclusions.md` (RFC 0025) | An exclusion entry in a rule MAY name a `false_positive`; on a rule with a contract it MUST (section 14). |
| `specs/validation.md` | The `contracts` check, its codes and the lints of section 15. |
| `specs/backtest.md` | The alert model is named as the operational semantics of `alerts`. |
| `specs/languages/{sigma,s1ql,datadog,exabeam,yara-l}-1.0.md` | Amend "MUST NOT claim that a query matches events" (section 14). |
| `specs/platforms/index.md` | A "Prove" column. |
| `specs/sharing.md` | A shared rule carries its contract. |
| `fixtures/contracts/`, `fixtures/semantics/`, `fixtures/certificates/`, `fixtures/model/`, `fixtures/valid/rule-2.1*` | Section 16. |

`SPECS.md`, `rfcs/README.md`, `CHANGELOG.md`, `llms.txt` and `site/meta.json` gain their rows. The
objective model is unchanged.

### 2. Terminology

- **Trace:** a finite sequence of events with an end time, timestamps non-decreasing along it.
- **Contract:** a rule's `contract`: what its queries must compute, for every platform block.
- **Obligation:** one `ensures` entry, for one platform block and one tenant.
- **Behaviour, occurrence:** a spec function of one event, or one whose body is a `sequence`, a
  threshold or a `first_seen`; an occurrence is what it binds: the event, a sequence's steps, or a
  threshold's events (Appendix A, section 5).
- **Run:** one scheduled execution of a block and the window it reads; `span` is the longest stretch
  every run is guaranteed to see whole.
- **Context input:** a lookup, list, entity fact, model verdict or baseline that a contract
  quantifies over and each platform block binds (Appendix A, section 8).
- **Assertion:** an `asserts` entry of a platform block: a formula over the rows at a labelled
  stage of its query.
- **Precondition:** a `requires` entry: an assumption about the traces.
- **Spec function, ghost, lemma:** the items of a `spec` block or a `.proof` library, as in Verus.
- **Alert record:** one row of one alert a block raises; `alerts` is the set of them.
- **Provenance:** the set of events behind an alert record or a row (`a.events`, `r.events`).
- **Summary:** a statement of what a macro, function, data model or lookup means (section 8).
- **Deployed rule:** for one platform block and one tenant, the query text deploy sends (after
  modifiers and exclusions) together with the block fields that decide when and how it alerts.
- **MIR:** the mid-level representation of section 9.
- **Semantics:** the formal meaning of traces, the MIR, the language and alerts (section 12).
- **Reference semantics, semantics profile:** one language's operators and functions given meaning
  in terms of the semantics, with the tests on each platform that confirm each row.
- **Certificate:** the evidence a verdict carries, checkable without the search that found it.
- **Trust level:** `certified`, `checked` or `unchecked` (section 12).
- **Coverage:** for each node of a deployed rule, how the lowering modelled it and which macro or
  function it came through.
- **Counterexample:** a trace (or a pair) on which an obligation fails.
- **Example:** a shortest trace on which a behaviour holds, generated by the prover.
- **Witness:** an example or a counterexample, as the prover prints it (Appendix A, section 7).
  Witnesses are output only: nothing stores them. Not a test: tests, which inject logs into a
  platform or a simulator, belong to opentide's test framework.
- **Implied obligation:** a check every contract gets without writing it (section 4).
- **Lint:** a finding of `validate` that needs no contract.

### 3. Where contracts live

The contract is a mapping under `rule.contract` (`rule::2.1`); its keys are `spec`, `context`,
`requires` and `ensures` (Appendix A, section 1). `spec` maps a definition's name, with its
parameters, to a formula; each entry is a Verus `spec fn` whose types are inferred, and a YAML list
is a list constant. An `ensures` or `requires` entry is a formula, or a
mapping with `name`, `holds` and optionally `on`, `severity` and `accept`. A platform block MAY hold
`detection.<platform>.contract.asserts`, `labels` and `context`. A label is a comment at the end of a
query line (`// @NAME` in KQL, EQL, ES|QL, CQL and YARA-L; `` `comment("@NAME")` `` in SPL) that
names the rows the line's operator outputs; `let` names and EQL sequence steps are labels too. In
languages with no comments (Lucene, Kibana KQL, S1QL, Falco conditions), `labels` names a clause by
its exact text. `// @assert FORMULA` states an obligation about the rows its line outputs, with
`rows` naming them, and `// @tuning: NAME` labels an inline exclusion with the false positive it
tunes.
`context` binds each context input to what the platform reads (a watchlist, a reference list, a
lookup, another rule). Nothing lives beside the rule: the prover prints witnesses, one line per
event (Appendix A, section 7), and never writes them to disk. Libraries live under `proofs/lib/`
as YAML files in the same form as `spec`, with `lemmas` and `summaries`; their items are named by
path (`win::shells`), so nothing is imported, and the implementation bundles `std` and the libraries
of Appendix A, section 13.

`rule::2.1` adds only optional keys, so every `rule::2.0` document is a valid `rule::2.1` document.
The objective is untouched: `rule.signals` still names requirements, which carry no obligations.
Definitions several rules share go in a library.

A whole rule with two platform blocks, as it would be committed. It is version 4: version 3 used
Azure-Sentinel's `PotentialFodhelperUACBypass.yaml` query, and its proof failed three ways (below).
Version 4's Sentinel query fixes all three in the query, not in the contract; the Elastic block is
written for this RFC:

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
      handler_written(e): e is Registry
        && e.registry.key.to_lowercase().ends_with(r"\ms-settings\shell\open\command")
      fodhelper(e): e is Process && e.event.r#type.contains("start")
        && e.process.name.to_lowercase() == "fodhelper.exe"
      bypass: sequence(handler_written, fodhelper).within(1h).by((host.name, user.name))
    ensures:
      - exact(bypass)
  detection:
    sentinel:
      enabled: true
      status: STAGING
      severity: High
      query: |
        let writes = SecurityEvent
            | where EventID == 4657
            | where ObjectName endswith @"\ms-settings\shell\open\command"
            | project WriteTime = TimeGenerated, Computer, UserName = SubjectUserName,
                UserDomain = SubjectDomainName, ObjectName, NewValue;
        let starts = SecurityEvent
            | where EventID == 4688
            | where NewProcessName endswith @"\fodhelper.exe"
            | project StartTime = TimeGenerated, Computer, UserName = TargetUserName;
        writes
        | join kind=inner starts on Computer, UserName
        | where StartTime between (WriteTime .. WriteTime + 1h)
        | where not(Computer startswith "lab-ws")            // @tuning: Purple team replays
        | summarize StartTime = min(StartTime),
            arg_max(WriteTime, ObjectName, NewValue, UserDomain) by Computer, UserName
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
          [registry where registry.key : "*\\ms-settings\\shell\\open\\command"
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

What `opentide prove` reports (the layout is proposed):

```text
$ opentide prove rules/fodhelper-uac-bypass.yaml
contract  1 obligation; implied: every block, alert provenance, non-vacuity, tuning
bypass    a registry event on a key ending \ms-settings\shell\open\command, then
          fodhelper.exe starting, on the same host for the same user, within 1 hour
example   bypass holds on (generated):
  0s    registry  host=h1 user=u1 registry.key=…\ms-settings\shell\open\command
  40s   process   host=h1 user=u1 name=fodhelper.exe event.type=start

sentinel  coverage    let, where, project, join kind=inner, between, summarize,
                      arg_max, split: exact
          bindings    host.name = Computer; user.name = SubjectUserName (4657),
                      TargetUserName (4688); process.name = the file name of
                      NewProcessName, which 4688 always gives as a full path
          runs        every 1h over 2h15m, 5m ingest delay: span 70m, longer
                      than the 1h a bypass may take
          tuning      "Purple team replays": every row the @tuning line removes
                      passes its when
sentinel  exact(bypass)                        proved     certified
sentinel  implied: alert provenance            proved     certified
          Host.FullName = Computer, Account.Name = UserName = SubjectUserName of
          the 4657 event behind the alert, in role principal

elastic   coverage    sequence by, with maxspan, registry where, process where: exact
          alert       the sequence alert keeps the fields both events share:
                      host.name and user.name, the sequence's keys
          runs        every 5m over 75m, 5m ingest delay: span 65m
          suppression by host.name, user.name for 1h: an excused bypass has an
                      earlier alert with its key
          tuning      "Purple team replays": inside its when
elastic   exact(bypass)                        proved     certified
elastic   implied: alert provenance            proved     certified

implied   every block: both blocks meet every obligation
implied   non-vacuity: bypass holds on the example above
lint      none
# Worked by hand from both queries, the event model and each platform's documented
# behaviour, for draft 9 of the proposal; nothing ran, so no timings are shown.
```

The contract's one written obligation is `exact(bypass)`; the report lists the implied checks with
it. The definition is read back in English and the example is generated, so the author sees what
`bypass` means before trusting a proof of it. The runs lines are not verdicts: they show that each
block's `span` covers the hour a bypass may take, which `catches` needs. Version 4's verdicts were
worked out by hand from both queries, the documented fields of events 4657 and 4688, and EQL's
documented sequences. That an EQL sequence's alert keeps only the fields its events share is how
Kibana's sequence alerts read; a test on a tenant should confirm it before a verdict rests on it.

Version 3, with Azure-Sentinel's own query, against the same contract:

```text
$ opentide prove rules/fodhelper-uac-bypass.yaml     # version 3: the public Sentinel query
sentinel  exact(bypass)                        refuted    certified
  # catches: 30 s apart in one run, but in different bin(TimeGenerated, 1h) hours
  3590s  registry  host=h1 user=u1 registry.key=…\ms-settings\shell\open\command
  3620s  process   host=h1 user=u1 name=fodhelper.exe event.type=start
  # only: fodhelper first, the registry write 100 s later; the join ignores order
  0s     process   host=h1 user=u1 name=fodhelper.exe event.type=start
  100s   registry  host=h1 user=u1 registry.key=…\ms-settings\shell\open\command
sentinel  implied: alert provenance            refuted    certified
  # Account reads TargetAccount of the 4657 event, which has no target account;
  # the binding catalog gives 4657's user as SubjectUserName
lint      schedule_gap: look-back 2h < frequency 2h + window 1h   (validate, no proof)

# Version 4 fixes all three: it joins on the host and the user, keeps a start that
# comes after the write and within an hour, reads the account from SubjectUserName,
# and runs every hour over 2h15m.
# The spike found both counterexample shapes; the rest was worked by hand.
```

Both traces against `exact` are the whole-query spike's. The provenance check fails because event
4657 records the account that changed the value in its Subject fields and has no target account,
so the alert's account is always empty.

### 4. Proved or linted

Facts about the file are lints of `validate` (section 15), never obligations: `schedule_gap`,
`alert_column_missing`, `latency_over_budget`, `suppression_hides_key`, `logsource_undeclared`,
`fidelity_expired`, `exclusion_expired`, and the logic lints of the MIR. An implementation MUST NOT
require a contract for any of them. The schedule is still part of what `alerts` means, so a block
whose look-back is too short also fails a completeness obligation, with the trace that straddles two
runs.

A contract is for what the query computes:

| Obligation | Says | Typical formula |
|---|---|---|
| Completeness | every occurrence of a behaviour that fits in one run alerts, with its key | `catches(B)`, keyed on B's `by`; `catches(B).by(key)` |
| Soundness | every alert has an occurrence among its events | `only(B)` |
| Both | | `exact(B)`, `exact(B).by(key)`, `exact(B).strict()` |
| Data flow | an alert's value is a given event's value | `carries(user.name == handler_written.user.name)` |
| Stage facts | the rows at a stage satisfy a formula | `// @assert rows.all(\|r\| …)` on the query line, or `asserts` at a label |
| Equivalence | a block against a past version or another rule | `--against REV`, `--same-as UUID` |
| Robustness and noise | alerts survive an evasion class, or events added to the trace | `exact(B).robust_to(rename(process.executable), …)`, `alerts_on(trace.with(e))` |

Each shape can also be written out with quantifiers; `catches`, `only`, `exact` and `carries` are
`std` spec functions that build in the runs and suppression (section 7).

Every contract also gets these **implied obligations**, never written and reported like any other:

| Implied | Says | Replaces |
|---|---|---|
| Every block | each obligation holds on every platform block of the rule | `agree(…)`; a rule with no contract still gets it |
| Alert provenance | every entity an alert maps is read, through the binding catalog, from an event behind the alert in the matching role, or is a constant of the query | an obligation per entity |
| Non-vacuity | every behaviour and every obligation's premise can hold; the example is printed | stored witnesses |
| Tuning | every exclusion removes only alerts its false positive's `when` explains | (section 5) |

### 5. Fidelity

RFC 0012's `fidelity.false_positives[]` and `fidelity.blind_spots[]` gain an optional `when`: a
test in the proof language on one event, fields written bare, or on an occurrence `o`. A `when` MAY
call spec functions and read the query's values (`query.value(label)`). With it:

- A **blind spot** exempts, in every `catches`-shaped obligation, the occurrences that have an event
  passing the test, or whose occurrence does (`when: o.straddles(tumbling(20m))` declares what a
  query's tumbling bins cost against a sliding intent). Coverage lists it. When the rule alerts on
  every such occurrence anyway, the hint `blind_spot_stale` says so.
- A **false positive** exempts, in every `only`-shaped obligation, the alerts that have an event
  passing the test.
- Every RFC 0025 exclusion on a rule with a contract MUST name a false positive (`false_positive`),
  and so MUST every inline exclusion in its queries, with `// @tuning: NAME` or `labels`. Each MUST
  remove only alerts whose events pass that `when`, read through the block's bindings, or the
  implementation reports `exclusion_undeclared` with the trace it would hide. The occurrences such
  an exclusion removes are exempt from completeness.
- The intent may not be defined by the implementation: a formula in `spec`, `requires` or `ensures`
  that reads `query.value` or a query's own `let` value is the error
  `contract_circular`. Fidelity `when`, assertions and summaries may read the query.

### 6. The language

The proof language is first-order logic over finite timed traces with aggregation, read in MFOTL
(Basin, Klaedtke, Müller and Zălinescu) with an operational alert layer: the backtest's alert model.
Its syntax is **Verus's specification expressions, unchanged**, with nothing added to the grammar:
every formula in this RFC and Appendix A parses with `verus_syn` (checked with 0.0.0-2026-12-06-0432
on 2026-12-20). The implementation parses contracts with its own lossless parser on
`opentide-parse`, because the language server needs recovery and exact positions, and holds it to
`verus_syn` in tests; `opentide prove --emit verus` prints a contract as Verus `spec fn`s over the
types of `opentide-semantics`. Creusot's Pearlite was considered: it lacks `<==>`, `is`, `&&&` and
`|||`, and Creusot is LGPL, while opentide already verifies 27 crates with Verus.

A contract brings vocabulary, not syntax. Methods take Rust's names where Rust has one
(`to_lowercase`, `starts_with`, `ends_with`, `contains`, `any`, `all`, `filter`, `map`, `len`);
options are builder methods (`.within(1h)`, `.by(host.name)`); durations are suffixed literals
(`30m`, as Verus writes `5int`); categories are tested with `is` (`e is Process`); and fields named
like Rust keywords take raw identifiers (`e.event.r#type`). A sequence's steps are named by their
behaviours (`handler_written.user.name`). It has no keyword per behaviour; a sequence, a threshold or
an ancestry is a spec function, and `std`'s combinators are spec functions an implementation
recognises after normalising. Its values (Appendix A, section 2) include `trace`, `alerts` (one
record per alert row), `alerts.unsuppressed`, `alerts[p]`, `rule(UUID).alerts`, `alerts_on(t)`,
`a.events`, `a.event(B)`, `a.row`, `a.outcome`, `a.matched`, `a.entities(T)`, `a.run`, `runs`,
`span`, `same_run`, `rows` in an assertion, `t.with(e)`, `t.without(e)`, `e.event.ingested` (when an
event arrived, the second clock of section 9) and context inputs. `window(B)` states several numbers
over one window, and `.skew(d)` lets a sequence's steps from sources whose clocks disagree be out of
order by up to d (draft 0.12). A formula is a plain YAML string; one that starts with `!`, `&`, `|`,
`[`, `{` or `"`, or holds `: ` or ` #`, goes in a block scalar, which the language server flags and `opentide fmt` applies.

Learning it comes in levels (Appendix A, section 14): level 1 is a rule's behaviours and
`exact(B)`, which needs fields, `==` and `!=`, `to_lowercase`, `contains`, `starts_with` and
`ends_with`, `&&`, `||` and `!`, and one combinator; the language server offers a template per rule
shape and reads every definition and verdict back in English. Fields follow the **Tide event model**: ECS's
names and categories, with roles (`principal`, `target`, `src`, `observer`), the categories `api`,
`syscall`, `alert` and `sample`, process relatives as values and views defined in libraries, bound
to each platform's columns by a binding catalog (a column, a function of
one column, or a table of derived values). `process.parent.name` is the file name of
`ParentProcessName` on Sentinel's `SecurityEvent`, `InitiatingProcessFileName` on Defender,
`Processes.parent_process_name` in Splunk's CIM and itself on Elastic.

The language is undecidable in general, like Verus's and Dafny's. Section 11 names the fragments an
implementation decides; outside them it answers `bounded(k)`, and assertions, and lemmas in
libraries, let an author split a proof into fragments, as Verus's hints do.

### 7. Obligations and verdicts

For a deployed rule R, an obligation F holds when F is true on every trace σ that meets the
contract's `requires`, for every value of the ghosts, every table of the relations, every
interpretation of the uninterpreted and opaque nodes, and every resolution of the nondeterministic
nodes, with `alerts` read through the alert model, outside the blind spots and false positives of
section 5. An assertion holds when its formula is true of the rows at its label on every such σ.

A conforming implementation:

1. MUST answer `refuted` only with a counterexample that the evaluator of section 12 has run;
2. MUST answer `proved` only when the obligation holds in the sense above;
3. MUST answer `bounded(k)` when it covered every trace of at most k events and no more, and mark it
   `vacuous` when k is below what the formula needs;
4. MUST answer `unknown`, with a reason, when it cannot do any of these within its budget;
5. MUST attach to every `proved`, `refuted` and `bounded(k)` its trust level (section 12);
6. MUST print the coverage of the deployed rule, the macro or function each node came through, and
   every assumption, blind spot, false positive and `accept` a verdict uses;
7. MUST report the semantics profiles, binding catalogs and summaries, with their versions, that a
   verdict rests on;
8. MUST check the implied obligations of section 4 for every rule with a contract, and report each
   with its verdict;
9. MUST print an example for every behaviour of a contract, and MUST NOT require any file beside the
   rule for a proof.

`catches(B).by(key)` holds when every occurrence o of B whose events fit in one run's window raises
an alert a whose events meet o's, with the same key; an occurrence is excused if an alert with that
key was raised within the suppression period; with no `.by`, the key is B's own `by`. `only(B)`
holds when every alert has an occurrence of B among its events; `exact` is both, and
`exact(B).strict()` drops the run and suppression allowances. `carries(f == expr)` holds when every
alert's field `f` equals `expr` evaluated on the occurrence behind it, whose steps `expr` reads by
name. What the allowances cost MUST be reported: the derived blind spot "an occurrence that
spans two runs' windows", with `span`, and the configurations where `span` is 0.

An obligation MAY carry `accept: bounded`, `unknown` or `nondeterministic`, with `reason`, `owner`
and `expires`: RFC 0039 may then promote the block without a proof. `accept` never accepts
`refuted` and never changes the verdict; reports show both.

### 8. Macros, functions and summaries

Agents write long queries with macros, user-defined functions, subsearches and stateful commands.
The proof reaches through them in three ways.

**Expansion with provenance.** Before lowering, the implementation substitutes SPL macros (with
arguments), KQL `let` functions with parameters, stored functions, ASIM and solution parsers and
SPL `foreach`. Splunk macros resolve as `validate` resolves them for a tenant (RFC 0033: the file,
the tenant's snapshot, then the bundled catalogue). Every expanded node MUST keep its provenance,
the call site and the definition, so coverage lines and counterexamples point at the rule's own
text and name the macro they went through. A call with no definition and no summary is
`contract_unresolved`, never empty. Languages embedded in a query lower through their own
parsers: ES|QL's `KQL("...")` through Kibana KQL's parser with Elasticsearch's precedence, where
`AND` and `OR` bind equally and group from the right, unlike Kibana's, PCRE in SPL `rex` through the regex front end,
`GROK` and `DISSECT` patterns into transducers.

**Summaries.** What a name means, when its body should not or cannot be read, is stated once in a
library's `summaries` under `proofs/lib/` (Appendix A, section 8):

| Kind | For | Verdicts | Rules it clears in the census |
|---|---|---|---|
| `source` and `fields` | data models, source macros | exact | 1,103 SPL rules (three datasets cover 950); 115 source macros in 1,139 rules |
| `tenant_hook` | tuning hooks such as contentctl's `*_filter` | `complete` reported assuming the hook passes everything | 2,259 SPL rules |
| `relation` | lookups, watchlists, `externaldata`, `ENRICH` | hold for every table | SPL 148, KQL 68, ES|QL 2 |
| `expand: catalog` | ASIM and solution parsers, once their bodies are imported from Azure-Sentinel (the bundled catalog holds their schemas and parameters, not their bodies) | as the expanded query | 148 KQL rules (ASIM 128, solution parsers 20) |
| `uninterpreted` | geo-IP, hashes | hold for every such function | geo-IP 29, hashes 16 |
| `opaque` | anomaly models, LLM calls, SPL `map` | `unknown(opaque)` where they matter | 50 rules stay |
| `contract` | a function or macro with a contract of its own | modular | — |

**Contracts on functions.** A function or macro MAY carry its own contract. The implementation
proves the body against it once and uses the contract, not the body, at every call site, as Verus
and Dafny verify functions one at a time. An agent that factors a long query into functions gets a
proof per function and a short proof of the whole.

The census behind these numbers parsed every rule with opentide's own parsers, after expansion:

| Language | Rules | Exact | Exact or nondeterministic | Bounded, nothing opaque | Opaque node |
|---|---|---|---|---|---|
| SPL, without summaries | 2,261 | 36.4% | 1.0% | 9.8% | 52.8% |
| SPL, with summaries | 2,261 | 81.5% | 1.1% | 15.6% | 1.6% |
| ES\|QL, with summaries | 613 | 65.6% | 2.0% | 28.5% | 3.9% |
| KQL, without summaries | 2,579 | 50.5% | 6.1% | 35.0% | 8.4% |
| KQL, with summaries | 2,579 | 52.2% | 6.7% | 39.4% | 1.8% |

A rule's bucket is its worst node. The classes were assigned by hand and the census is syntactic.
SPL and ES|QL exclude display-only aggregates from the bounded count and KQL does not.

Long queries also need the search to stay small: only nodes upstream of firing are decided
(slicing); when an obligation and a query key on the same entity, each key's events are decided apart
(partitioning); each sub-plan's result is cached by a hash of its lowered form, so an edit re-proves
only what it changed; and each obligation has a work budget, whose exhaustion is `unknown(budget)`
naming the sub-plan that used it.

### 9. The MIR

The MIR (mid-level intermediate representation, a term from compilers) is what every query and
every obligation is translated into before anything is decided. A KQL query, an EQL query, a Sigma
rule and a contract say the same kinds of things with different hidden rules: whether `==`
ignores case, what a missing field does, how a window is cut, what a join does with ties. Lowering
makes each hidden rule an explicit field of a node, so two lowered programs can be compared
mechanically and one prover serves every language. The four levels nest: an **alert** model runs
a **plan**; a plan's nodes hold **predicates**, yes-or-no tests on one event; predicates test
**terms**, values computed from one event's fields. Its shapes borrow from Materialize's MIR
(`MapFilterProject`, join equivalence classes; design only, the code is under the Business Source
License), PRQL's RQ, Substrait's function options and rsigma-ir's matchers.

| Level | Nodes |
|---|---|
| **Term** | `Field(path)`, `Const`, `Call(function, args)` where each function carries its decision class from the semantics profile: rational function, prioritised transducer (regex captures), recognisable relation (several variables), regular relation (decimal conversion), linear arithmetic, bounded (JSON depth), uninterpreted (a summary), opaque. `List(k)`: multivalue fields and JSON arrays up to a bound. `Scalar(plan)`: a one-row sub-plan read as a value (`toscalar`) |
| **Predicate** | Boolean combinations of atoms over terms: `Present`, `Str{op, fold, values, quantifier}` with `op` in `Eq`, `Prefix`, `Suffix`, `Contains`, `Term`, `Glob`, `Regex{dialect, anchored}`, `fold` in `Exact`, `Ascii`, `Simple`; `Num`, `Ip`, `Time` intervals; `Enum`; `Cmp(term, op, term)`; `Opaque`. Two-valued: every language's nulls and three-valued logic are settled in its lowering |
| **Plan** | `Source{dataset}`, `MapFilterProject`, `FlatMap` (`mv-expand`), `Reduce{keys, aggregates, window}` with `window` in `Tumbling`, `Hopping`, `Sliding`, `Session`, `Run` (the scheduled run's range); `InlineReduce{keys, aggregates}` (`eventstats`, `INLINE STATS`); `Window{order, partition, frame, reset}` (`streamstats`, `prev`, `next`, `row_*`); `Session{keys, maxspan, maxpause, starts, ends}` (`transaction`, `row_window_session`); `Apply{per, plan}` (`mv-apply`, `partition`); `Automaton{states, transitions}` (`scan`; `Sequence` is its special case); `Join{kind, equivalences, within, multiplicity}`, `SemiJoin` and `AntiJoin` (subqueries), each leg with its result cap; `Sequence{steps, keys, within, order, until}`, `Absence`, `Lineage`, `Union`, `Let`/`Get`, `Relation{name, keys, columns}` (lookups, watchlists), `Limit`, `TopK`, `Dedup`, `Opaque{span, reason}`. Each node records its missing-key policy, tie order and window edges, and whether it is nondeterministic |
| **Alert** | The backtest's `AlertModel` and `Schedule` (`specs/backtest.md`): run schedule, look-back, delay, trigger, alert unit, deduplication, suppression, caps, incident grouping |

Lowering is **total**: every node of a query becomes MIR, and a node the profile cannot model
becomes `Opaque` with its span and reason. A census test in each language crate fails when an
operator or function of the language's catalog has no class in its semantics profile, as the
backtest classifier's census does today. Every node keeps the source span it came from and, after
expansion, the macro or function it came through, which gives the coverage report and lets a
counterexample name the query line that decided it.

**Coverage.** Every entry of opentide's catalogs for SPL (444), KQL (676), and ES|QL and EQL (496)
was classified by how it lowers, and so were the 553 named functions and keywords and 124 constructs
of the other ten languages (Evidence). Every entry lowers: exactly as terms and predicates (486) or
as a plan (218), up to a bound (435), nondeterministically (114), through a summary (175), or as an
opaque node (182, mostly vector search, machine learning and AI functions). Weighted by what 5,453
real rules use, 90.2% lowers exactly, 5.2% is bounded, 1.9% nondeterministic, 2.6% needs a summary
and 0.15% is opaque. Nesting lowers too: SPL subsearches and `foreach`, KQL's nine joins,
`materialize`, `mv-apply`, `partition` and `scan`, and ES|QL's `LOOKUP JOIN`, `FORK` and
`INLINE STATS` are plan nodes, and macros and functions expand first (section 8). Appendix A,
section 16 lists the fourteen MIR additions this takes: run terms, an alert payload, a bounded `Map`
sort, multivalue modes, estimates, limits with an origin, join kinds and relation match modes, order
and ties, typed coercion, sources with a plan prefix, a field's mapping, `Bytes`, `AlertsOf(rule)`
sources and a `Sink` node. Four shapes stay opaque by design: SPL `map`, column sets that depend on
the data (`chart by`, `xyseries`, `spath` with no path), a subsearch whose value names an index or a
command, and KQL's `fork`, `facet` and graph operators.

**Is the node set enough? Two long rules, lowered.** Splunk's 246-line "HTTP Base64 Activity With
JVM Errors" (five sources, `rex`, a 1 s `bin`, two `stats`, `eventstats`, two `mvexpand`, a JSON
round trip, the `get_asset` lookup) and Elastic's 144-line ES|QL "Entra ID Sign-in Brute Force
Attempted (Microsoft 365)" (a 15-minute `STATS` with 37 aggregates and a three-way `CASE`) lower
with the nodes above and no `Opaque` node (Evidence). The node set is enough. Five things in how
nodes are read are not, and this RFC adds them:

| Addition | Why | Found in | Prior art |
|---|---|---|---|
| **Two clocks per event**: when it happened (`timestamp`) and when it arrived (`event.ingested`, Splunk's `_indextime`). The alert level says which clock a run selects on; `requires`, or the delay the tenant declares, bounds the gap per event instead of fixing one constant delay | Splunk selects on `_time`, so an event that arrives after the run covering it is seen only if a later run still covers it. Kibana's timestamp override selects on arrival while the query buckets on `@timestamp`, so one bucket can be split between runs. The report gives the largest delay a schedule tolerates: 14m42s and 30m for the two rules | both | Dataflow and Beam's watermarks and allowed lateness; Feldera's `LATENESS` column annotation, defined in DBSP |
| **Where-provenance on aggregates**: every output value of a `Reduce` records the input event it came from, beside the row's why-provenance | `max(argument_error)` and `max(decoder_evidence)` can come from two different log lines, so the alert's two conditions hold on no single event; per-row provenance cannot show it. `carries` and alert provenance read it too | Splunk | Buneman, Khanna and Tan, "Why and where" (ICDT 2001); provenance semirings |
| **Absence as a value of terms**: `Missing`, `Null` and multivalue are explicit at the term level, and each function's rule for them comes from the language profile. Predicates stay two-valued, settled by those rules rather than case by case | In ES|QL, `!=` on a missing value is null and `WHERE` drops the row, so the rule's user-agent exclusion also removes every failure with no user agent. SPL's `case` with no match is null, and `coalesce` reads past it | ES|QL, Splunk | SQL's three-valued logic; Elastic's ES|QL null reference |
| **Proved idiom rewrites**: the e-graph's rules gain lemmas that turn an idiom into the node it emulates, each with its side condition: bucket-and-expand into a band `Join`, `json_object` then `spath` into the value, a number and its `tostring` as one group key | Splunk's rule joins requests to JVM lines in time by putting each request in four 15 s buckets (`mvappend`, `mvexpand`, `eventstats`). As a band join, the time search treats it like any join; the side condition, that four buckets cover the band, is linear arithmetic with remainders | Splunk | rewrite-based optimisers (Cascades); egg's conditional rewrites |
| **Runs as a stream**: the alert level's runs, repeats, suppression and late events defined in DBSP's calculus, streams of Z-sets (multisets with signed weights), so "what run n reads that run n−1 did not" is an operator the checker can state rather than prose | the ES|QL rule reads each bucket in up to four runs; suppression keys and the arrival bound need one definition | ES|QL | DBSP (Budiu and others, VLDB 2023), the model under Feldera; a design reference only, since proved crates depend on vstd alone |

Version 3's Sentinel block (section 3), lowered (the layout is a proposed `opentide prove --mir`):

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

The catching half of `exact(bypass)`, as an earlier draft keyed it on the host alone, lowered through the Sentinel binding catalog:

```text
obligation  forall w, p in trace:
              bypass(w, p) && !blind_spot(p) && !excluded(p)
                ==> exists a in alerts: a.host.name == p.host.name
            // normalised: the left is a keyed sequence, the right
            // is Complete { by: host.name } over the block's alerts

plan    Sequence { by: [ host.name ], missing key: drop,
                   order: trace order, ties: allowed,
                   maxspan: 3600s inclusive, until: none }
        ├─ step 1: Filter(handler_written) └─ Source(registry)
        └─ step 2: Filter(fodhelper)       └─ Source(process)

pred    handler_written
          = Str(lower(registry.key), Contains, exact,
                "software\classes\ms-settings\shell\open\command")
        fodhelper = Str(process.name, Eq, simple fold, "fodhelper.exe")
        blind_spot
          = fodhelper ∧ ¬Str(lower(process.parent.name), In, exact,
                ["cmd.exe", "powershell.exe", "powershell_ise.exe"])

term    (the Sentinel binding catalog, for SecurityEvent)
        Source(registry)    = SecurityEvent where EventID == 4657
        Source(process)     = SecurityEvent where EventID == 4688
        registry.key        = StripPrefix(ObjectName,
                                re"\A\\REGISTRY\\[^\\]+\\")
        process.name        = Process
        process.parent.name = Basename(ParentProcessName)
        host.name           = Computer
        user.name           = SubjectUserName (4657),
                              TargetUserName (4688)
        lower(x)            = Unicode lowercase
        // StripPrefix, Basename and lower: class rational function
```

The prover compares the two level by level. At the term level, both `RegistryKey` and
`registry.key` are functions of `ObjectName`, so each test is pulled back through its function to a
regular language over `ObjectName`. At the predicate level, automata per field compare the step
filters (`has` wants a word boundary that `contains` does not; `endswith "cmd.exe"` also accepts
`acmd.exe`). At the plan level, both sides key on the host, so each host is independent, and a
search over traces with symbolic timestamps finds the two traces of section 3. At the alert level,
arithmetic on the block finds the schedule gap, which is also the `schedule_gap` lint. Each trace is
then run by the verified evaluator of section 12. Provenance is a fifth concern across the levels:
every row of every plan node carries the set of events it came from (why-provenance, as in
provenance semirings), which gives `a.events`, `r.events` and column lineage.

### 10. Obligations beyond a column

Four obligations a field-existence check cannot state, each on a real kind of rule (the full worked
set, with verdicts, is in the proposal's page). Every formula below parses with `verus_syn`.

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
  ensures:
    - name: respelling a parameter keeps the alert
      holds: |
        forall|e: Event, e2: Event| ps_abbrev(e, e2)
          && alerts.any(|a| a.events.contains(e))
          ==> alerts_on(trace.without(e).with(e2))
                .any(|b| b.events.contains(e2))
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
          // @assert rows.all(|r| r.events.all(|e|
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
      && distinct(failed, user.name).by(source.ip)
           .within(30m).at(s) >= 10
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
  ensures:
    - name: a later sign-in cannot take an alert away
      holds: |
        forall|e: Event| alerts.all(|a|
          alerts_on(trace.with(e))
            .any(|b| b.user.name == a.user.name))
detection:
  sentinel:
    query: |
      SigninLogs
      | summarize arg_max(TimeGenerated, *) by UserPrincipalName
      | where RiskLevelDuringSignIn == "high"
```

Refuted by a normal sign-in after a risky one: `arg_max` keeps the later row and the filter drops
it.

Most contracts are shorter. From the 50-rule study, Azure-Sentinel's Defender XDR rule for Qakbot's
discovery commands, trimmed:

```yaml
# Defender XDR "Qakbot discovery activities"
# (Azure-Sentinel), with a contract
contract:
  spec:
    recon(e): |
      let n = e.process.name.to_lowercase();
      let c = e.process.command_line;
      e is Process
        && ["mobsync.exe", "explorer.exe"]
          .contains(e.process.parent.name.to_lowercase())
        && (n == "net.exe" && c.has_all(["view", "/all"])
          || n == "whoami.exe" && c.has("/all")
          || n == "nslookup.exe"
            && c.has_all(["querytype=ALL", "timeout=10"])
          || n == "netstat.exe" && c.has("-nao")
          || n == "arp.exe" && c.has("-a")
          || n == "ping.exe" && c.has("-t")
            && c.ends_with("127.0.0.1"))
    burst: distinct(recon, process.command_line)
      .by(host.id).within(5m) >= 3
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

### 11. Deciding the obligations

The procedures are not normative, and none of them is trusted: section 12 checks what they find. The
reference implementation uses these, all safe Rust, I/O-free and buildable for the browser, after
normalising each formula and recognising the `std` combinators and the fragments they fall in:

- **Terms and single events:** backward pre-images of regular languages through the term graph
  (rational functions as transducers, regex captures as prioritised transducers, decimal conversion
  as a regular relation), products of deterministic automata over UTF-8, breadth-first search for
  the shortest witness; a DPLL search over atoms on top. Lists unroll to their bound.
- **Behaviours inside behaviours:** each occurrence becomes a derived event with its keys and the
  time of its last event, and the outer procedure runs on top: proved by normal form when each part
  has one, bounded otherwise.
- **Data flow:** column lineage through the MIR to a term over one event, then term equality;
  complete where the lineage is a term, bounded through aggregates.
- **Assertions:** the same procedures on the sub-plan up to the label; a proved assertion is then a
  fact for every obligation downstream. **Lemmas** are proved once by their own fragment and used
  as facts.
- **Linear aggregates:** Presburger arithmetic over the window's aggregate values with what a trace can
  realise (`distinct <= count`, `min <= max`, `avg` as `sum` over `count`), complete for one key and
  one window when every comparison is linear.
- **Value functions:** Levenshtein automata for `levenshtein(s) <= k`; transducers for the public
  suffix list, paths and URL parts; linear arithmetic with remainders, the zone's transitions as
  cases, for calendars. `entropy()` is uninterpreted with length bounds.
- **Relational obligations** (two blocks, `--against`, `--same-as`, `alerts_on(t.with(e))`, robustness):
  the product of the two lowered queries, or of a query with itself; **exclusions inside false
  positives:** implication between predicates through the bindings.
- **Windows and counts:** normal forms first (`> n` is `>= n+1`; `count >= 1` is a filter; `n`
  identical sequence steps within d are `count >= n` within d; equal shapes whose filters are proved
  equivalent are equivalent). Then multiplicity templates (n copies of one witness at one instant,
  across a bin edge, or spread over the window), each confirmed by the concrete evaluator, which
  refute thresholds of any size cheaply. Then linear integer arithmetic over multiplicities.
- **Sequences, joins, subqueries, inline aggregation and per-row sub-plans on one key:** partition
  elimination (each key's subtrace is independent), then a symbolic trace search with
  difference-bound matrices over timestamps and equality classes over keys, up to k events.
- **Ordered windows, sessions and state machines:** k-induction over each key's state, with
  invariants proposed by abstract interpretation over intervals and octagons; trace search, bounded,
  where no invariant is found.
- **Timed sequences on one key:** reachability over zones with subsumption and extrapolation, on
  the same difference-bound matrices, in place of enumerating event orders.
- **Plans:** equality saturation over plan rewrites, on an e-graph of our own with explanations and
  step limits, the normal forms above being its first rules; `egg` 0.11 is its test oracle.
- **Ancestry:** regular path queries over `parent`; containment of conjunctive queries with
  comparisons where depth is bounded.
- **Uninterpreted functions and relations:** congruence closure over the trace's values.
- **Robustness:** a pair product with the class's transducer, per field.
- **Alert level:** arithmetic on the block (look-back against interval, window and delay), then
  bounded runs of the backtest simulator.

**The engine.** The reference implementation decides every fragment above with one engine of its
own and links, bundles and requires no SMT solver:

- **Safe Rust, proved.** Every crate keeps the workspace's `forbid(unsafe_code)`, with no FFI and no
  C or C++ dependency. From the parse check to the verdict, every crate, the orchestrator included,
  is Verus-verified and depends on `vstd` alone (section 17). The
  same build runs in the command line, the language server and the browser (the spike's per-event solver built to 1.3 MB of WebAssembly).
- **One procedure per kind of fact**, combined over the Boolean structure by a small CDCL core with
  theory propagation (CDCL(T)): symbolic automata over character classes, built lazily, with
  antichains, bisimulation up to congruence, counters for bounded repeats and one Aho–Corasick
  automaton per literal list; transducers; union-find with congruence closure; difference-bound
  matrices with residues for bins, and zones over them; small linear integer systems; k-induction
  with abstract interpretation for stateful nodes; e-graphs for plans. A lazy search over abstract
  traces, symmetry-reduced and shortest first, refutes what the others do not prove.
- **Considered and left out, for now:** full IC3/PDR (the one Rust implementation, `rIC3`, is
  GPL-3.0 on crates.io and links C++ SAT solvers), BDDs (no certificates, weak on arithmetic),
  Presburger arithmetic by automata (triple-exponential, no certificates), CEGAR (the repeated work
  across tables is what the certificate cache removes) and model counting (no Rust implementation).
- **Shared, frozen data.** Terms, predicates and automaton states are hash-consed and named by 32-bit
  ids, frozen before the search and shared by reference; each task has a scratch arena. Automata and
  sub-proofs are cached by a hash of what they depend on, and certificates under the hash of the
  obligation, the lowered block, the semantics version and the checker version; a cached proof's
  certificate is re-checked, never trusted.
- **Concurrency.** Every (rule, block, tenant, obligation) is a task on a verified pool over vstd's
  threads (section 17); inside a
  task, independent parts (each field, each key's events, each case of a split) run in parallel, a
  prover and a refuter race, and large Boolean problems split by cube and conquer. In the browser,
  which has no `std` threads, the same orchestrator runs with one worker.
- **Determinism.** Budgets count steps, not time; results merge in a fixed order; the shortest
  counterexample wins with a fixed tie-break. A verdict, its certificate and its trace never depend
  on the machine or the schedule, and anything over budget is `unknown(budget)`, never a hang or a
  crash.
- **No SMT solver.** If counting `unknown(fragment)` verdicts on public corpora ever shows obligations
  only an SMT solver settles, one MAY run out of process as untrusted search, and its answer counts
  only through a proof section 12 checks. Verus, which verifies the checker, uses Z3 when opentide is
  built; nothing of it ships.

The spikes ran this way on one thread: a median of 3.1 ms (p95 254 ms, slowest 20.1 s) to compare
each of 1,193 SigmaHQ rules with its KQL port, under 3.5 ms for every threshold and sequence pitfall,
86 ms to 15 s for whole Sentinel rules with joins, and 0 disagreements in more than 11,500 replayed
counterexamples. The slow cases (bounded repeats, case-folded alternations, long negated `contains`
lists, three-step sequences, repeated automata) each have an answer above. Targets, not yet
measured: in the editor, a p95 under 50 ms for a one-event obligation and under 250 ms for windows
and sequences, on one thread. VeriMon (MFOTL) cross-checks the semantics nightly.

### 12. Trust

**The semantics.** One definition of meaning, the Verus `spec` functions of `opentide-semantics`:
traces; `eval_term`, `eval_pred`, `eval_plan` and `alerts_of` (with the block's schedule) for the
MIR; `holds(formula, trace)` for the language. The evaluator, the checker, the procedures and the
lowerings MUST be proved against this one definition. VeriMon, an MFOTL monitor verified in
Isabelle, cross-checks it nightly on random traces.

**The checker.** `opentide-check` is executable Rust verified in Verus, with no `external_body`,
`assume` or `admit`. Its contract is the whole guarantee:

```rust
// opentide-check: the only code that decides if a verdict counts
fn check(ob: &Obligation, cert: &Certificate) -> (ok: bool)
    ensures ok ==> match cert {
        Certificate::Trace(t) =>        // a refutation
            valid(t@) && requires_hold(ob@, t@)
                && !holds(ob@, t@),
        Certificate::Bounded(k, _) =>   // nothing up to k events
            forall |t: Trace| valid(t) && t.len() <= k
                && requires_hold(ob@, t) ==> holds(ob@, t),
        _ =>                            // a proof
            forall |t: Trace| valid(t)
                && requires_hold(ob@, t) ==> holds(ob@, t),
    }
```

**Certificates.** Every verdict carries one:

| Step | Found by (untrusted) | Certificate | Checked by |
|---|---|---|---|
| a refutation, in any fragment | any procedure | the trace | the verified evaluator runs the lowered block on it and evaluates the formula |
| boolean structure over atoms | the CDCL core | an LRAT proof | a verified LRAT checker |
| tests on one event: equivalence | automata products, pre-images | a bisimulation up to congruence | closure, pair by pair |
| tests on one event: inclusion, emptiness | the same | an inductive invariant over the automaton's states | closure, state by state |
| time constraints | difference-bound matrices | a negative cycle per infeasible region | the cycle's weights |
| linear arithmetic over counts and times | Fourier–Motzkin, simplex, the Omega test | Farkas coefficients; cutting-plane steps (VeriPB) where integrality matters | multiplication and addition; each step |
| normal forms, partitioning, provenance | rewriting | the chain of rewrites, each naming a lemma proved in Verus | each step's match |
| stateful nodes, by k-induction | abstract interpretation and the CDCL core | an inductive invariant: it holds at the start, one step keeps it, it implies the obligation | each condition with the certificates above |
| a timed sequence on one key | zone-graph search | the set of zones, closed under every step and subsumption, with no accepting zone | zone by zone, as the verified checker for timed automata in Isabelle's Archive of Formal Proofs does (Wimmer and von Mutius, TACAS 2020) |
| plan equivalence | equality saturation | a flat explanation: a chain of rewrites, each naming its rule | each rule is a Verus lemma about bag semantics; the Archive of Formal Proofs' Equality Saturation Checker checks egg 0.11's explanations the same way |
| ancestry | homomorphism search | the homomorphism | atom by atom |
| `bounded(k)` | symbolic trace search | the cover of every trace shape up to k | a verified enumeration and each region's certificate |

**Trust levels.** A verdict is `certified` when a Verus-verified checker accepted its certificate,
or a Verus-verified procedure produced it; `checked` when an unverified checker accepted it (a
certificate format whose Verus checker is not finished); `unchecked` when no certificate format
covers a step yet. RFC 0039's promotion policy MAY require `certified`; `unchecked` MUST NOT promote.

**Verified procedures and lowerings.** The in-house procedures SHOULD be verified in Verus, each with
an `ensures` that ties its answer to the semantics, so they are sound by construction; their
certificates still serve re-checking cached or committed proofs, the time before each procedure is
verified, and any outside solver if one is ever needed. Concurrency is proved too: each procedure
is a sequential function over frozen data, and the orchestrator that runs them in parallel is proved,
over vstd's threads and its verified lock, to return only certified verdicts, and the same verdict
and certificate whatever order its threads finish in (section 17). Each language's lowering SHOULD be proved to preserve its
reference semantics. The reference semantics itself is held by tests on the vendor's engine
(section 16), which no proof can replace; every report names the profile rows it used.

**The trusted base**, listed in every report: Verus, the Z3 it runs at build time (nothing of it ships), rustc and
vstd's specifications of `std`, threads and atomics; the semantics; the grammar tables the parse check
reads, held by corpus gates, an ambiguity search and fuzzing; the semantics profiles; the binding
catalogs and the facts they state about logs; and the summaries the author wrote. The verified crates follow opentide's house style,
`#[verus_spec]`.

A certified proof of the implied alert provenance on version 4, and a certified refutation of
`exact(bypass)` on version 3 (the layout is proposed):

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
    3 role        handler_written(w): w passed EventID == 4657 and the key filter
                  by the writes filter                         (LRAT, 1 step)
    4 binding     w.user.name == w.SubjectUserName for EventID 4657
                  by catalog sentinel/SecurityEvent, event 4657
    qed           Account.Name is the user.name of an event behind the alert
  assumes  kql profile 2026.12: let, project, join kind=inner, summarize, arg_max, split
           sentinel binding catalog 1.0: SecurityEvent 4657 and 4688
sentinel  exact(bypass), on version 3   refuted   certified
  certificate  the trace below, run by the verified evaluator:
               alerts == {}, so catches fails for the occurrence (event 1, event 2)
  3590s  registry  host=h1 user=u1 registry.key=…\ms-settings\shell\open\command
  3620s  process   host=h1 user=u1 name=fodhelper.exe event.type=start
```

### 13. Robustness and visibility

The evasion classes of `robust_to` are versioned data in `data/catalogs/robustness/`, each a set
of token rewrite rules compiled to a transducer, with its provenance: the parser source it follows,
the model catalog version, the documentation URL. Each class is confirmed by test-framework cases
that run the transformed command lines against the real executables on Windows, and fail when a
class claims more than the binary accepts. ArgFuscator.net's per-executable models are GPL-3.0: the implementation MAY load
them from a path the user gives, and MUST NOT bundle them without a licence review.

Visibility is a lint, not an obligation: `logsource_undeclared` reports a source the query reads
that `visibility.toml` (`specs/visibility.md`, RFC 0013) does not declare, and `contract_invisible`
reports a completeness obligation whose events no declared log source can produce.

### 14. Amendments to the language specs and to exclusions

`specs/languages/{datadog,exabeam,s1ql}-1.0.md` say "The engine MUST NOT claim that a query matches
events"; `sigma-1.0.md` says "A `sigma` rule MUST NOT be reported as matching events". Each becomes:
an implementation MUST NOT report what a tenant matched; it MAY report a verdict or a lint computed
under the language's semantics profile, labelled with that profile and its version. The ban on
converting Sigma to a backend query stands.

RFC 0025's exclusion entries in a rule gain an optional `false_positive`, the name of an entry of
the rule's `fidelity.false_positives`. On a rule with a contract it is required
(`exclusion_undeclared`), and the exclusion's match MUST imply the false positive's `when`.

### 15. Validation, the language server, the `prove` command and lints

`opentide validate` gains the check `contracts`, on by default for rules with a contract. The
structure of a contract is checked by the rule model, through the `schema` check, like every other
key.

| Code | Severity | When |
|---|---|---|
| `contract_syntax` | error | A formula does not parse. |
| `contract_type` | error | A formula's types do not check against the event model or the query's columns at a label: an unknown field, column, method or category, or a wrong argument. |
| `contract_unbound_name` | error | A spec function, ghost, lemma, label, context input or library name is not defined. |
| `contract_circular` | error | A formula in `spec`, `requires` or `ensures` reads the query (`query.value`, a `let`). |
| `contract_unsupported` | error | A Verus construct with no meaning in a contract: a trigger, `old`, `choose`, `decreases`, a `proof` block, `assert … by`, or recursion between definitions. |
| `contract_ambiguous` | error | `a.event(B)` can name more than one event of an alert. |
| `contract_context_unbound` | error | A context input has no binding in a platform block the contract applies to. |
| `label_unmatched` | error | A `labels` entry's clause text does not occur exactly once in the parsed query. |
| `contract_refuted` | error | An obligation, an implied obligation or an assertion fails; the finding carries the counterexample, in model fields and platform columns, and the query nodes that decided it. |
| `contract_bounded` | warning | No counterexample up to k events, and no proof. |
| `contract_unknown` | warning | The obligation could not be decided; the reason is one of `opaque`, `budget`, `fragment`, `tenant_dependent`. |
| `contract_nondeterministic` | warning | The result depends on a nondeterministic node; with two resolutions that differ. |
| `contract_uncertified` | warning | A verdict's trust level is `checked` or `unchecked`. |
| `contract_inconsistent` | error | The `requires` entries contradict each other; with the proof. |
| `contract_vacuous` | error | A behaviour no trace can produce, or an obligation no trace can falsify because no trace meets its premise. |
| `contract_unresolved` | warning | A macro or function the query calls has no definition and no summary. |
| `contract_unbound_field` | warning | A model field a formula needs has no binding for the platform. |
| `contract_invisible` | warning | A completeness obligation's events cannot come from any declared log source. |
| `contract_accept_expired` | warning | An `accept` is past `expires`; the verdict it accepted blocks promotion again. |
| `contract_accept_refuted` | error | An `accept` names an obligation that is `refuted`. |
| `exclusion_undeclared` | error | An exclusion names no false positive, or removes an alert its false positive's `when` does not explain; with the trace it hides. |
| `blind_spot_stale` | hint | The rule alerts on every occurrence a blind spot exempts. |
| `contract_weakened` | warning | With `--against`, an obligation of the old contract does not follow from the new one, or a `requires`, `when` or waiver admits more traces; with the trace the old contract caught. RFC 0039 promotion needs a person's approval. |

Lints that need no contract:

| Code | Severity | When |
|---|---|---|
| `schedule_gap` | warning | A block's look-back is shorter than its interval plus its query's window and the tenant's ingestion delay. |
| `alert_column_missing` | error | An entity mapping or custom detail names a column the query does not output. |
| `latency_over_budget` | warning | The alert can come later than the workspace's latency budget. |
| `suppression_hides_key` | warning | Suppression or grouping can merge alerts for two values of an entity. |
| `logsource_undeclared` | warning | The query reads a source `visibility.toml` does not declare. |
| `fidelity_expired`, `exclusion_expired` | warning | A dated entry is past its date. |
| `query_never_matches` | warning | The query can never alert. |
| `query_dead_branch` | warning | A branch, list value or search never changes the result. |
| `join_on_time_bucket` | warning | Two sources are joined on equal `bin()` values instead of a time difference. |
| `subquery_unordered` | hint | A subquery or join relates two events with no order or time bound between them. |
| `exclusion_no_effect` | warning | An exclusion is disjoint from its query. |
| `platform_queries_disagree` | hint | Two blocks of one rule, read through their bindings, alert on different traces; with a trace. |

**The language server** reports only what `validate` reports, as for every object. The contract is
a model struct in `opentide-schema` (`QueryContract`: `Contract` already names a vocabulary pin, RFC
0009), so key completion, hover and structural diagnostics come from the generated field catalog.
`spec`, `holds` and `when` scalars are injected as the proof language, like platform queries, with
the scalar position maps and diagnostic remapping the server already uses; scalars inside YAML lists
are injected first. A new crate, `opentide-proof`, on `opentide-parse`, parses Verus's expression
syntax losslessly, with `verus_syn` as its oracle in tests, and types formulas against the event
model and against each label's columns. The server completes and hovers fields,
columns, methods (with their decision class), spec functions and lemmas; resolves names and labels
across files and `proofs/lib/`; marks every exclusion with its false positive; and computes verdicts,
with each behaviour's example, on save or on request (`opentide/prove`), with budgets and the
proof cache, shown as code lenses per obligation, assertion and block with their trust level. Quick
fixes turn an intended counterexample into a false positive or a blind spot, add a false positive for
an exclusion, add the label an assertion needs, and add the precondition a verdict needs. An empty
contract offers a template for the query's shape (one event, a threshold, a sequence, something new
for its key), and hover reads every definition and obligation back in English.

`opentide prove` prints every obligation's verdict for every block and tenant, with coverage, runs,
trust, the implied obligations, each behaviour's example, the counterexamples and the alert budget
status; it writes nothing beside the rule; `--mir` prints the MIR,
`--certificates` the certificates, `--emit verus` the contract as Verus `spec fn`s, `--against REV`
and `--same-as UUID` prove equivalence; `--json` follows the validate report. The MCP server gains the tools, resources and prompts of section 19.

### 16. Fixtures, and what tests hold

- `fixtures/contracts/valid/` and `invalid/`: contracts, one code per invalid file;
  `fixtures/contracts/weakening/`: pairs of contracts with the expected comparison;
  `fixtures/contracts/cases/<case>/` with a rule, the expected verdicts, trust levels and
  counterexamples in `expected.json`, and a README stating provenance.
- `fixtures/certificates/`: one valid and one corrupted certificate per format, with the verdict the
  checker must give each.
- `fixtures/valid/rule-2.1*.yaml`.
- `fixtures/model/`: binding rows and axioms with the events that confirm them.
- `fixtures/semantics/<language>/`: each profile row names the test-framework case that confirms
  it on the vendor's engine, with the query, the events, the result and where it ran (inline data
  such as KQL's `datatable`, SPL's `makeresults` and ES|QL's `ROW` where the language allows it, or
  a tenant). This RFC builds no runner of its own: those cases belong to opentide's test framework
  for log injection and simulation, and a proof never calls a tenant. A profile row with no
  confirming case is `untested`, and a verdict that rests on it says so. First: EQL ties and `until` at equal
  timestamps; missing `by` keys in KQL, ES|QL and SPL; Kusto `base64_decode_tostring` on invalid
  UTF-8, `parse` greediness, `has` around `_`, non-ASCII `tolower`, where `dcount` is exact;
  Sentinel's effective window when `queryPeriod` and `queryFrequency` differ; Splunk's subsearch,
  `join` and `sort` caps; ES|QL's default `LIMIT`; ES|QL's `KQL()` precedence; which fields an EQL
  sequence's alert keeps.
- `scripts/test_rfc_0040.py`: the reference reading of the contract syntax and the fixtures.

### 17. Implementation: the crates, and how each is proved

The prover's answers are only worth what its code is, so every crate from the parsed tree to the
verdict is proved in Verus in full, the orchestrator that runs them in parallel included. The query
parsers are not proved, and a proved checker confirms every tree they build. What stays trusted is
small, and every report lists it.

**Proved in full** means four things, checked per crate by `cargo xtask verify-scope --full` in
CI's `verify` job:

1. **No escape hatch.** No `external_body`, `assume`, `admit` or `assume_specification` (Verus's
   `--no-cheating`), no `unsafe` (the workspace forbids it), no floats (vstd specifies only their
   bits), and no dependency but `vstd` and the workspace's verified crates.
2. **Total.** Every loop and recursion has a `decreases`. Every search takes a step budget and
   returns `Unknown(budget)` when it runs out, and arithmetic over `i128` returns `Unknown(overflow)`
   past its range, so no input hangs or panics.
3. **Sound.** Each procedure's `ensures` says its answer is true of `opentide-semantics`. A procedure
   gets there by building a certificate and running the verified checker on it before it returns:
   `ensures r is Proved ==> holds(ob@)`, and the same for refutations. The CDCL core is proved this
   way too: total and memory-safe, and sound because it checks its own LRAT before answering.
   Completeness, a procedure never answering `unknown` inside its fragment, is proved where it is
   cheap (automata emptiness, matrix consistency, union-find) and tested elsewhere (section 18).
4. **Deterministic.** Kernels are sequential and use ordered collections (`Vec`, `BTreeMap`) or
   `HashMap` on primitive keys, whose behaviour vstd specifies, so nothing depends on hash order.
   The orchestrator merges results in a fixed priority order and cancels a job only after a job of
   higher priority has answered, so the verdict and its certificate do not depend on which thread
   finishes first; Verus proves this. It does not prove progress: that the pool finishes rests on
   the operating system's scheduler, which `loom` and `shuttle` test.

What stays trusted: Verus, the Z3 it runs at build time, rustc and vstd's specifications of `std`,
`thread` and the atomics; the semantics as written, which section 18 tests; the query languages'
grammar tables, held by their corpus gates, vendor oracles, an ambiguity search and fuzzing; and the
semantics profiles and binding catalogs, which the test framework confirms. Only `opentide-check`
can construct a certified verdict (its constructor is private to the crate), and every crate that
handles one is proved, so the command line, the language server and MCP can display a verdict but
never make one.

**Certified parsing.** The query-language parsers stay outside Verus: they are built on `logos` and
`rowan`, and their grammars follow each vendor's. They become untrusted search instead. A parser
hands a plain copy of its tree to `opentide-parse-check`, which is proved in full and accepts the
tree only if:

- its tokens tile the source, trivia included, with no gap and no overlap;
- each token belongs to its lexical class, decided by the verified automata;
- every node matches a production of the language's grammar table;
- the tree obeys the table's precedence and associativity rules.

The lowering reads the same checked copy, so no unverified code sits between the source and the
MIR. A rejected tree, or one with error nodes, gives `unknown` with the parse named, never a proof.
The grammar table is the specification, so a precedence bug such as reading ES|QL's `KQL()` with
Kibana's precedence (unresolved question 17) becomes a rejected parse once the table states
Elasticsearch's. A nightly ambiguity search over each table holds that its rules leave one tree.

| Crate | Holds | Proof |
|---|---|---|
| `opentide-semantics` | the event model, traces, the four MIR levels, `std`'s combinators, alert generation, each language's reference semantics, as Verus `spec` functions | specifications only; validated by tests (section 18) |
| `opentide-check` | the certificate formats with round-trip lemmas, the checker, the evaluator that replays traces | full; built first |
| `opentide-proof` | the parser of Verus's expression syntax, the typechecker, contract to MIR | full; the editor's lossless tree is unverified and held to this parser and to `verus_syn` |
| `opentide-parse-check` | the tree checker: tiling, lexical classes, productions, precedence and associativity, read from each language's grammar table | full |
| `opentide-mir` | the MIR and every language's lowering from its typed tree | full, against each language's reference semantics |
| `opentide-automata` | symbolic automata over intervals, the regex dialects (RE2, PCRE, Java, .NET, Lucene), counters, antichains, bisimulation, Aho–Corasick, transducers and pre-images | full |
| `opentide-closure` | union-find with a proof forest, congruence closure | full |
| `opentide-dbm` | one difference-bound matrix kernel: zones with extrapolation and subsumption, octagons, residues for bins | full |
| `opentide-arith` | exact rationals, Fourier–Motzkin, simplex, the Omega test, Farkas and cutting-plane checks | full |
| `opentide-sat` | the CDCL core with theory propagation, its LRAT output, the RUP checker | full |
| `opentide-egraph` | an e-graph with explanations; rewrites named by lemma | full |
| `opentide-induct` | interval and octagon domains, k-induction over each key's state | full |
| `opentide-terms` | arenas, hash-consing, interning, why-provenance | full |
| `opentide-values` | value functions over `const` tables generated from Unicode's data, the public suffix list and tzdb: case mapping, domains, zones, IP ranges, decoders | full; the generators are tested against ICU, `psl` and `jiff` |
| `opentide-prover` | the orchestrator: a pool over vstd's `thread::spawn` and `RwLock`, step budgets, the certificate cache (read through the checker's verified decoder, then checked again), the race of prover and refuter, the fixed-priority merge | full for safety: only certified verdicts, the same verdict and certificate under any schedule; progress is tested |

The kernels may merge into fewer crates; Verus verifies crate by crate, so smaller crates verify in
parallel and keep each proof's time budget small. The order: `opentide-semantics` and
`opentide-check`, then terms, automata and values (one-event tests, the bulk of rules), closure,
matrices and arithmetic (keys, time, counts), the SAT core, the parse check and the lowerings of
KQL, SPL, ES|QL and EQL, then e-graphs, induction and the orchestrator. Each crate lands with its tests.

**Build or reuse.** A verified crate can call only code Verus has specifications for: vstd and other
verified crates. Giving an outside crate a specification takes `assume_specification`, which the
workspace's `forbid(unsafe_code)` and `--no-cheating` both rule out, and the Verus crates published
on crates.io pin other vstd versions. So the kernels are built, and the mature crates serve where
they help most, as oracles:

| Need | Built in Verus | Reused at run or build time | Test oracle | Read for design |
|---|---|---|---|---|
| strings | automata, regex dialects, Aho–Corasick | | `regex-syntax`, `regex-automata`, `fancy-regex`, `pcre2`, `onig`; the Java and .NET engines out of process | `resharp-algebra`, `regex-automata` |
| field functions | transducers | | `rustfst`, `fst` | |
| keys | union-find, congruence closure | | `ena`, `union-find`, `congruence` | |
| time | matrices, zones, octagons | | brute force; TChecker | `clock-zones`, `clock-dbm` |
| counts | rationals, Fourier–Motzkin, simplex, Omega, Farkas | | `num-rational`, `num-bigint`, `z3` | |
| booleans | CDCL, LRAT checker | | `varisat`, CaDiCaL, `cake_lpr`, `ordeal-lrat` | the Verus LRAT checker of arXiv 2611.28704 |
| plans | e-graph with explanations | | `egg` 0.11 with the AFP Equality Saturation Checker | |
| terms | arenas, hash-consing, provenance | | | `hashconsius` |
| values | case, domains, zones, IP, decoders | `ucd-parse`, `psl`, `jiff-tzdb` at build time | `icu_casemap`, `caseless`, `unicode-normalization`, `chrono-tz`, `ipnet`, `encoding_rs`, `base64` | |
| the language | parser of Verus's expression syntax | `logos`, `rowan` (the editor's tree) | `verus_syn` | |
| query parsing | the tree checker | `logos`, `rowan` (the parsers, now untrusted search) | the corpus gates, the vendor parsers | the validated parsers of CompCert |
| the semantics | `spec` functions | | VeriMon and MonPoly, RTLola | |
| orchestration | the pool over vstd's `thread` and `RwLock`, the merge, the certificate cache | | `loom`, `shuttle`, a `rayon` build (the two agree) | vstd's verified `RwLock` |

The oracles live in a test crate outside the workspace (`tests/oracles/`), so `cargo deny`'s
`multiple-versions = deny` and licence policy keep holding for what ships; MonPoly and the Java and
.NET engines run as outside tools in the nightly, never linked. `malachite` and `rug` (LGPL) and
`splr` (MPL-2.0) are not used.

### 18. Conformance testing and fuzzing

Proofs say the code meets its specifications. Tests say the specifications mean what we intend,
and hold the parts no proof covers. Eleven kinds, by what each protects:

| Kind | Protects | How | Runs |
|---|---|---|---|
| Proof gates | every crate | Verus on every crate; `verify-scope --full` (no escapes) for the crates of section 17; a count of `external_body` for the rest of the workspace that may only fall (276 today); verification-time budgets in `tests/bench/verus.toml` | every pull request |
| Specification tests | the semantics means what we intend | `by (compute)` examples: each combinator and MIR operator evaluated on small concrete traces inside Verus; sanity lemmas (`exact(B) <==> catches(B) && only(B)`, `x != v <==> !(x == v)`, `within` monotone, the run allowance); spec mutation with `cargo-verus-mutants`, where a changed specification that still verifies means the lemmas do not pin it | pull request; mutation nightly |
| Conformance fixtures | every implementation, in any language | the specifications repository's `fixtures/contracts/` (valid, invalid, weakening pairs), `fixtures/contracts/cases/` (a rule, its verdicts, its counterexamples), `fixtures/certificates/` (valid and corrupted), `fixtures/semantics/` | pull request, in both repositories |
| Kernel differentials | each kernel | the oracles of section 17 on generated inputs: automata against `regex-automata` and each dialect's engine, transducers against `rustfst`, closure against `ena`, arithmetic against `num-rational` and z3, the SAT core against varisat and CaDiCaL with LRAT through `cake_lpr`, the e-graph against egg, values against ICU, `psl`, `chrono-tz`, `ipnet` and `encoding_rs` | seeds per pull request; generated nightly |
| End-to-end differentials | the whole prover | the prover against a brute-force enumerator of every trace up to n events over a small alphabet: verdicts agree and every counterexample replays; the evaluator against VeriMon, MonPoly and RTLola on MFOTL; the parser against `verus_syn` and the editor's tree; parallel against sequential and WebAssembly against native, byte for byte | small n per pull request; nightly |
| Fuzzing | crashes, hangs and wrong answers | new targets on the LibAFL engine (ADR 0020), generators written with `choose!` and `dispatch!` and pinned by census digests: `contract_syntax` (formulas and their YAML), `contract_types` (well-typed terms and their mutations), `mir_lower` (each language's query generator, lowered and evaluated against the AST's reference semantics), `prove_diff` (small query and contract pairs, prover against the enumerator), `certificate` (mutated certificates: the checker rejects them, or the mutation is still true), `trace_edges` (equal timestamps, bin and run edges, ingest delay, missing fields, Unicode case, large counts), `mcp_prove` (the new tools on the existing MCP protocol targets) | nightly, rotating; floors only rise |
| Metamorphic tests | the prover's sensitivity | rewrites that keep meaning (De Morgan, reordered filters, inlined macros, split `let`) prove equivalent under `--against`; rewrites that change it (a flipped operator, a dropped clause, a window off by one, `has` for `contains`) are refuted; the spike's planted mistakes, 67 of 70 caught, become a generator with a floor | nightly |
| Budgets and determinism | termination, reproducibility | a larger budget never changes `proved` or `refuted`; one input gives the same certificate bytes on every OS; no input runs past its budget; `loom` and `shuttle` explore the orchestrator's interleavings | seeds per pull request; nightly |
| Parse checks | the parsers, now untrusted, and the grammar tables | every corpus query's tree is accepted; mutated trees (precedence swapped, a token dropped or moved) are rejected; a bounded ambiguity search over each grammar table finds no second tree | per pull request; the ambiguity search nightly |
| Mutation testing | the unverified glue | cargo-mutants on the parsers and the command line, language server and MCP glue; verified crates get spec mutation instead | nightly |
| Snapshots, census, benchmarks | users' contract and the catalogs | golden cases for `opentide prove --json` and its exit codes; census tests that every catalog entry has a profile row and a lowering (or a stated reason it is opaque), every `std` entry its four things, and every code a fixture; benchmarks on the 1,193 Sigma pairs, the 50 rules and the 2,579 Sentinel rules, with budgets in `tests/bench/` | pull request; benchmarks nightly |

Not here: tests of the vendors' engines. Those are cases of opentide's test framework for log
injection and simulation (section 16), and each profile row names its case.

### 19. Agents, editors and CI

Agents will write most contracts, so every surface gives them the same answers a person gets, as
data, and the rules that keep a proof honest are enforced by tools rather than trusted.

**MCP tools** on `opentide mcp start`:

| Tool | Does | Returns |
|---|---|---|
| `prove_rule` | proves a rule's contract and implied checks on every block, optionally `against` a revision | each obligation's verdict and trust level, the coverage line, examples and counterexamples as structured events and as event tables; a failure result on a refutation; next actions |
| `prove_draft` | proves a contract and a query given as text, before any file is written | the same |
| `check_contract` | parses and types a contract | diagnostics with codes and spans, in milliseconds |
| `explain_query` | lowers a query | the MIR, every node's coverage, and the plain-English reading |
| `compare_contracts` | the weakening check alone | stronger, weaker, equivalent or incomparable, with a trace for each direction that fails |
| `check_certificate` | re-checks a stored certificate | accepted or rejected, and why |

**MCP resources:** `opentide://contracts/language` (this language, by version),
`opentide://contracts/std` (each entry's signature, meaning and decision class),
`opentide://contracts/library/{+path}` (`win::shells` and the rest), `opentide://semantics/{language}`
(profile rows with their test status), `opentide://bindings/{platform}` (model fields to columns), and
`opentide://proofs/{uuid}` (a rule's last verdicts and certificates). **MCP prompts**, opentide's
first: `write_contract`, from the requirement and the threat, never from the query; and
`fix_refuted`, which decides from the counterexample whether the query or the contract is wrong and
says so when the contract changes.

**Rules that hold for agents:** a contract that reads the query is `contract_circular`; a weakened
contract heads every report and needs a person's approval to promote; an `accept` needs an owner and
an expiry and never accepts a refutation; and a report names which side changed, query or contract.

**Skills.** opentidehq/skills gains `query-contracts`: the levels, a template per rule shape,
reading verdicts and counterexamples, and the three refusals (weakening to pass, deriving the
contract from the query, waiving a refutation), with its `coverage.json` entry; the rule-authoring
and backtest skills link to it. The authoring skills `opentide setup` installs gain a contract
section. opentide's own skills gain `contracts` (the semantics, lowering a language, adding to `std`,
certificate formats) and updates to `verus` (proved-in-full crates, the self-checking pattern),
`mutants` (spec mutation), `add-language` (a language ships its reference semantics, lowering and
profile rows), `mcp-server` and `catalogs`.

**Editor.** On top of section 15: hover marks every negation that holds on a missing field; the VS
Code extension adds a Proofs view (rule, obligations, verdicts) and opens a counterexample as a
timeline beside the query.

**CI and promotion.** `opentide prove --changed` proves what a pull request touched, `--format
sarif` annotates it, `--json` is held by golden cases, and exit codes tell refuted from unknown. RFC
0039's environments may require `certified` for every obligation and a person's approval for
`contract_weakened`.

**Explorer, docs and SDKs.** The ATT&CK view shows proved coverage beside detected coverage, and a
rule's page lists its verdicts. Docs gain `docs/usage/concepts/contracts.md`, `docs/cli/prove.md`,
the MCP tools and the trust base in `docs/internal/proofs.md`. The `opentide` crate exposes `prove`
behind an experimental feature; the Python SDK and the Node binding follow once the JSON settles.

## Drawbacks

- The semantics profiles are a trusted base the size of every vendor's documentation, and vendors
  change behaviour without notice. Tests on each platform and nightly differential runs reduce
  this; no proof removes it. The spikes met documentation that is silent (base64 on invalid input) or contradicts
  itself (`parse` greediness).
- Writing 15 Verus crates, 14 of them executable code proved in full, is large work with little
  precedent for some of it (a CDCL core, an e-graph, a verified thread pool), and each language's reference semantics has to be written as Verus `spec`
  functions operator by operator. The checker comes first so that every verdict is certified early;
  until a procedure is proved in full, its verdicts say so.
- Verified concurrency is newer ground. The orchestrator's proof rests on lock predicates and on
  vstd's specifications of threads and atomics, which join the trusted base, and Verus proves that
  it is safe, not that it finishes.
- The event model and bindings are a second trusted base. The model is coarser than the platforms:
  2 of 13 printed counterexamples in the language spike could not be written in model fields, which
  is why printed traces take `raw` columns and bindings take derived values.
- Summary catalogs are a third: a data model's constraint search or an ASIM parser changes with a
  vendor's app version. Summaries carry a version, and coverage names the summary a node used.
- A first-order language is undecidable in general. Authors can write formulas no procedure
  decides; those get `bounded(k)`, and the report names the fragment they fell outside.
- Shortest examples and counterexamples are minimal rather than realistic (`ahttp://`); model axioms prune the
  impossible ones, but some will look odd.
- Fidelity formulas and `accept` can paper over a weak rule. Each is visible in every report, an
  exclusion must sit inside a declared false positive, and `accept` never accepts a refutation.
- A new language, model and command are surface to document and keep.

## Alternatives

- **A spec on each requirement** (drafts 4 and 5): one statement for every rule of a requirement,
  but boilerplate on what should stay conceptual, and what needs proving is each implementation.
  Shared definitions go in libraries instead.
- **Keyed YAML forms for behaviours** (drafts 5 and 6 of the language): readable for simple shapes,
  but every new shape needed a keyword, and they could not say where an alert's value came from,
  what a stage holds, or how two traces relate. Rejected for one proof language.
- **Obligations for fields, schedules and log sources** (draft 5): facts about a file, which lints
  check with no authoring.
- **An SMT solver as the engine** (Z3 or cvc5; OxiZ is a young pure-Rust one): broad, but Z3 and
  cvc5 are C++ through FFI or a large WebAssembly build, they time out by the clock and vary across
  runs and versions, their string theories are where fuzzing keeps finding wrong answers, and none
  of the three is code Verus can verify here. The fragments
  rules need are decided faster by specialised procedures, the way automata-based string solvers
  work inside; an SMT solver stays a possible untrusted search if measurement ever shows the need.
- **Linking mature crates into the prover** (`regex-automata`, `egg`, `varisat`) with
  `assume_specification`: faster to build, but each becomes trusted code the size of a library, and
  `forbid(unsafe_code)` and `--no-cheating` rule it out. They are test oracles instead.
- **Proving the SAT core memory-safe only**, trusting its LRAT to the checker: cheaper, but a
  procedure that checks its own certificate before answering is proved sound at little extra cost,
  and the gate stays one rule for every crate.
- **An unverified orchestrator behind the checker** (draft 10): less proof work, and it could not
  forge a verdict, but it could lose one or answer differently by schedule. vstd's threads and its
  verified lock make the proof affordable.
- **A verified parser for each language:** the strongest, but each grammar follows a vendor's and
  changes with it, and the parsers are built on crates Verus cannot reach. One proved tree checker
  gives the same guarantee for every language.
- **Trusting any solver's answer:** solvers have soundness bugs (building a Verus-verified checker
  found wrong "unsatisfiable" answers in five, z3 among them: arXiv 2611.28704). Every answer is
  checked instead.
- **Witnesses stored beside the rule** (draft 0.8): a second file per rule that a proof makes
  redundant, since a proof covers every trace a witness could pin. The prover prints them instead.
- **An LCF-style kernel** (every inference through a small kernel, as HOL Light): the strongest
  separation, but every procedure would have to build proofs step by step at kernel speed.
  Certificates checked after the fact give the same trust with fast search.
- **Verus or Dafny themselves as the contract language:** authors would write Rust items, types and
  proofs, and neither has windows, sequences or alert semantics. The language takes Verus's
  expressions unchanged and adds vocabulary; Verus verifies the checker, and `--emit verus` shows a
  contract as Verus.
- **Creusot's Pearlite as the syntax:** close to Verus's, but it lacks `<==>`, `is`, `&&&` and `|||`,
  Creusot is LGPL, and opentide's 27 verified crates already use Verus.
- **A syntax of our own** (drafts 0.8 and 0.9: `spec fn f(e) = …`, `~`, named arguments,
  `set { … }`, `if … then … else`): shorter in places, but a new grammar to learn, document and keep,
  with no outside parser to hold it. Verus's syntax costs a few characters (`.to_lowercase() ==` for
  `~`) and gains a well-researched grammar and an oracle.
- **IC3/PDR for stateful nodes:** stronger than k-induction, but the one Rust implementation is
  GPL-3.0 and links C++ SAT solvers; revisit if k-induction leaves many obligations `bounded`.
- **Sigma's detection syntax as the language** (the first draft): familiar, but it brings Sigma's
  semantics and has no syntax for behaviour beyond its correlation rules.
- **A reference query as the specification:** equivalence to a trusted query in one language. It
  inherits that language's quirks and cannot state soundness on its own; kept as `--same-as`.
- **MFOTL's own syntax:** exact, but unreadable for most authors; it stays the meaning.
- **Macros as MIR nodes:** keeps the query's shape, but every macro would need a semantics of its
  own; expansion with provenance gives the same reports.
- **Examples only** (Panther, contentctl): blind to the trace nobody wrote; the prover prints an example for every behaviour instead.
- **An existing IR** (DataFusion, Polars, Substrait, PRQL's RQ, Materialize): none carries term
  matching, per-operator case folding, vendor regex dialects, windows with vendor edges or alert
  semantics; DataFusion and Polars bring Arrow; Materialize is under the BSL.
- **Monitoring instead of proving:** finds misses after the fact on real data, which the backtest
  already does; it cannot show the trace nobody produced.

## Unresolved questions

1. Renaming `signals` to `requirements`: a separate RFC amending RFC 0012 and the objective model
   together before `rule::2.0` ships, so the word changes once.
2. The build order after the checker (section 17 proposes one), and whether the nine kernels ship as
   nine crates or fewer.
3. Whether any obligation rules need falls outside the engine's fragments; the count of
   `unknown(fragment)` verdicts on public corpora decides whether an outside solver is ever needed.
4. Which of RFC 0039's environments accept `checked` trust or an `accept`; production might accept
   only `certified`.
5. Whether certificates are only cached, or also committed beside the deployment state, so the
   explorer can show proved coverage by re-checking rather than searching.
6. Whether fidelity entries can be scoped to tenants, as exclusions can.
7. Which fields ECS lacks get `tide.*` names, and whether OCSF names are accepted as aliases.
8. Whether summary catalogs for CIM and ASIM are bundled or generated from the vendors' apps, and
   who keeps them current.
9. Splunk's subsearch, `join` and `sort` caps, ES|QL's default `LIMIT` and where Kusto's `dcount` is
   exact, which need tests on each platform before verdicts rest on them; and whether Kibana applies
   a rule's timestamp override to ES|QL rules, which the Entra example's arrival bound assumes.
10. The bound k and budgets per obligation in the command line, the language server and the browser.
11. Licensing of ArgFuscator-derived data; whether to build a permissive model catalog of our own.
12. Whether the test framework takes a printed example or counterexample as its events directly, so a
    trace worth keeping moves there in one step.
13. Which language profiles follow KQL, EQL and Sigma: SPL and ES|QL cover most of the rest.
14. Which platform profiles to test first. Most of what the 50-rule study could not say is what an
    engine does: when Carbon Black fills child-process fields, Exabeam's correlation windows,
    Datadog's detection-method keys, Splunk's tenant settings.
15. Whether the browser build gets threads: vstd's threads are `std`'s, which WebAssembly in a page
    lacks, so it needs a verified pool over Web Workers and cross-origin isolation, or stays on one
    worker within the targets.
16. Which fields an EQL sequence's alert keeps when its events disagree; the example rule relies on
    Kibana keeping only the fields they share.
17. Whether opentide reads ES|QL's `KQL()` strings with Elasticsearch's precedence, a fix that also
    changes what `validate` reports for the 59 census rules that use it.
18. How the e-graph's explanations record a conditional rewrite's side conditions, so the checker
    can check them.
19. Which grammars a precedence table cannot state exactly (SPL's free-form command arguments,
    Lucene's implicit operators, KQL keywords that are also names), and whether the parse check
    gets a richer table for them or answers `unknown` on those constructs.
20. Whether the copyleft monitors (MonPoly) and the Java and .NET regex engines are acceptable as
    nightly oracles run as outside tools.

## Future possibilities

- Workspace analysis: rules that subsume, shadow or duplicate one another.
- Proved translation between platforms, accepted only with a certified `proved` verdict.
- Alert-of-alert and risk-based rules proved from the contracts of the rules whose signals they
  consume.
- Model counting over the automata to say how much broader one rule is than another.
- Importing ATT&CK v18 detection strategies as objectives and their analytics as requirements.

## Evidence

Six scratch spikes, a 50-rule authoring study, a bench of every catalog entry, a crate scan and a
survey of opentide's verification and test infrastructure (2026-12-20). The spikes are scratch code,
not part of opentide; their results are summarised here.

| Spike | What it showed |
|---|---|
| Per event | 1,071 of 1,193 SigmaHQ rules proved equal to pySigma's KQL; 50 refuted; 67 of 70 seeded mistakes caught; 3.1 ms median; 0 of 6,969 replays disagreed; 1.3 MB wasm |
| Windows and sequences | 12 pitfalls found at 3 events or fewer in under 4 ms; 13 structural proofs under 51 ms; 4 pySigma EQL correlation bugs; 0 of 31 replays disagreed |
| Robustness | 1,193 rules × 7 evasion classes; 0 failures in 4,467 replayed evasions; 43% of sampled witnesses were real evasions (4 of 5 for `cmd.exe` carets), the rest artefacts of over-broad classes |
| Whole queries | 2,579 Sentinel rules censused; extract, parse and base64 decided exactly; 6 of 6 real rules refuted; 0 of 90 replays disagreed; 11 ms to 15 s per rule |
| Language | A parser in 883 lines; 6 specs checked end to end against EQL, KQL and Sigma (14 refutations, 8 proofs) in 152 ms; 0 replay disagreements |
| 50 rules, contracts written twice | 50 public rules, all 14 platforms (Sentinel 7, Defender 4, Splunk 7, Elastic 7, SecOps 5, Falco 3, Datadog 3, CrowdStrike 3, SentinelOne 3, Carbon Black 2, Sigma 2, YARA 2, Exabeam 1, Graylog 1). Draft 0.7: 2,917 contract lines, median 56, 51% of the rule files, 232 things the language could not say. Draft 0.8: 1,013 lines (−65%), median 19.5, 26% of the files (witnesses moved out, 786 lines); without the writers' comments, median 12.5 and 19.5% of the files. Draft 0.9, estimated by removing implied entries and folding value obligations into `carries`: median 10, largest 19, 15% of the files, one file per rule. 150 of the 232 answered, readability 4 or 5 of 5 for 41 of 50 contracts (28 before, the writers' ratings). 8 bugs in the public rules found by writing contracts and confirmed by reading, none run on a tenant |
| Language bench | Every entry of opentide's catalogs classified by how it lowers: SPL 444, KQL 676, ES\|QL and EQL 496 (6 EQL pipes Elasticsearch rejects), and 553 named entries and 124 constructs of the other ten languages. Exact as terms 486, as plans 218, bounded 435, nondeterministic 114, summary 175, opaque 182; weighted by the census's 55,173 uses, 90.2% exact and 0.15% opaque. Found in opentide: ES\|QL `KQL()` read with Kibana's precedence; ASIM parser bodies missing from the catalog; missing option rows; `COUNT_DISTINCT` and `PERCENTILE` are estimates. Classified by reading catalogs, parsers and vendor documentation; nothing run |
| Syntax | Every distinct formula of the examples and Appendix A (27), and the 23 of the two long rules and their libraries (draft 0.12), parses with `verus_syn` 0.0.0-2026-12-06-0432 |
| Crate scan | Every part of the engine against crates.io and Verus's ecosystem: no outside crate can be called from proved code without `assume_specification`, Verus crates on crates.io pin other vstd versions, and many "verified" crates are weeks old; the mature ones become oracles (section 17) |
| Infrastructure survey | opentide's Verus setup (27 verified crates, the `verify` job, `verify-scope`, 276 `external_body` and no `assume`), its 48 LibAFL fuzz targets with census-pinned generators, nightly mutants, 11 MCP tools with no prompts yet, and the skills in both repositories, which sections 18 and 19 build on |
| Advanced features | 5,453 rules (SPL 2,261, ES\|QL 613, KQL 2,579) parsed after expansion; every Splunk detection calls macros, 4 unresolved; opaque share with summaries 1.6% (SPL), 1.8% (KQL), 3.9% (ES\|QL); 50 rules (0.9%) truly opaque; sizes of the new MIR nodes |

Bugs in the public rules that writing their contracts exposed, each confirmed by reading the query
against its vendor's documentation (none run on a tenant, none reported upstream yet):

1. Defender, Qakbot discovery activities (Azure-Sentinel): the tool tests read the parent's command
   line and `dcount` counts parent command lines, so the rule cannot fire on the behaviour it names.
2. Splunk, AWS console login by a user from a new country (security_content): "New Country" means a
   first login from that address in the last 24 hours; the countries are never compared.
3. Google SecOps, Entra ID app permission change on a watchlist: the reference list is read only in
   `outcome:`, so every successful permission update alerts.
4. Google SecOps, network connection first seen in the past day: 10.0.0.0/24 and 172.16.0.0/20
   stand in for 10.0.0.0/8 and 172.16.0.0/12.
5. Sentinel, authentication attempt from a new country: `ipv4_lookup` receives one JSON array as a
   string, so Azure's ranges are never excluded.
6. Google SecOps, encoded PowerShell command: on `-EncodedCommand` the capture is `odedCommand`, so
   the decoded value in the alert is garbage.
7. SentinelOne STAR, NTDS Util: the `mklink.exe` branch can never match; `mklink` is a `cmd.exe`
   built-in.
8. CrowdStrike, failed user logon thresholding: `failCount` for `FailCount`, so the rate is always
   empty.

- **Two long rules (2026-12-21).** Splunk's "HTTP Base64 Activity With JVM Errors" (246 lines of
  SPL) and Elastic's "Entra ID Sign-in Brute Force Attempted (Microsoft 365)" (144 lines of ES|QL),
  each written up as a `rule::2.1` file with a contract of 23 and 18 lines (7% and 8% of the file),
  lowered by hand to the MIR with no opaque node. Working the proof by hand found eight defects,
  each with a trace: a URL-encoded POST body missed, two log lines that together stand in for one
  decode error, a 1 s bin that admits an error from outside the window (Splunk); a tuning line that
  also drops every failure with no user agent, three tenant-wide masks (one stale account in a spray
  of 20, one other user's failure during a guessing burst, a fourth error kind in a stuffing burst)
  and an anchored `RLIKE` whose alternation excludes names such as "Microsoft Teams" (Elastic). The
  regex reading and ES|QL's null comparison were checked against Elastic's documentation; nothing
  ran on a tenant.

## Research

- MFOTL: [Basin et al., a retrospective](https://traytel.bitbucket.io/papers/atva23-retrospective/retrospective.pdf); [VeriMon](https://www.isa-afp.org/entries/MFODL_Monitor_Optimized.html); [TimelyMon](https://github.com/LennardEc/timelymon) (Rust, LGPL-3.0).
- Complex event processing: [SASE+](https://www.lix.polytechnique.fr/~yanlei.diao/publications/07-03.pdf), [CEL and complex event automata](https://arxiv.org/abs/1709.05369), [CORE](https://vldb.org/pvldb/vol15/p1951-riveros.pdf), [Flink CEP contiguity and skip strategies](https://nightlies.apache.org/flink/flink-docs-stable/docs/libs/cep/), [RTLola](https://arxiv.org/abs/1711.03829) (Rust, Apache-2.0).
- Decidability: [MTL over finite timed words](https://people.mpi-sws.org/~joel/publications/mtlfinitewords07abs.html), [one-clock timed automata inclusion](https://people.mpi-sws.org/~joel/publications/oneclock04abs.html), [freeze LTL](https://arxiv.org/abs/cs/0610027), [symbolic automata and transducers](https://www.microsoft.com/en-us/research/wp-content/uploads/2017/05/cav17tutorial.pdf).
- String constraints: [OSTRICH with regex-dependent functions](https://arxiv.org/abs/2111.04298) (POPL 2022), [path feasibility of string programs](https://dl.acm.org/doi/10.1145/3290362) (POPL 2019).
- SQL: [VeriEQL](https://arxiv.org/abs/2403.03193), [QED](https://vldb.org/pvldb/vol17/p3602-wang.pdf), [SPES](https://arxiv.org/abs/2004.00481v2); Materialize's [MirRelationExpr](https://dev.materialize.com/api/rust/mz_expr/enum.MirRelationExpr.html), PRQL's [RQ](https://docs.rs/prqlc/latest/prqlc/ir/rq/enum.Transform.html), [rsigma-ir](https://docs.rs/rsigma-ir/latest/rsigma_ir/).
- Policies: [Zelkova](https://cs.utexas.edu/~hunt/FMCAD/FMCAD18/papers/paper3.pdf), [cedar-policy-symcc](https://docs.rs/cedar-policy-symcc).
- Robustness: [Uetz et al., USENIX Security 2024](https://arxiv.org/abs/2311.10197), [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/), [Windows command-line obfuscation](https://www.wietzebeukema.nl/blog/bypassing-detections-with-command-line-obfuscation).
- Design by contract and structure: [Verus guide](https://verus-lang.github.io/verus/guide/), [Dafny reference](https://dafny.org/latest/DafnyRef/DafnyRef), [ACSL](https://frama-c.com/html/acsl.html), [SPARK subprogram contracts](https://docs.adacore.com/spark2014-docs/html/ug/en/source/subprogram_contracts.html), [Kubernetes ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/), [Prometheus alerting rules](https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/), [Semgrep rule syntax](https://semgrep.dev/docs/writing-rules/rule-syntax), [CodeQL models as data](https://codeql.github.com/docs/codeql-language-guides/customizing-library-models-for-java-and-kotlin/); [YARA-L 2.0 syntax](https://cloud.google.com/chronicle/docs/detection/yara-l-2-0-syntax), [Endgame EQL](https://eql.readthedocs.io/), [ES|QL commands](https://www.elastic.co/guide/en/elasticsearch/reference/current/esql-commands.html), [ECS](https://www.elastic.co/guide/en/ecs/current/index.html).
- Witnesses, deviations, waivers, parameters: [SV-COMP](https://sv-comp.sosy-lab.org/) and its [witness format](https://gitlab.com/sosy-lab/benchmarking/sv-witnesses), [MISRA Compliance:2020](https://misra.org.uk/app/uploads/2021/06/MISRA-Compliance-2020.pdf) (deviation records), [Rust's `expect` attribute](https://doc.rust-lang.org/reference/attributes/diagnostics.html), [GitHub Actions `uses` and `with`](https://docs.github.com/en/actions/writing-workflows/workflow-syntax-for-github-actions).
- Value functions: [Schulz and Mihov, Fast string correction with Levenshtein automata](https://doi.org/10.1007/s10032-002-0082-8) (IJDAR 2002), [the public suffix list](https://publicsuffix.org/), [the IANA time zone database](https://www.iana.org/time-zones).
- Terminology: [ATT&CK v18 detection strategies and analytics](https://attack.mitre.org/resources/updates/updates-october-2025/), [DET0001 and its mutable elements](https://attack.mitre.org/detectionstrategies/DET0001/), [Datadog security signals](https://docs.datadoghq.com/security/cloud_siem/triage_and_investigate/investigate_security_signals/), [Panther signals](https://docs.panther.com/detections/signals), [Elastic Security 8.0 alert index](https://www.elastic.co/guide/en/security/8.0/whats-new.html).
- Detection semantics: [Sigma correlation rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md), [EQL syntax](https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax), [Kusto join flavours](https://learn.microsoft.com/kusto/query/join-innerunique), [base64_decode_tostring](https://learn.microsoft.com/en-us/kusto/query/base64-decode-tostring-function), [Sentinel ingestion delay](https://learn.microsoft.com/azure/sentinel/ingestion-delay), [Elastic alert suppression](https://www.elastic.co/guide/en/security/current/alert-suppression.html).
- Solver engineering: Turoňová et al., counting-set automata (OOPSLA 2020); De Wulf, Doyen, Henzinger and Raskin, antichains (CAV 2006); [Z3-Noodler](https://github.com/VeriFIT/z3-noodler) (strings by automata); Zhou et al., Mariposa, SMT instability (FMCAD 2023); [OxiZ](https://github.com/cool-japan/oxiz) (a pure-Rust SMT solver, 0.3.4); [rayon](https://github.com/rayon-rs/rayon) and [wasm-bindgen-rayon](https://github.com/RReverser/wasm-bindgen-rayon).
- Specification syntax and engine additions: [verus_syn](https://crates.io/crates/verus_syn), [Creusot](https://github.com/creusot-rs/creusot); [egg](https://egraphs-good.github.io/) (Willsey et al., POPL 2021) and the [Equality Saturation Checker](https://isa-afp.org/entries/Equality_Saturation_Checker.html) in Isabelle's Archive of Formal Proofs (Ramos, Hulak and de Queiroz, July 2026); Wimmer and von Mutius, verified certification of reachability checking for timed automata (TACAS 2020); Sheeran, Singh and Stålmarck, k-induction (FMCAD 2000); Miné, the octagon abstract domain (2006).
- Proof checking: [Verus](https://github.com/verus-lang/verus), [cake_lpr](https://github.com/tanyongkiam/cake_lpr), [a Verus-verified LRAT checker for untrusted solvers](https://arxiv.org/abs/2611.28704) (2026), [Bonchi and Pous, bisimulations up to congruence](https://hal.archives-ouvertes.fr/hal-00639716) (POPL 2013); provenance: [provenance semirings](https://www.cs.ucdavis.edu/~green/papers/pods07.pdf) (PODS 2007).
- Implementation and testing: [vstd and Verus's `--no-cheating`](https://verus-lang.github.io/verus/guide/), [cargo-verus-mutants](https://crates.io/crates/cargo-verus-mutants), [LibAFL](https://github.com/AFLplusplus/LibAFL), [loom](https://crates.io/crates/loom), [shuttle](https://crates.io/crates/shuttle); oracles [regex-automata](https://crates.io/crates/regex-automata), [egg](https://crates.io/crates/egg), [varisat](https://crates.io/crates/varisat), [rustfst](https://crates.io/crates/rustfst), [ena](https://crates.io/crates/ena).
- Rule shape and data: RFC 0012 revision 6 (`rule::2.0`); [event 4657](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4657).

## References

- [opentidehq/opentide#4103](https://github.com/opentidehq/opentide/pull/4103), the Sigma engine;
  [opentidehq/specifications#225](https://github.com/opentidehq/specifications/pull/225), RFC 0036.

## Appendix A: the proof language

The normative text of `specs/contracts.md`, draft 0.12.

### A.0 What comes from where

| Construct | Taken from | Meaning here |
|---|---|---|
| The rule as a function from a trace to alerts | design by contract (Eiffel, Dafny, Verus) | what a contract describes |
| Every formula: operators and their precedence, `==>`, `<==>`, `&&&` and `\|\|\|` bullets, `forall\|x: T\|`, `exists`, closures, `is`, `if`/`else`, `let` | Verus's specification expressions, unchanged; the parser is tested against `verus_syn`, Verus's own parser | definitions, assumptions, obligations, assertions |
| `spec` entries, `requires`, `ensures` | Verus `spec fn`, `requires`, `ensures` | definitions (the YAML key is the `spec fn`'s name), assumptions about the data, obligations |
| Method names: `to_lowercase`, `starts_with`, `ends_with`, `contains`, `trim`, `split`, `len`, `any`, `all`, `filter`, `map` | Rust's standard library | strings, lists and sets |
| Options as methods: `.within(1h)`, `.by(host.name)` | Rust's builder pattern | a combinator's options, in place of named arguments |
| Durations `30s`, `5m`, `1h`, `14d` | Verus's suffixed literals (`5int`, `3nat`) | one token, as Rust lexes it |
| `// @assert` in a query | Verus `assert` | an obligation about the rows at a stage of the query |
| `catches`, `only`, `exact` | completeness and soundness of a detector | the three shapes most obligations take |
| `a.events`: the events behind a value | why-provenance (Green, Karvounarakis and Tannen, PODS 2007) | which events produced an alert or a row |
| `runs`, `span`, `alerts.unsuppressed` | the scheduled-query model of SIEMs; RFC 0023's alert model | the schedule and suppression as values |
| `context` inputs | Verus `uninterp spec fn`; CodeQL models as data | lookups, lists, entity facts, models: quantified over, never assumed |
| Obligations over two blocks, two versions or two traces | 2-safety hyperproperties; translation validation; SQL equivalence (VeriEQL, QED) | `alerts[block]`, `--against`, `--same-as` |
| Combinators: `sequence`, `count`, `distinct`, `first_seen` | EQL sequences, ES\|QL `STATS`, Elastic new terms, Datadog's detection methods, Sigma's correlations | readable shorthands the prover recognises |
| `fidelity.*.when`, `// @tuning` | RFC 0012's `fidelity`; RFC 0025's exclusions | the imprecision and gaps a proof accepts, stated |
| Printed witnesses | SV-COMP's correctness and violation witnesses | traces the prover prints; never stored |
| Implied obligations | Rust's type system: guarantees nobody writes | every block, alert provenance, non-vacuity, tuning |
| Roles (`principal`, `target`, `src`, `observer`) | Google UDM, OCSF actor and target, Sigma's field taxonomy | who did what to whom, on any platform |
| Field names | ECS, which OpenTelemetry is merging into its semantic conventions | the Tide event model, bound to each platform's columns |
| The meaning of every formula | MFOTL with aggregation (MonPoly, VeriMon), stated as Verus `spec` functions in `opentide-semantics` | first-order logic over a finite timed trace |

Creusot's Pearlite was the other candidate. It has no `<==>`, no `is` and no `&&&` bullets, Creusot
is LGPL-2.1, and opentide already verifies 27 crates with Verus. With Verus, one logic serves the
contracts, their semantics and the checker that validates every proof.

### A.1 Where a contract lives

```yaml
rule:
  fidelity:
    false_positives:
      - name: TEXT
        when: FORMULA                  # optional: over one event `e`, or an occurrence `o`
    blind_spots:
      - name: TEXT
        when: FORMULA                  # optional
  contract:
    spec:                              # definitions, each a Verus spec fn named by its key
      NAME: FORMULA
      NAME(x, y): FORMULA
      NAME: [VALUE, ...]               # a YAML list is a list constant
    context:                           # inputs the rule reads but does not own (section 8)
      NAME: TYPE
    requires:                          # assumptions about the data
      - FORMULA
    ensures:                           # obligations
      - FORMULA
      - name: TEXT                     # when an obligation needs a sentence or a waiver
        holds: FORMULA
        accept: bounded
  detection:
    PLATFORM:
      query: |
        ...  // @LABEL                 # names the rows this line outputs
        ...  // @assert FORMULA        # an obligation about those rows
        ...  // @tuning: FALSE POSITIVE NAME
      contract:                        # only for what the query cannot say in a comment
        labels: { LABEL: CLAUSE }
        asserts: { LABEL: FORMULA }
        context: { NAME: SOURCE }
```

- **A definition is a Verus `spec fn`, named by its key.** The parameters' types are inferred. A
  definition with no parameters is a behaviour, a constant or a list. The body is a Verus block:
  `let` statements, then an expression, or `&&&` and `|||` bullets.
- **An obligation is one formula**, named by its own text. The `name`/`holds` form is for one that
  needs a sentence or `accept`.
- **YAML holds no logic.** A formula is a plain YAML string and may run over several lines. One that
  starts with `!`, `&`, `|`, `[`, `{` or `"`, or holds `: ` (a typed binder `|a: Alert|`) or ` #`, goes
  in a block (`|`). The language server flags the others and `opentide fmt` wraps them.
- **A contract may not read the query.** A formula in `spec`, `requires` or `ensures` that reads
  `query.value` or the query's own `let` values is the error `contract_circular`: an
  intent defined by its implementation proves nothing. `when`, summaries and assertions may read
  the query.
- **Every key is optional.** A rule with no contract is still checked by every lint.
- **Some obligations are implied** and never written (section 5).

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
and equal timestamps keep their order. Events follow the **Tide event model** (section 2.1).

| Value | Type | Meaning |
|---|---|---|
| `e.process.name`, `e.timestamp` | the field's type | a field (ECS's `@timestamp` is `timestamp`); `==`, `<`, a method's test and every other test on a missing field is false, but `!=` is `!(==)`, as in Verus, so a missing field differs from every value; a method applied to a missing value gives a missing value, and `present(e.f)` tests for one |
| `e is Process` | `bool` | the event's category, ECS's in CamelCase: `Process`, `Registry`, `File`, `Network`, `Authentication`, `Iam`, … |
| `e.parent`, `e.ancestors`, `e.children`, `e.descendants` | `Event`, `Seq<Event>`, `Set<Event>` | process relatives through the trace's process tree; ancestors nearest first |
| a field path as an argument: `.by(host.name)`, `distinct(B, user.name)` | a projection | that field of each event |
| `alerts` | `Set<Alert>` | the alert records the block raises on the trace: one per row of an alert, after the schedule, look-back, trigger, grouping, suppression and exclusions |
| `alerts.unsuppressed`, `alerts.unexcluded` | `Set<Alert>` | the same before suppression, throttling and grouping; before RFC 0025 exclusions |
| `a.alert`, `a.run`, `a.timestamp` | `AlertId`, `Run`, `Time` | the alert a record belongs to; the run that raised it; when |
| `a.host.name` | the field's type | read through the block's entity mappings, custom details and output columns |
| `a.row.X`, `a.row["Esql.x"]` | the column's type | an output column by its platform name, typed by its lineage |
| `a.outcome.x`, `a.matched.x`, `a.output.kv(k)` | the variable's type | YARA-L outcome and match variables; a field of Falco's output template |
| `a.entities(Host)` | `Set<Entity>` | the alert's entities of a type |
| `a.events`, `r.events` | `Set<Event>` | the events that produced an alert or a row |
| `a.event(B)` | `Event` | the event of the alert that satisfies the one-event behaviour B; `contract_ambiguous` if several can |
| `rows` | `Set<Row>` | in an assertion: the rows at its stage of the query |
| `runs`, `r.at`, `r.from`, `r.to`, `r.clock` | `Seq<Run>` | the block's scheduled runs: each reads the events whose selecting clock (`timestamp`, or `event.ingested` under a timestamp override) falls in its window and that have arrived when it starts |
| `e.event.ingested` | `Time` | when the event reached the platform (Splunk's `_indextime`). `requires` bounds `e.event.ingested - e.timestamp`; with no bound, the delay the tenant declares is the bound, never a constant |
| `same_run(x, y)` | `bool` | some run's window holds every one of the events |
| `span` | `Duration` | the longest stretch every run sees whole: look-back minus interval minus the arrival bound, at least 0 |
| `alerts[elastic]`, `alerts_on(t)`, `rule(UUID).alerts` | `Set<Alert>` | another block of this rule; the alerts on another trace; another rule's |
| `trace`, `trace.all(\|e\| …)`, `trace.any(\|e\| …)`, `trace.count(\|e\| …)` | `Trace`, `bool`, `int` | the trace an obligation is about, and its events in order; no typed binder needed |
| `t.with(e)`, `t.without(e)` | `Trace` | derived traces, for relational obligations |
| context inputs | section 8 | lookups, lists, entity facts, models and baselines, by name |

Types take Verus's names: `String`, `int`, `Float`, `bool`, `Time`, `Duration`, `Ip`, `Cidr`,
`Bytes`, `Event`, `Alert`, `Row`, `Run`, `Trace`, `Set<T>`, `Seq<T>`, `Map<K, V>`, `Option<T>`.
The language server types every formula against the event model and, for `a.row` and `rows`,
against the query's own columns.

**Missing values keep Verus's laws.** `x != v` is always `!(x == v)`, so `e.process.parent.name != "explorer.exe"` holds for a process with no recorded parent. To say "present and different", write `present(e.process.parent.name) && e.process.parent.name != "explorer.exe"`. A `!` over any other test is true on a missing field too; the language server marks each such negation on hover, and `--emit verus` writes fields as `Option` so the emitted Verus means exactly the same. Platforms disagree here (Splunk's `x!=v` skips events without `x`; KQL compares an empty string), and the prover reports the difference as a counterexample with the field missing.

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

The grammar is Verus's. These are the forms contracts use; precedence and associativity are
Verus's, so `==>` binds weaker than `||` and associates to the right, and `<==>` does not chain:

```
body    := ('let' NAME '=' expr ';')* expr  |  ('&&&' expr)+  |  ('|||' expr)+
expr    := 'forall' '|' binders '|' expr  |  'exists' '|' binders '|' expr  |  '|' params '|' expr
         | 'if' expr '{' body '}' 'else' '{' body '}'
         | expr ('==>' | '<==>' | '||' | '&&') expr  |  '!' expr  |  '-' expr
         | expr ('==' | '!=' | '<' | '<=' | '>' | '>=') expr       (chains: a <= x < b)
         | expr ('+' | '-' | '*' | '/' | '%') expr
         | expr 'is' CATEGORY
         | expr '.' FIELD  |  expr '.' METHOD '(' args ')'  |  expr '[' expr ']'  |  PATH '(' args ')'
         | LITERAL  |  PATH  |  '(' expr, ... ')'  |  '[' expr, ... ']'  |  '{' body '}'
binders := NAME ':' TYPE, ...
LITERAL := true | false | 12 | 1.5 | "text" | r"raw \text" | 30s | 5m | 1h | 14d
PATH    := NAME ('::' NAME)*                                   (win::shells, std::sequence)
```

A field whose ECS name is a Rust keyword is written as Rust writes it, with a raw identifier:
`e.event.r#type`, `e.source.r#as.number`. The language server completes them that way.

Every formula in this document's examples parses with `verus_syn` 0.0.0-2026-12-06-0432, Verus's
own parser (checked on 2026-12-20).

Verus constructs with no meaning in a contract are the error `contract_unsupported`, with a hint:
triggers (`#[trigger]`; the prover does not instantiate quantifiers by triggers), `old`, `choose`,
`decreases`, `proof` blocks, `assert … by` and recursion between definitions. Strings are exact: to
ignore case, compare lowercased values. `to_ascii_lowercase()` folds ASCII letters only, as most
engines' case-insensitive operators do; `to_lowercase()` is Unicode's full mapping, under which the
Kelvin sign `K` lowers to `k`. Use the one the rule means: the prover reports a counterexample that
only the other folding admits. A pattern is a raw string
(`r"…"`) given to a method; the contract's patterns are RE2.

| Method or function | Returns | Meaning | Decided as |
|---|---|---|---|
| `to_lowercase()`, `to_uppercase()`, `to_ascii_lowercase()` | `String` | Unicode's full case mapping; ASCII letters only | rational function |
| `eq_ignore_ascii_case(s)` | `bool` | equal up to ASCII case, as Rust's `str` method | regular test |
| `contains(s)`, `starts_with(s)`, `ends_with(s)` | `bool` | substrings, exact | regular test |
| `contains_any([...])`, `contains_all([...])` | `bool` | any, or all, of the substrings | regular test |
| `xs.contains(x)` | `bool` | membership in a list or set | regular test |
| `has(t)`, `has_any([...])`, `has_all([...])`, `has_cs(t)` | `bool` | KQL's term match: `t` bounded by non-alphanumeric characters or an end; case-insensitive except `has_cs` | regular test |
| `like(glob)` | `bool` | `*` any run, `?` one character; exact, as EQL's `like` | regular test |
| `is_match(r"…")` | `bool` | the RE2 pattern matches somewhere | regular test |
| `levenshtein(s) <= k` | `bool` | edit distance with constant `s`, `k` | Levenshtein automaton |
| `trim()`, `replace(a, b)`, `a + b`, `format("{} at {}", x, y)`, `coalesce(a, b, ...)` | `String` | Rust `str`; concatenation; formatting; the first present value | rational function |
| `split(sep)[i]`, `split_once(sep)`, `strip_prefix(p)`, `strip_suffix(s)` | `Option<…>` | constant arguments; none when out of range or when `sep` or the affix is absent | rational function |
| `basename()`, `dirname()`, `extension()`, `normalize_path()` | `String` | paths, `\` or `/`; device prefixes, `.`, `..` | rational function |
| `args()`, `args.flag(name)`, `args.value(name)` | `Seq<String>`, `bool`, `Option<String>` | `CommandLineToArgvW` on Windows, shell words elsewhere; an option in any spelling Windows tools accept (`/x`, `-x`, `–x`, `—x`) | prioritised transducer |
| `is_abbrev_of(word, n)` | `bool` | a unique prefix of at least n characters, as `ntdsutil` and `netsh` accept | regular test |
| `capture(r"…", n)`, `captures_all(r"…")` | `Option<String>`, `Seq<String>` | the leftmost-first match's group; every match's group 1 | prioritised transducer |
| `ps_arg(name)` | `Option<String>` | the value after any spelling of a PowerShell parameter | prioritised transducer |
| `base64_decode()`, `utf16le_decode()`, `utf8_decode()`, `url_decode()`, `hex_decode()` | `Option<…>` | none outside their domain | rational function |
| `b64_contains(plain)`, `b64_contains_wide(plain)` | `bool` | the text encoded at each of the three offsets (Sigma's `base64offset`), UTF-8 or UTF-16LE | regular test |
| `url().host`, `.path`, `.query(k)`; `registered_domain()`, `subdomain()`, `tld()` | `Option<String>` | RFC 3986 parts; the public suffix list, bundled with its version | rational function |
| `parse_int()`, `to_string()`, `ip(s)`, `ipv4s()` | `Option<int>`, `String`, `Option<Ip>`, `Seq<Ip>` | decimal; an address; every dotted quad in a string | regular relation |
| `ip.is_private()`, `ip.is_reserved()`, `ip.is_public()`, `cidr("10.0.0.0/8").contains(ip)` | `bool` | RFC 1918 and 4193; IANA special-purpose blocks; neither; a range | interval sets |
| `t.hour(zone)`, `t.weekday(zone)`, `t.date(zone)`, `t.bin(d)` | `int`, `int` (Monday 1), `String`, `Time` | the calendar in an IANA zone; the start of t's bin of width d | linear arithmetic with remainders |
| `+`, `-`, `*`, `/` by a constant, `%` | numbers, times, durations | `Time - Time` is a `Duration` | linear integer arithmetic |
| `len()`, `entropy()` | `int`, `Float` | characters; Shannon entropy | length abstraction; uninterpreted with bounds |
| `json(path)`, `m.keys()`, `m.values()`, `m[k]` | the path's type | a JSON string by path; maps and bags | bounded depth |
| `xs.any(\|x\| t)`, `xs.all(\|x\| t)`, `xs.count(\|x\| t)`, `xs.filter(\|x\| t)`, `xs.map(\|x\| v)`, `xs.distinct()`, `xs.len()` | `bool`, `int`, `Seq`, `Set` | lists, sets, multivalue fields, `alerts`, `rows` | bounded list; linear arithmetic over the trace's values |
| `geo(ip).country`, `geo(a).distance_km(geo(b))` | `Option<String>`, `Float` | through the `geo` context input; distances obey the triangle inequality | uninterpreted with axioms |
| bytes: `b.u16le(i)`, `b.slice(i, n)`, `b.count(p)`, `b.entropy()`, `b.starts_with(x)` | `int`, `Bytes`, `int`, `Float`, `bool` | file content, for `Sample` | bounded |

`alerts.all(|a| …)` and `rows.all(|r| …)` say what Verus says with `forall|a: Alert| …`, and need no
YAML block. A query's own patterns are read in its language's dialect, set in the language profile:
PCRE with look-around for SPL and S1QL, RE2 for KQL and YARA-L, Lucene's for ES|QL's `RLIKE` (anchored: the
pattern must match the whole value, and `|` binds weakest), Java's for EQL's `regex` functions (to be confirmed
by the profile's conformance cases), Lucene's
for Lucene.

### A.4 The standard library

Every combinator is a definition in `std`, written in the language itself; the prover recognises
each one and decides it with a procedure of its own (section 10). Options are methods, each with a
default; windows are sliding and every `within` is inclusive.

| Combinator | Holds when |
|---|---|
| `sequence(B1, B2, ...)` | events satisfy the steps in order. `.within(d)`: at most d from the first to the last (default: the look-back). `.by(k)`: every step has the same key, a field or a tuple of fields. `.until(C)`: no event of C, with the key, before the last step. `.without(C)`: none between the first and the last. Equal timestamps count as in order either way, since most platforms cannot order them; `.ties_ordered()` asks for the trace's order. `.skew(d)`: steps from sources whose clocks disagree may be out of order by up to d (each step at most d before the one it follows), and `.within` still bounds the first step's time to the last's. `.filter(\|o\| …)`: a test over the steps |
| a step `count(B) >= n` | inside a sequence: a threshold reached within the window |
| `count(B)`, `distinct(B, f)`, `sum(B, f)`, `min(B, f)`, `max(B, f)`, `avg(B, f)`, compared with a number | a threshold, with `.by(k)` and `.within(d)` (sliding), `.tumbling(d)` or `.hopping(d, s)`; the behaviour occurs at the event that reaches it. `.at(e)` gives the number at the event e instead: the window of d ending at e, with e's key, e included |
| `window(B)`, with `.within(d)` (sliding) or `.tumbling(d)`, `.by(k)`, `.filter(\|w\| …)` | several numbers over one window: `w.count()`, `w.distinct(f)`, `w.sum(f)`, `w.min(f)`, `w.max(f)`, `w.avg(f)`, `w.span()`, `w.events`. The behaviour occurs at each event where the filter holds on the window of d ending there, with that event's key; the occurrence's events are the window's. `count(B) >= n` is `window(B).filter(\|w\| w.count() >= n)` |
| `rank(B, f).top(n).within(d).at(e)` | e's key is among the n largest by f |
| `first_seen(B, f).by(k).history(d)` | no earlier event of B within d had the same value of f, with the same key. `.learning(d).forget(d)` is Datadog's new value: the learning period counts from the rule's deployment, and a value not seen for the forget period is new again |
| `outlier(B, x).by(k).over(d).sigma(s)` | x exceeds the mean of its key's history over d by s sample standard deviations; the history excludes the event's own window |
| `impossible_travel(B).by(k).kmh(v).min_km(m)` | the event and the previous event of B for its key are more than m km apart, needing more than v km/h |
| `e.previous(B).by(k)` | the latest earlier event of B with e's key (`Option<Event>`) |
| `n_of(k, [t1, t2, ...])` | at least k of the tests hold (YARA's `n of`, Sigma's `1 of`) |
| `same_process(x, y)` | host, process id and start time agree |
| `exact(B)`, `catches(B)`, `only(B)`; `.by(k)`, `.strict()` | section 5; the key defaults to B's `by` |
| `carries(f == expr, ...)` | for every alert and the occurrence behind it, the alert's field f equals expr, which reads the occurrence's steps by name (`handler_written.user.name`) |
| `obligation.robust_to(class, ...)` | the obligation holds on every trace of the evasion classes: `rename(process.executable)`, `option_chars`, `ps_abbrev`, `whitespace`, `cmd_insert`, `append_arg`, `path_alias`, `slow(2)`, `split_keys` |

A step is named by its behaviour: in `carries` and `.filter`, `handler_written` and `o.fodhelper`
are the events of those steps. A behaviour used twice in one sequence gets a second name in `spec`
(`second_logon: logon`).

### A.5 Obligations

An `ensures` entry holds when its formula is true on every trace that meets `requires`, on every
platform block of the rule, for every value of the context inputs, every interpretation of
uninterpreted and opaque nodes, and every resolution of nondeterministic ones.

An **occurrence** of a behaviour B is what B binds: for a one-event behaviour, the event; for a
`sequence`, its steps by name (`o.handler_written`, `o.fodhelper`) with `o.events`, `o.first` and
`o.last`; for a threshold, the event at which it is reached (`o.at`) and the events it counts
(`o.events`). Events reached inside B through an `exists`, `e.parent` or a context input are not
part of the occurrence unless B names them as a step.

Most obligations take one of three shapes, with the schedule and suppression built in:

- `catches(B)`: every occurrence o of B whose events fit in one run's window
  (`same_run(o.events)`) raises an alert a whose events meet o's events, with the same key: a
  field read on `o.last` (or on a named step) and on the alert through its mappings. The key is B's
  own `by`, or `.by(k)`; a one-event behaviour has none. An occurrence is excused if an alert with
  the same key was raised by an earlier run within the suppression period.
- `only(B)`: every alert has an occurrence of B among its events.
- `exact(B)` is both. For a one-event behaviour it asks for an alert whose events contain the event.
- `.strict()` drops the run and suppression allowances: `exact(B).strict()`.
- `carries(f == expr)`: what an alert's value must be. `carries(user.name ==
  handler_written.user.name)` says the alert names the account of the step `handler_written`. It
  reads the occurrence behind each alert, so it is written once for every block.

Anything else is a formula: `alerts.all(|a| a.severity == "high" ==> a.entities(Host).len() == 1)`,
or with Verus's quantifier in a block, `forall|a: Alert| …`.

**Implied obligations.** Every rule with a contract gets these without writing them, and the report
lists each with its verdict like any other:

- **Every block.** Each obligation is proved for every platform block of the rule, so two blocks that
  meet one contract agree up to the allowances they report.
- **Alert provenance.** Every entity an alert maps (Host, Account, Process, File, IP, URL, ...) is
  read, through the block's binding catalog, from an event behind the alert in the matching role, or
  is a constant of the query. An alert that names an account no event behind it carries is refuted.
  `carries` states the stronger fact: which event it comes from.
- **Non-vacuity.** Every behaviour and every obligation's premise can hold: the prover prints an
  example for each (section 7), and `contract_vacuous` reports one that cannot.
- **Tuning.** Every exclusion falls inside the false positive it names (below).

What the allowances cost is reported, never hidden: the report derives the blind spot "an
occurrence that spans two runs' windows" with the longest stretch that is always caught (`span`),
and names a configuration where `span` is 0 (look-back equal to the interval): there only
occurrences inside one window are caught, and that is the claim proved.

Two parts of `fidelity` relax the obligations, never silently. A `when` is a formula over one event
`e`, or over an occurrence `o`, or the name of a definition:

- **A blind spot** with `when` exempts, in every `catches`-shaped obligation, the occurrences that
  pass it. `when: o.straddles(tumbling(20m))` declares the cost of a query's tumbling bins against a
  sliding intent. If the rule alerts on such occurrences anyway, `blind_spot_stale` says so.
- **A false positive** with `when` exempts, in every `only`-shaped obligation, the alerts whose
  events or occurrence pass it: `when: build_tools.contains(e.process.parent.name.to_lowercase())`.

**Tuning.** An inline exclusion in a query is labelled with the false positive it tunes,
`// @tuning: build agents`, or through `contract.labels` in languages with no comments (section
6). The prover checks that every row the labelled operator removes passes that false positive's
`when`, else `exclusion_undeclared` with the trace the exclusion hides; `catches` then holds modulo
that `when`. Every RFC 0025 exclusion names its false positive the same way.

`accept: bounded` (or `unknown`, `nondeterministic`) is a waiver with `reason`, `owner` and
`expires`: RFC 0039 may promote the block without a proof. It never accepts `refuted` and never
changes the verdict.

Some obligations need no authoring: `opentide prove --against REV` proves every block equivalent
to the same block at a git revision, and `--same-as UUID` to another rule, or prints a trace on
which they differ. A rule with no contract still gets the every-block check: its blocks are proved
equivalent to each other, or a trace shows where they differ.

**Weakening is reported first.** With `--against REV`, the prover also compares the two contracts.
Every obligation of the old contract must follow from the new one, and no `requires`, `when` or
waiver may admit more traces than before. Otherwise `contract_weakened` names the obligation and
prints a trace the old contract held the rule to and the new one lets through. A query change and a
contract change are reported apart, so a pull request in which an agent "fixes" a refuted proof by
loosening the contract says so in its first line, and RFC 0039 promotion asks a person to approve a
weakened contract.

### A.6 Assertions and labels inside a query

An assertion is an obligation about the rows at one stage of a query, as Verus checks an `assert`
in the middle of a function. It is written in a comment on the line whose output it describes, and
`rows` names those rows:

```kusto
writes
| join kind=inner starts on Computer, SubjectUserName
| where StartTime between (WriteTime .. WriteTime + 1h)   // @assert rows.all(|r| r.WriteTime <= r.StartTime)
```

A long assertion continues on the comment lines right below it, each indented further than
`@assert`.

A proved assertion is a fact the prover uses for everything downstream, which is how a long query
is proved in parts. `// @name` labels a stage for a `when`, a summary or `query.value`; `//
@tuning: NAME` labels an exclusion. SPL writes them in its comments (```` ```@assert …``` ````).
Languages with no comment syntax (Lucene, Kibana KQL, S1QL, Falco conditions) label in the block,
by the exact text of a clause, which must occur once in the parsed query:

```yaml
detection:
  elastic:
    query: process.name:cmd.exe and not process.args:(/c and echo)
    contract:
      labels:
        health_checks: "not process.args:(/c and echo)"
      asserts:
        health_checks: rows.all(|r| r.process.name == "cmd.exe")
```

`query.value(name)` reads a label's literal list, the list compared with a field in a labelled
clause (`query.value("process.args")`), or a `let` value. It is for assertions, `when` and
summaries only.

### A.7 Witnesses

Witnesses are concrete traces with their outcome. They are output, never input: nothing is stored
beside the rule or inside it. For every behaviour, the prover prints an **example**, a shortest
trace on which it holds, so the author sees what the contract means before trusting a proof of it;
for every failed obligation it prints each **counterexample**. `opentide prove`, the language server
(as hovers and code lenses) and pull-request reports show them, in this format:

```text
example   bypass holds on (generated):
  0s   registry  host=h1 user=u1 registry.key=…\ms-settings\shell\open\command
  40s  process   host=h1 user=u1 name=fodhelper.exe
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
    flagged: Model<Row, bool>               # an opaque verdict: ML job, anomaly detection
    seen:                                   # maintained by another rule
      type: Baseline<String, Set<String>>
      from: 4b1e6c2a-8f3d-4e5a-9b0c-7d1e2f3a4b5c
    geo: Geo                                # the platform's geo-IP
```

Each block binds them to what its query reads, or the lowering infers the binding:

```yaml
detection:
  google_secops:
    contract: { context: { watchlist: "%msgraph_watchlist_permissions" } }
  sentinel:
    contract: { context: { ti: ThreatIntelligenceIndicator, flagged: series_decompose_anomalies } }
```

Formulas read them as values: `watchlist.contains(x)`, `ti[ip].active`, `prevalence[h] < 10`,
`flagged(r)`. A `Model` is opaque: an obligation that depends on its verdict holds for every
verdict or is `unknown(opaque)`, and a summary may give it a shape (`flagged(r) ==> r.count >=
2`). A `Baseline` with `from` links the input to the rule that maintains it, so the two are proved
together. A context bound to a constant in the query (a YARA string group, a `let` list) is
instantiated, not quantified.

**Summaries** say, once, what something in a query means when the prover should not or cannot read
its body: macros, functions, data models, parsers. They sit in a library, or in a rule's
`contract.summaries` for a macro only that rule uses.

```yaml
summaries:
  - spl_datamodel: Endpoint.Processes          # a data model is a named source
    source: Process
    constraint: 'tag=process tag=report'
    fields: { Processes.process_name: process.name, Processes.dest: host.name }
  - spl_macro: '*_filter'                      # a tuning hook: empty here; tenants may only narrow it
    tenant_hook: true
  - kql_function: _Im_ProcessCreate            # an ASIM parser: read its body (needs the import below)
    expand: catalog
  - kql_function: series_decompose_anomalies
    context: flagged                           # its verdicts are the context input `flagged`
  - falco_macro: spawned_process
    holds: e.evt.dir == "<" && (e.evt.r#type == "execve" || e.evt.r#type == "execveat")
  - kql_function: IsShell
    holds: result <==> win::shells.contains(path.basename().to_lowercase())
```

| Kind | Meaning | Verdicts |
|---|---|---|
| expansion (the default when the body is known) | the body is substituted before lowering; every expanded node keeps a link to the call site and the definition | as for the expanded query |
| `source` and `fields` | a named source: a constraint and a field binding | exact |
| `tenant_hook` | expands to nothing; a tenant may only narrow it | `catches` is reported "assuming the hook passes everything" |
| `context: NAME` | the node reads a context input | for every value of the input |
| `uninterpreted` | equal inputs give equal outputs | for every such function |
| `opaque` | nothing is known | `unknown(opaque)` for obligations that depend on it |
| `holds` | the prover proves the body against it once, then uses it at every call site | modular, as in Verus |

`expand: catalog` needs the body. opentide's bundled KQL catalog holds the 1,019 ASIM parsers'
schemas and parameters but not their bodies, so the 128 ASIM rules of the census need the parser
bodies imported first, from the Azure-Sentinel repository's `Parsers` folder (MIT).

### A.9 Verdicts

| Verdict | Means |
|---|---|
| `proved` | holds for every trace that meets `requires`, every value of the context inputs, every interpretation of uninterpreted and opaque nodes and every resolution of nondeterministic ones, outside the declared blind spots and false positives |
| `refuted` | a counterexample trace (a pair for relational obligations), replayed through an independent evaluator and printed |
| `bounded(k)` | no counterexample with at most k events; `vacuous` when k is below what the formula needs |
| `unknown(reason)` | a budget, an opaque node, or a formula outside every procedure |
| `unsupported` | the platform has no semantics for the check; never a pass |

Every report starts with coverage: each node of the deployed query, how it was modelled (`exact`,
`bounded`, `nondeterministic`, `uninterpreted`, `opaque`, or `no effect on firing`), its lineage
for the columns an obligation reads, and the macro or function it came from. A waiver is shown
beside the verdict it accepts.

Every `proved`, `refuted` and `bounded(k)` verdict also carries its trust (section 12):
`certified` when a Verus-verified checker accepted its certificate or a Verus-verified procedure
produced it, `checked` when an unverified checker accepted it, and `unchecked` when no certificate
format covers the step yet. A promotion policy (RFC 0039) can require `certified`.

### A.10 Deciding

The language is first-order logic over finite timed traces with aggregation: undecidable in
general, like Verus's and Dafny's. The prover normalises each formula and decides it by the first
procedure whose fragment it falls in; the report names the fragment.

| Fragment | Procedure | Verdicts |
|---|---|---|
| tests on one event, with methods, captures and decoders | backward pre-images, automata products, shortest witness | complete |
| `catches`, `only` and `exact` whose behaviour normalises to a keyed `sequence`, a threshold, an ancestry, a first-seen or a new value | the plan-level procedures: normal forms, multiplicity templates, partition elimination, regular path queries | proved by normal form, refuted by template; else as the rows below |
| two plans that should compute the same rows: a block against its contract's plan, two blocks, two versions | equality saturation over plan rewrites (e-graphs), each rewrite a Verus lemma about bag semantics | proved when the two plans meet in one e-class; else as the rows below |
| stateful nodes: `streamstats`, `transaction`, sessions, KQL `scan`, `serialize` with `prev`, sliding windows over a stream | an abstract-interpretation pass (intervals, octagons) proposes invariants over each key's pane state; k-induction proves them | proved by an inductive invariant; else bounded |
| time-bounded sequences on one key | zone-graph reachability on the engine's difference-bound matrices, with subsumption | complete for one key; bounded with several open partial matches |
| lineage: an alert's value against an event's | column lineage through the MIR, then term equality | complete where lineage is a term, bounded through aggregates |
| assertions at a stage | the same procedures on the sub-plan up to the label | as the obligation |
| two blocks, two versions, another rule | product of the lowered queries | as the harder side |
| `robust_to` an evasion class | pair product with the class's transducer | complete |
| linear comparisons over aggregates | Presburger arithmetic with what a trace can realise | complete for one key and one window |
| two or more cross-event equalities, alternating quantifiers over events | symbolic trace search with difference-bound matrices | bounded(k) |
| library lemmas | proved once by their own fragment, then used as facts | as their fragment |
| uninterpreted functions, relations, `entropy()` | congruence closure, length bounds | complete where the rest is |
| the alert layer: `runs`, `same_run`, `span`, trigger, grouping, suppression | arithmetic on the block's schedule, then bounded runs of the backtest simulator | proved or bounded |
| context inputs (`list`, `table`, `fact`, `baseline`) | uninterpreted relations, instantiated by the values the obligation names | complete where the rest is |
| `model` inputs | quantified verdicts; a summary's shape as an axiom | proved when every verdict works, else `unknown(opaque)` |
| `geo`, `outlier`, `stdev`, `percentile` | uninterpreted with axioms (the triangle inequality; mean and deviation bounds) | proved or bounded |
| `sample` traces: `bytes`, `pe.*` | bounded byte strings; YARA's own semantics for strings and modifiers | complete for the string conditions, bounded for loops |

#### A.10.1 The engine

One engine decides every fragment above. It is written in safe Rust (`forbid(unsafe_code)`), with no
FFI and no C or C++ dependency, and it needs no SMT solver. Its procedures are Verus-verified crates
whose only dependency is `vstd`, Verus's standard library; the regex dialects, the automata and
Aho–Corasick are written in them, and `regex-automata`, `egg` and the other mature crates serve as
test oracles (RFC 0040, section 17). The orchestrator that runs them in parallel is verified too,
over vstd's threads and its verified lock, and a verified checker confirms every tree the query
parsers build. The same build runs in the command line, the language server and the browser.

- **One theory per kind of fact.** Strings: symbolic automata over Unicode character classes, built
  lazily, compared by bisimulation up to congruence and pruned by antichains; literal lists share one
  Aho–Corasick automaton. Functions of a field: transducers, decided by pre-image. Keys: union-find
  with disequalities. Time: difference-bound matrices, with residues for bins. Counts: small linear
  integer systems. Plans: normal forms. A small CDCL core of our own combines them over the Boolean
  structure, with theory propagation, and a lazy DPLL over abstract traces refutes what the normal
  forms do not prove.
- **Shared, frozen data.** Terms, predicates and automata states are hash-consed into arenas and
  named by 32-bit ids; they are frozen before the search starts and shared by reference. Each worker
  has its own scratch arena. Automata and verdicts are cached by a hash of what they depend on, so
  an edit re-proves only what it touched.
- **Concurrency.** Every (rule, block, tenant, obligation) is a task on a work-stealing pool. Inside
  a task, independent parts (each key's subtrace, each field) run in parallel, and a prover and a
  refuter race; the first conclusive answer cancels the other.
- **Determinism.** Budgets count steps, not time, so `unknown(budget)` is the same on every machine;
  when several parts find counterexamples, the shortest wins with a fixed tie-break, so output never
  depends on scheduling.
- **Four additions in 0.10.** The bench of every query language (section 16) and the spikes'
  slowest cases set them, in this order:
  1. **Induction for stateful nodes.** An abstract-interpretation pass over intervals and octagons
     (octagons are the difference-bound matrices the engine already has) proposes an invariant for
     each key's state, and k-induction on the CDCL core proves it. `bounded(k)` becomes `proved` for
     windows, sessions, `streamstats`, `transaction` and `scan`, and the certificate is the
     invariant with its three conditions.
  2. **Zones for timed sequences.** Reachability over zones with subsumption replaces the
     enumeration of event orders that grows 8 to 10 times per event; the certificate is the set of
     zones. Written in-house on the engine's matrices.
  3. **E-graphs for plan equivalence.** Equality saturation over plan rewrites replaces hand-written
     normal forms. A small e-graph of our own, written in Verus with explanations, does it; each
     rewrite is a Verus lemma about bag semantics, and the flat explanation is the certificate.
     `egg` 0.11, whose explanations the Archive of Formal Proofs' Equality Saturation Checker
     validates, is its differential oracle in tests (0.10 planned to depend on it).
  4. **Certificates cached by content.** A certificate is stored under the hash of the obligation,
     the lowered block, the semantics version and the checker version, so an edit re-proves only what
     it touched and a cached proof is re-checked, never trusted.
- **Rejected for now:** full IC3/PDR (the one Rust implementation, `rIC3`, is GPL-3.0 on crates.io
  and links C++ SAT solvers), BDDs (no certificates, and weak on arithmetic), Presburger arithmetic by
  automata, CEGAR (the repeated work across tables is a caching problem, which item 4 solves), and
  model counting (no Rust implementation; the report compares rules by automata and printed traces).
- **No SMT solver.** None is linked, bundled or required. If measurements later show obligations
  that only an SMT solver settles, one may run out of process as untrusted search, and its answer
  counts only through a proof the checker validates (section 12). Verus, which verifies the checker,
  uses Z3 when opentide is built; nothing of it ships.

### A.11 Checked without a contract

These are lints of `opentide validate` and the language server. They need no authoring and are
never written as obligations:

| Lint | Checks |
|---|---|
| `schedule_gap` | the look-back covers the interval plus the query's own window and the tenant's ingestion delay |
| `latency_over_budget` | the alert can come later than the workspace's latency budget |
| `alert_column_missing` | an entity mapping or custom detail names a column the query does not output |
| `suppression_hides_key` | suppression or grouping can merge alerts for two values of an entity |
| `logsource_undeclared` | the query reads a source `visibility.toml` does not declare |
| `query_never_matches`, `query_dead_branch`, `join_on_time_bucket`, `subquery_unordered`, `exclusion_no_effect`, `platform_queries_disagree` | the logic lints of the earlier drafts, computed on the MIR with no contract |

The schedule is still part of what `alerts` means: `catches` holds for the occurrences that fit
one run's window, and the report says how long that is (`span`).

### A.12 Trust

A verdict is only as good as the code that produced it, so the prover is built the way proof
assistants are: search is untrusted, and every answer is checked by a small kernel proved correct
in Verus. The search is opentide's own engine (section 10.1); no SMT solver is part of it.

**The semantics.** One definition of meaning, as Verus `spec` functions in the crate
`opentide-semantics`: traces; the four MIR levels (`eval_term`, `eval_pred`, `eval_plan`,
`alerts_of` with the block's schedule); and this language (`holds(formula, trace)`). The evaluator,
the checker, the procedures and the lowerings are all proved against it. VeriMon, a monitor for
MFOTL verified in Isabelle, cross-checks it nightly on random traces.

**The checker.** `opentide-check` is executable Rust verified in Verus, with no `external_body`,
`assume` or `admit`:

```rust
fn check(ob: &Obligation, cert: &Certificate) -> (ok: bool)
    ensures ok ==> match cert {
        Certificate::Trace(t) => valid(t@) && requires_hold(ob@, t@) && !holds(ob@, t@),
        Certificate::Bounded(k, _) => forall |t: Trace| valid(t) && t.len() <= k
                                        && requires_hold(ob@, t) ==> holds(ob@, t),
        _ => forall |t: Trace| valid(t) && requires_hold(ob@, t) ==> holds(ob@, t),
    }
```

| Step | Found by (untrusted) | Certificate | Checked by |
|---|---|---|---|
| a refutation, in any fragment | any procedure | the trace | the verified evaluator runs the lowered block on it and evaluates the formula |
| boolean structure over atoms | the CDCL core | an LRAT proof | a verified LRAT checker (cake_lpr shows LRAT checking verified down to machine code) |
| tests on one event: equivalence | automata products, pre-images through transducers | a bisimulation up to congruence (Bonchi and Pous, POPL 2013) | closure, pair by pair |
| tests on one event: inclusion, emptiness | the same | an inductive invariant: a set of states closed under every transition, with no accepting state | closure, state by state |
| time constraints | difference-bound matrices | a negative cycle for each infeasible region | adding the cycle's weights |
| linear arithmetic over counts and times | Fourier–Motzkin, simplex, the Omega test | Farkas coefficients; cutting-plane steps (VeriPB's format) where integrality matters | multiplying and adding; each cutting-plane step |
| normal forms: thresholds, sequences, one-key joins | rewriting | the chain of rewrites, each naming a lemma | each lemma is a Verus proof about the semantics; the checker matches each step |
| ancestry (conjunctive queries) | homomorphism search | the homomorphism | atom by atom |
| stateful nodes, by k-induction | abstract interpretation and the CDCL core | an inductive invariant I: the initial state satisfies I; I and one step imply I; I implies the obligation | each condition with the certificates above (LRAT, Farkas, matrices) |
| a timed sequence on one key | zone-graph search | the set of zones: closed under every transition and subsumption, with no accepting zone | zone by zone, as the certified checker for timed automata in Isabelle's Archive of Formal Proofs does (Wimmer and von Mutius, TACAS 2020) |
| plan equivalence | equality saturation | a flat explanation: a chain of rewrites, each naming its rule | each step is a Verus lemma; the Archive of Formal Proofs' Equality Saturation Checker (July 2026) checks explanations of egg 0.11, the test oracle, the same way |
| `bounded(k)` | symbolic trace search | the cover: every trace shape up to k with its time region and why it fails | a verified enumeration of the shapes, and each region's certificate |

**The procedures.** The in-house procedures are written in Verus too, in full: no
`external_body`, `assume`, `admit` or `assume_specification`, every loop and recursion with a
`decreases`, and every search bounded by a step budget. Each one ends by running the verified
checker on its own certificate, so its `ensures` ties its answer to the semantics and it is sound
by construction. RFC 0040's section 17 lists the crates and section 18 the tests around them. Certificates stay: they would check
any outside solver's work if one is ever used, they make a cached or committed proof re-checkable without searching
again, and they guard the procedures while each one is being verified. The checker comes first,
because it makes every verdict certified while the procedures are verified one by one.

**The lowerings.** Each language has a reference semantics, a Verus `spec` of its operators and
functions on its syntax tree, and its lowering to the MIR is proved to preserve it. That leaves one
gap no proof can close: whether the reference semantics is what the vendor's engine does. Each of
its rows is confirmed by tests that run on the engine (section 15), and every report lists the rows
it used.

**The trusted base**, listed in every report: Verus, the Z3 it runs at build time, rustc and vstd's
specifications of `std`, threads and atomics; the semantics; the grammar tables the parse check
reads, held by corpus gates, an ambiguity search and fuzzing; each language's semantics profile;
the binding catalogs and the facts they state about logs; and the summaries the author wrote.

### A.13 Libraries that ship

A library is a file of definitions in the same form as a contract's `spec`, with `lemmas` and
`summaries`. Its items are named by path; nothing is imported.

| Library | Holds |
|---|---|
| `std` | the combinators of section 4 and the evasion classes, in scope everywhere |
| `win::` | `shells`, `lolbins` (with original file names), `office_apps`, `assistive`, `build_tools`, `recovery_impairing` (shadow copy, backup and boot configuration commands), `edr_processes`, `ps_params` |
| `linux::` | `shells`, `package_managers`, `writable_dirs`, `interpreters` |
| `net::` | `rfc1918`, `well_known_ports` |
| `aws::`, `azure::`, `gcp::` | views over CloudTrail, Entra ID sign-in and audit logs, and Cloud Audit Logs: `aws::sso_subject`, `azure::signin_risk`, `gcp::principal` |
| `splunk::cim`, `splunk::security_content` | summaries of the CIM data models, and of security_content's stock macros and `*_filter` hooks |
| `kql::asim` | the ASIM parsers (`_Im_*`, `im*`) by expansion, once their bodies are imported (section 8) |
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

### A.14 Learning it in levels

A detection engineer learns the language one level at a time, and each level is useful alone:

| Level | Writes | Gets |
|---|---|---|
| 0 | nothing | every lint, every block proved equivalent to the others, and `--against` and `--same-as` for any change |
| 1 | the rule's behaviours, then `exact(B)` | the rule alerts for every occurrence and only for occurrences, on every block, with alert provenance and an example for every behaviour |
| 2 | `carries(...)`, a `when` on a false positive or blind spot, `// @tuning` | the values an alert carries, and the gaps and tuning the proof accepts, stated |
| 3 | `alerts.all(...)`, `// @assert`, `context`, `.robust_to(...)`, Verus's quantifiers | any property of the alerts or of a stage, data the rule does not own, evasion |

Level 1 needs six things: field names, `==` and `!=`, `to_lowercase()`, the string methods
`contains`, `starts_with` and `ends_with`, `&&`, `||` and `!`, and the combinator for the rule's
shape (`sequence`, `count`, `distinct` or `first_seen`). The language server completes fields from
the event model, offers a template for each rule shape, and shows every definition and verdict in
plain English on hover: "`bypass`: a registry write to the ms-settings command key, then
fodhelper.exe starting, on the same host for the same user, within 1 hour". `opentide prove` prints
the same sentences above its verdicts, and its counterexamples as event tables.

### A.15 Proofs and tests

A proof and a test answer different questions, and opentide keeps them apart:

| | Proof (`opentide prove`) | Test (log injection, simulation) |
|---|---|---|
| Asks | does the query do what the contract says, on every trace? | does the platform, with its real data, alert on these events? |
| Runs | offline, in milliseconds, with no tenant | on a platform, or on a simulator, with injected logs or a replayed attack |
| Relies on | each language's semantics profile and the binding catalogs | the tenant: its parsers, its tables, its ingestion |
| Stores | nothing beside the rule | the test framework's own cases |

They meet in two places, and neither duplicates the other:

- **The semantics profiles are tested, not proved.** Whether KQL's `has` or EQL's `maxspan` behaves
  as its profile says can only be learned from the engine. Those cases are the test framework's:
  queries with their events inline where the language allows it (KQL's `datatable`, SPL's
  `makeresults`, ES|QL's `ROW`), or logs injected into a tenant. This proposal builds no probe runner
  of its own.
- **A counterexample can become a test.** The prover prints traces; the test framework may take one
  as its events, in its own format. The contract never stores one.

So a proof says the logic is right for every trace under the semantics, a test says the semantics and
the data are right for some traces, and simulation says the whole pipeline catches an attack.

### A.16 Coverage of the query languages

Every command, operator, function and option in opentide's catalogs for SPL, KQL, ES|QL and EQL
(1,616 entries), and 553 named functions and keywords and 124 constructs of the other ten
languages, were classified by how they lower to the MIR. Every one lowers: exactly, up to a bound,
through a summary, or as an opaque node. 182 of the 1,616 are opaque, mostly vector search, machine learning and AI functions, which appear in
0.15% of the census's uses. The MIR needs these additions to be exact where queries are:

| Addition | For |
|---|---|
| `Run{start, end, now, tz}` terms | `now()`, `ago()`, `relative_time`, `ingestion_time()`, SPL time zones |
| an alert payload on the alert level | entities, custom details, dynamic titles and severities, YARA-L `outcome`, risk scores, Defender actions |
| a `Map` sort with paths, bounded | KQL `dynamic`, `parse_json`, `bag_unpack`; SPL `spath`; CQL `kvParse` |
| multivalue modes on atoms: any, all, null, plan-dependent | ES\|QL's null on multivalue input against pushed-down filters that match any value |
| estimates: `Estimate{exact_up_to, error}` | `dcount`, `COUNT_DISTINCT` (HyperLogLog++), percentiles |
| limits with an origin | ES\|QL's default `LIMIT` 1,000, `max_signals`, SPL subsearch caps (10,000 rows, 60 s), CQL `groupBy`'s 20,000 groups, Sentinel's 150 alerts per run |
| join kinds and relation match modes | KQL's nine joins and `innerunique`; lookups by CIDR, glob, regex and prefix; `OUTPUTNEW` |
| order and ties | `dedup`, `sort` collations, EQL's pending-sequence overwrite |
| typed coercion on comparisons | SPL compares untyped values by context |
| sources with a plan prefix | CIM data models (constraint searches), knowledge objects (aliases, calculated fields, eventtypes, tags), ASIM parsers |
| a field's mapping on `Field` | Elastic `keyword` against analysed `text` and `match_only_text` |
| `Bytes` terms | YARA |
| `AlertsOf(rule)` sources | YARA-L composite detections, Datadog signal rules, Splunk risk incident rules |
| a `Sink` node | `outputlookup`, `collect`, `sendalert` |

The two long rules of draft 0.12 lowered with these nodes and no opaque one. They add five things
to how the nodes are read, not new nodes: two clocks per event, where-provenance on aggregates,
absence as a value of terms, proved idiom rewrites, and runs defined as a stream (RFC 0040, section
9).

Four shapes stay opaque by design: SPL `map` (it substitutes values into search text), column sets
that depend on the data (`chart by`, `xyseries`, `spath` with no path), a subsearch whose value
names an index or a command, and KQL's `fork`, `facet` and graph operators. The bench also found
two things opentide gets wrong today: ES|QL's `KQL()` function gives `AND` and `OR` equal precedence
and groups from the right, unlike Kibana (Elastic's KQL reference says so), while opentide's ES|QL
analysis reads it with Kibana's grammar (found by reading the code, not by a test); and the
catalogs lack rows for the options of `dedup`, `transaction`, `streamstats`, `sort` and `head`, for
ES|QL's `LIMIT … BY`, and for ES|QL's `AND`, `OR` and `NOT`.
