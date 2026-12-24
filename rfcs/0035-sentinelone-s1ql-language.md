# RFC 0035: SentinelOne S1QL 2.0 as a language, and what a hunt's SentinelOne query is

- **RFC:** 0035
- **Title:** SentinelOne: S1QL 2.0 is the language of a STAR rule query, and a `system: sentinel_one` hunt is PowerQuery
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-19
- **Accepted:** 2026-12-19. The normative text is [specs/languages/s1ql-1.0.md](../specs/languages/s1ql-1.0.md) 1.0 and the amendments listed in [§1](#1-affected-specs).
- **Amended:** 2026-12-23, with [specs/languages/s1ql-1.0.md](../specs/languages/s1ql-1.0.md) 1.4: the [follow-up](#follow-up) is done for hunts. A `system: sentinel_one` hunt is checked offline under a `search` profile of this language ([opentidehq/opentide#4106](https://github.com/opentidehq/opentide/issues/4106)). Nothing this RFC decided changes: a hunt is still PowerQuery, and a rule body still has the `rule` profile. The text below that says a hunt is not checked describes opentide 1.5.0 as this RFC was accepted
- **Spec:** [specs/languages/s1ql-1.0.md](../specs/languages/s1ql-1.0.md) 1.0; amendments to [sentinel-one-1.0](../specs/platforms/sentinel-one-1.0.md) 1.5, [validation](../specs/validation.md) 1.34, [rule-1.0](../specs/objects/rule-1.0.md) and [rule-1.1](../specs/objects/rule-1.1.md) (History rows), [platforms](../specs/platforms/index.md) 1.25
- **Issue:** [opentidehq/specifications#67](https://github.com/opentidehq/specifications/issues/67)
- **Implementation:** [opentidehq/opentide#1562](https://github.com/opentidehq/opentide/issues/1562), shipping in opentide 1.5.0; the query-language settlement it waited for was [opentidehq/opentide#1600](https://github.com/opentidehq/opentide/issues/1600) (closed); editor diagnostics [opentidehq/language-server#163](https://github.com/opentidehq/language-server/issues/163)
- **Related:** [RFC 0022](0022-datadog-cloud-siem-platform.md) (the precedent: a vendor syntax that is a language of its own, with `rule` and `search` profiles), [RFC 0018](0018-exabeam-platform.md), the sibling dialect questions specifications#68 (HarfangLab), #69 (CrowdStrike), and #70 (Carbon Black Cloud), and opentide's ADR 0015, "When a vendor's syntax is a language, a dialect or a profile"

This RFC does not change the SentinelOne block: no key is added, removed, or retyped, so it is not a platform RFC in the sense of the platform-rfc skill. It names a language and settles which language each SentinelOne query is in.

## Summary

- **A rule's query is S1QL 2.0.** `condition.single_event.query` and `condition.correlation.sub_queries[].query` are S1QL 2.0: the body of a STAR rule created with `queryLang: "2.0"`, which opentide always deploys. S1QL 1.0 (Deep Visibility) is not allowed, and there is no `query_lang` field.
- **STAR rule creation is the authority.** A rule query is valid when `POST /web/api/v2.1/cloud-detection/rules` accepts it and it can match. The `--live` PowerQuery run (`POST /web/api/v2.1/dv/events/pq`) is an approximation of it.
- **A hunt is PowerQuery.** A `response.procedure.searches[]` entry with `system: sentinel_one` is PowerQuery (an S1QL 2.0 initial filter and `| command` stages), the language of `opentide query --platform sentinel_one`. It is not checked offline in 1.5.0.
- **S1QL 2.0 is a language of its own:** language id `s1ql`, file suffix `.s1ql`, diagnostics `s1ql_*`, one profile (`rule`), catalogues, and `pq_lint.py`, SentinelOne's linter, as the oracle.
- **The example and the fixtures move to 2.0:** `event.type = 'Process Creation' AND tgt.process.name contains 'cmd.exe'`.

## Motivation

[specifications#67](https://github.com/opentidehq/specifications/issues/67) found that sentinel-one-1.0 calls the rule query "S1QL" while three places disagreed on which S1QL it was: the spec's example and fixture used Deep Visibility (S1QL 1.0) syntax, opentide deployed with `queryLang: "2.0"`, and `validate query --live` checked through the PowerQuery endpoint. The engine could add offline S1QL diagnostics only against one named version and one named reference (language-server#163).

The disagreement is not cosmetic. SentinelOne's own notes record that a 2.0 rule body holding a 1.0 operator is accepted at create and never matches, and that an `events` rule created without `queryLang` is stored as `1.0`, where a 2.0 operator then matches nothing. A rule written from the old example would deploy and never fire.

### The answers to the four questions

| # | Question | Answer |
|---|----------|--------|
| 1 | Which S1QL version are `condition.single_event.query` and `condition.correlation.sub_queries[].query`? If 1.0 is also allowed, add `query_lang` | **S1QL 2.0.** opentide deploys every STAR rule with `queryLang: "2.0"`. 1.0 is not allowed, so no `query_lang` field exists. A 1.0 operator (`ContainsCIS`, `RegExp`, `In Contains`, …) is `s1ql_legacy_operator`, an error. The 1.0 field names (`EventType`, `TgtProcName`) are fields like any other: an unknown field is never a diagnostic ([§3](#3-the-limit-of-an-offline-check)) |
| 2 | Which check is authoritative for "this query is valid": STAR rule creation or a PowerQuery run? | **STAR rule creation**, `POST /web/api/v2.1/cloud-detection/rules` with `queryLang: "2.0"`. An S1QL 2.0 body is exactly a PowerQuery initial filter, with no pipes, so the live run checks the same expression, but PowerQuery accepts what STAR refuses (shortcut fields such as `#hash`, and pipes): the live run is an approximation, and the offline engine reports those forms |
| 3 | The language of a `response.procedure.searches[]` entry with `system: sentinel_one` | **PowerQuery** (an S1QL 2.0 initial filter and a pipeline), the language of `opentide query --platform sentinel_one`. opentide has no offline PowerQuery engine in 1.5.0, so a hunt stays unchecked offline and is never reported as checked |
| 4 | Fix the example and the fixture | Done: `event.type = 'Process Creation' AND tgt.process.name contains 'cmd.exe'`, and the correlation example's sub-queries in 2.0 as well ([§1](#1-affected-specs)) |

## Research

Done on 2026-12-19 against the two repositories below, read at the commits named. No SentinelOne tenant was available; every behaviour is SentinelOne's own measurement, as the repositories record it.

### Sources

| Label | Source | Pinned at | Licence | Used for |
|-------|--------|-----------|---------|----------|
| `[ai-siem]` | [Sentinel-One/ai-siem](https://github.com/Sentinel-One/ai-siem/tree/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/powerquery), `plugins/s1-secops-skills/skills/powerquery/`: `references/syntax-and-operators.md`, `detection-rules.md`, `fields-and-schema.md`, `functions-reference.md`, `pitfalls.md`; `scripts/pq_lint.py` (1.2.3); `tests/live/pq_live_cases.json` (130 cases); and `skills/mgmt-console-api/references/detection-rules.md` | `f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a` (2026-12-18) | AGPL-3.0 | The grammar and operators, the fields and values, the functions, and the rule-body rules. `pq_lint.py` is SentinelOne's own offline linter: each of its 76 rules is a behaviour measured on a tenant and names its regression case. It is the **reference checker and the oracle**. Facts only (names, operators, values, verdicts) enter opentide and these specs; no AGPL text or code is copied or shipped, and the oracle fetches `pq_lint.py` at the pinned commit at run time |
| `[dac]` | [Sentinel-One/detection-as-code](https://github.com/Sentinel-One/detection-as-code/tree/f5b1adeae44be4a78df58b80a00641ca8b963ed1) `detections/**/*.yaml.example` | `f5b1adeae44be4a78df58b80a00641ca8b963ed1` (2026-11-19) | MIT | 11 public example rules holding 12 STAR rule bodies (5 `s1ql`, 7 `subQuery`), vendored unmodified, with the licence, as the external conformance corpus |

### What the sources settle

| Finding | Evidence |
|---------|----------|
| A rule body is one filter expression, with no pipes. Single-event, correlation sub-query, and First Seen bodies are "boolean S1QL, no pipes"; an `events` rule with a pipe answers 400 `Don't understand [\|]` | `[ai-siem]` detection-rules.md (the five ways), mgmt detection-rules.md; `pq_lint.py` `E_EVENTS_PIPE` |
| Its operators are the PowerQuery initial filter's: `=`, `in`, `in:anycase`, `contains`, `matches`, `starts_with`, `ends_with`, and `AND`/`OR`/`NOT` | detection-rules.md "Single-event"; syntax-and-operators.md §2 |
| `queryLang` is `"2.0"` for `correlation`, `scheduled`, and `uebafirstseen`, and optional for `events`, where an omitted value is stored as `1.0` and a 2.0 operator then matches nothing. A 1.0 operator in a 2.0 body is accepted and matches nothing | mgmt detection-rules.md "Operational notes"; syntax-and-operators.md §2 note; `E_QUERYLANG_1_OPERATOR` |
| opentide's own compiled body already carries `queryLang: "2.0"` on every rule | [fixtures/drift/sentinel_one/compiled.json](../fixtures/drift/sentinel_one/compiled.json) |
| Shortcut fields (`#hash`, `#cmdline`) are valid in a hunt and refused in a rule body: the rule is auto-disabled with `Don't understand [#]` | `E_SHORTCUT_FIELD`; pitfalls.md |
| A PowerQuery hunt is a different, larger language: the initial filter, then `\| command` stages, with its own limits | commands-reference.md, detection-rules.md "scheduled" |
| The public rule bodies of detection-as-code are all 2.0 field-and-operator syntax (`event.type = "Process Creation" AND src.process.name = "powershell.exe"`) | `[dac]` |

### Language, dialect, or profile

opentide's ADR 0015 applies three tests in order; the first that answers "language" decides.

| Test | S1QL 2.0 |
|------|----------|
| **Tree.** The same text needs a differently shaped tree, or one side has a construct the shared grammar has no node for | **Yes.** The implicit AND by juxtaposition, `contains`, `matches`, and `in` with `:matchcase` and `:anycase` modifiers, list operands, `any()` and `all()` field sets, the `$"regex"` shorthand, triple-quoted strings, and the `[*]` accessor have no node in any of opentide's other trees. KQL is the nearest and shares none of them |
| **Reference.** The vendor documents it as a language of its own, with a reference that does not defer to a shared one | **Yes.** SentinelOne publishes a reference for PowerQuery and for rule bodies, and a linter for it |
| **Editor.** A file needs its own suffix, editor language id, or TextMate keywords | **Yes.** `.s1ql`, with its own keyword table (`starts_with`, `ends_with`, `matches`, `:matchcase`) |

So S1QL 2.0 is a language, not a dialect of KQL, SPL, or Lucene and not a profile of a language that SentinelOne shares with another product.

## Detailed design

The normative text is [s1ql-1.0](../specs/languages/s1ql-1.0.md) and [sentinel-one-1.0](../specs/platforms/sentinel-one-1.0.md). This section restates the decisions with their reasons; where it differs, the spec wins.

### 1. Affected specs

| Path | Change |
|------|--------|
| `specs/languages/s1ql-1.0.md` | New, 1.0 |
| `specs/platforms/sentinel-one-1.0.md` | 1.4 → 1.5: the rule queries are S1QL 2.0; STAR rule creation is the authority and the `--live` PowerQuery run an approximation, with what it misses; a Query validation section; the two examples in 2.0 |
| `fixtures/platforms/sentinel-one.yaml`, `fixtures/deployment/invalid/rule-with-rule-id.yaml`, `rule-with-rule-id-tenant.yaml`, `fixtures/drift/sentinel_one/reverse/query_single_event.json`, `sub_query.json` | The query text in S1QL 2.0 |
| `specs/validation.md` | 1.33 → 1.34: `sentinel_one` is checked offline (S1QL, `.s1ql`); a `system: sentinel_one` hunt is PowerQuery and is not |
| `specs/objects/rule-1.0.md`, `rule-1.1.md` | The language of a `searches[]` entry with `system: sentinel_one`; History rows, schema ids unchanged |
| `specs/platforms/index.md` | 1.24 → 1.25: the S1QL language column and its note |
| `SPECS.md`, `llms.txt`, `site/meta.json`, `CHANGELOG.md`, `rfcs/README.md` | The new rows and entries |

### 2. The decisions

| Decision | Reason |
|----------|--------|
| 2.0 only, no `query_lang` field | opentide deploys 2.0 always. A field would let an author choose 1.0, and a 1.0 body in a 2.0 deploy never matches; an omitted `queryLang` stored as 1.0 would turn the other way. Nothing is gained by a way to write a rule that cannot fire |
| 1.0 operators are errors, 1.0 field names are not diagnosed | The operators are the measured trap (`E_QUERYLANG_1_OPERATOR`). The field names are data: third-party sources carry fields of their own, and a catalogue cannot know a tenant's |
| STAR rule creation is the authority | It is what accepts or refuses a rule, and it is the only check that sees every rule type's own limits. The PowerQuery run takes forms a rule refuses |
| One profile, `rule` | A rule body has no second use inside this language. The second use (a hunt) is PowerQuery, a larger language, and belongs to a profile that parses the pipeline |
| `s1ql_unknown_function` is catalogue-based | The catalogue is the documented function set. An unknown call in a rule body is an error SentinelOne answers with 400 `Unknown function`; `pq_lint.py` lists only the commonly mistaken names, so a difference on an external body is reviewed, not assumed |
| Severity follows `pq_lint.py` | Each rule is a measured behaviour, and a differential needs one severity per rule |
| An unknown field, an unknown `event.type` value, and an unknown shortcut are not diagnosed beyond the table | A diagnostic that depends on a catalogue goes stale; the engine reports only forms SentinelOne has shown it refuses |

### 3. The limit of an offline check

The offline engine reports what SentinelOne's measurements show is refused or never matches. It does not say a query matches, and it cannot say that a body written with S1QL 1.0 field names (`EventType = "Process Creation" AND TgtProcName Contains "cmd.exe"`) is wrong: that is valid 2.0 syntax over fields no catalogue lists, and a tenant's own sources may define such fields. The spec's example moves to 2.0 so that nobody copies the old one; the check does not catch it.

### 4. Query validation

| Check | What it is | What it misses |
|-------|-----------|----------------|
| Offline, `opentide validate` and `validate query` | The S1QL engine, rule profile, with no tenant | Whether the rule matches; whether the console accepts it |
| `--live`, `opentide validate query --platform sentinel_one --live` | The PowerQuery run at `POST /web/api/v2.1/dv/events/pq`: the body as an initial filter | What STAR refuses and PowerQuery takes (shortcut fields, pipes); the correlation limits (8,192 characters per sub-query, 1 to 10 sub-queries, `matchesRequired`); rule-type limits. Its zero rows mean nothing |
| STAR rule creation | `POST /web/api/v2.1/cloud-detection/rules` | Nothing the console enforces. It is the authority, and deploy is where it runs |

## Drawbacks

- A second SentinelOne language for opentide to maintain, and a PowerQuery engine still to come. A hunt stays unchecked in the meantime.
- The oracle is a vendor linter under AGPL-3.0, fetched at run time and never shipped; a change in `pq_lint.py` reaches the oracle only when its pin moves.
- No tenant has run the rule profile: every condition is SentinelOne's published measurement.

## Alternatives

| Alternative | Why rejected |
|-------------|--------------|
| **S1QL 1.0 as a second language or profile.** Allow Deep Visibility rule bodies, choosing by a field | opentide always deploys `queryLang: "2.0"`, so a 1.0 body would never match; SentinelOne's reference documents no 1.0 grammar, so an engine for it would be written from guesswork; and the 1.0 operators are exactly what the 2.0 profile must refuse |
| **A `query_lang` field on the block** (`"1.0"` or `"2.0"`), as the issue offered | The same reason, plus a second path through deploy, drift (`queryLang` is a member the read-back compares), and validation, to support a version that cannot work with the deployer's body. The issue asked for the field only "if 1.0 is also allowed"; it is not |
| **PowerQuery for rule queries.** Check a rule body as a PowerQuery initial filter | PowerQuery takes forms a STAR rule refuses (`#hash`, a pipe), so a rule body would pass a check and be auto-disabled or refused by the console; the rule has no stages, and none of the pipeline's checks apply |
| **Checking a hunt's initial filter only.** Offline-check a `system: sentinel_one` hunt up to its first pipe | A partial check reads as a pass. A hunt is PowerQuery, where a shortcut field is valid and the filter's own rules differ; splitting at the first pipe also needs a lexer that knows strings, comments, `\|\|`, and membership subqueries. "Never a fake pass": the hunt is not checked until it has an engine |

## Follow-up

PowerQuery as the `search` profile of this language: the initial filter and the pipeline, the commands and their positions (`union`, `join`, `transpose`, `compare`), `let`, `group`, `lookup`, and the opt-in limits of a scheduled rule. It would check a `system: sentinel_one` hunt, a scheduled rule's body, and `opentide query --platform sentinel_one`. It is an issue in opentidehq/opentide, opened with the implementation of #1562; this RFC does not decide its contents, and the diagnostics `pq_lint.py` has for pipelines (`E_HEAD`, `E_SORT_DIRECTION`, `E_UNION_POSITION`, `E_LET_DUPLICATE`, …) are its starting list.

> **Done for hunts** (2026-12-23): the `search` profile is in [s1ql-1.0](../specs/languages/s1ql-1.0.md#profiles) 1.4, with the pipeline's grammar and 12 codes, for a `system: sentinel_one` hunt ([opentidehq/opentide#4106](https://github.com/opentidehq/opentide/issues/4106)). The limits of a scheduled rule stay out: opentide deploys no scheduled rule.

## Unresolved questions

| Question | Position taken |
|----------|----------------|
| Are the regex ceiling's 1,000 bytes counted before or after the string's escapes? | After: the pattern the regex engine sees. `s1ql_regex_too_long` is the only error without a `pq_lint.py` rule. To confirm on a tenant |
| May whitespace stand between a function's name and its `(`? | No: `name (` is a field followed by a group. `pq_lint.py`'s own `any (` regex allows it. To confirm on a tenant |
| How does a raw string `r'…'` hold its own quote? | Not documented. The lexer ends it at the next quote of its kind |
| Does `a.b-c.d` in a filter whose first part appears earlier in the query fail with `Identifier is ambiguous`, as it does in `let`, `group`, and `columns`? | pitfalls.md says so in general and `pq_lint.py` checks only the stages; the spec reports the warning `s1ql_hyphen_field` and no error |
| The two SentinelOne notes disagree on the correlation window values (`10, 30, 60, 240, 480, 720` in one, with `1` and `5` in the other); not a language question, and the block takes `Nm` or `Nh` | Left to the platform spec's own follow-up |

## Test plan

- **Corpus gate:** `crates/testdata/corpus/s1ql/`, a valid file and an invalid one per code, each reporting its code and nothing else.
- **External conformance:** `crates/testdata/conformance/external/s1ql/`: the 12 detection-as-code bodies, MIT, with the licence beside them and a `SOURCES.md`, each with a `.broken.s1ql` twin.
- **Oracle:** `scripts/engine/oracles/s1ql/` runs `pq_lint.py` (fetched at the pinned commit) with `--type events` over both; each error on one side is an error on the other, or an `[[s1ql]]` entry of `crates/testdata/oracles/exceptions.toml` with a reason. A job in `.github/workflows/oracle.yml`.
- **No live tenant.** The differential is the proof.
- **This repository:** `scripts/test_language_s1ql.py` ties the spec's code table, its sections, its highlighting, and its listings together.

## References

- [opentidehq/specifications#67](https://github.com/opentidehq/specifications/issues/67), [opentidehq/opentide#1562](https://github.com/opentidehq/opentide/issues/1562), [opentidehq/opentide#1600](https://github.com/opentidehq/opentide/issues/1600), [opentidehq/language-server#163](https://github.com/opentidehq/language-server/issues/163)
- [Sentinel-One/ai-siem at f2bad1ab5a88](https://github.com/Sentinel-One/ai-siem/tree/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a) and [Sentinel-One/detection-as-code at f5b1adeae44b](https://github.com/Sentinel-One/detection-as-code/tree/f5b1adeae44be4a78df58b80a00641ca8b963ed1)
- [specs/languages/s1ql-1.0.md](../specs/languages/s1ql-1.0.md), [specs/platforms/sentinel-one-1.0.md](../specs/platforms/sentinel-one-1.0.md)
