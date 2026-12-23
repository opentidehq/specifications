# RFC 0036: Sigma language and its HarfangLab dialect

- **RFC:** 0036
- **Title:** Sigma language and its HarfangLab dialect
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-19
- **Accepted:** 2026-12-23, with the normative text in [sigma-1.0](../specs/languages/sigma-1.0.md) 1.6 and [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md#sigma-language-and-dialect) 1.26, after the draft was read against opentide's implementation and what a HarfangLab 6.3.25 tenant showed ([revisions](#revisions-before-acceptance)). Where this RFC and a spec differ, the spec wins.
- **Issue:** answers the Sigma half of [opentidehq/specifications#68](https://github.com/opentidehq/specifications/issues/68); implementation request [opentidehq/opentide#1561](https://github.com/opentidehq/opentide/issues/1561)
- **Spec:** [specs/languages/sigma-1.0.md](../specs/languages/sigma-1.0.md) 1.0 to 1.6; amendments to [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) 1.10 and 1.26, [platforms](../specs/platforms/index.md) 1.26, and [validation](../specs/validation.md) 1.35
- **Related:** [RFC 0015](0015-yara-language.md) (the YARA half of #68, and the HarfangLab block's other language), [RFC 0022](0022-datadog-cloud-siem-platform.md) (a language with its own grammar and a conformance reference), [RFC 0043](0043-harfanglab-rule-block-corrections.md) (draft: OR groups and `service` in the HarfangLab block, and sigma-1.0 1.4, which stay its decisions), [RFC 0014](0014-sysdig-falco-platform.md) (Falco, a YAML-hosted condition language)
- **Implementation:** opentidehq/opentide: the crate `opentide-sigma` with both dialects, on `development` and unreleased as of 2026-12-23 ([#1561](https://github.com/opentidehq/opentide/issues/1561), closed). The schema-level checks of the HarfangLab block (`harfanglab_sigma_condition`, `harfanglab_sigma_modifier`, [#1703](https://github.com/opentidehq/opentide/issues/1703)) are retired in favour of the engine. Left to do there: the errors [question 7](#unresolved-questions) names.

This RFC is not marked `- **Type:** platform`. It adds a language and answers questions about an existing block, and it changes no key, no request, and no deploy step of the HarfangLab block; [RFC 0015](0015-yara-language.md) and [RFC 0020](0020-yara-x-reference-language.md), which did the same for YARA, are not platform RFCs either.

## Summary

Add **Sigma** as a language spec, `specs/languages/sigma-1.0.md`: language id `sigma`, `.sigma` files, and every diagnostic code `sigma_*`. A Sigma file is one or more YAML documents, each a detection rule, a correlation rule, or a filter of the [Sigma specification 2.1.0](https://github.com/SigmaHQ/sigma-specification) (public domain). The spec defines the YAML subset, the condition grammar and its precedence, 18 diagnostics, highlighting, and the catalogues, with **pySigma as the conformance reference**: pySigma loads a rule exactly when the engine reports no error, but for the listed [exceptions](../specs/languages/sigma-1.0.md#the-pysigma-oracle).

The language has two **dialects** that share one grammar and every error of the Sigma specification, and differ in what they consult and how loudly they say it:

- `standard` (default): the SigmaHQ taxonomy. Log sources and fields are open; the taxonomy only hints.
- `harfanglab`: HarfangLab's closed catalogue of products, categories, fields, and modifiers. Departures are warnings, except what its tenant is known to refuse, which is an error.

[harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) answers the four Sigma questions of #68 (Sigma 2.1.0; 22 modifiers, a closed list; 64 (product, category) pairs with their fields; a selection is one AND map, or a list of them), holds the catalogue, and says how the block is assembled into a document and where each diagnostic lands on it.

The change is additive: a new language, a new offline check for an existing block, and no change to any block's keys. Sigma was previously "not checked".

## Motivation

HarfangLab's `sigma` block takes free strings for `field`, `modifiers`, and `logsource`, and a `condition` that is "a Sigma condition expression". Nothing offline knows what is valid, and HarfangLab has no dry run, so a typo in a field name or a modifier is found when a rule never fires. Two stopgaps exist and neither is a language: opentide's schema-level checks of #1703 tokenise the condition and the modifier list in the block's model, and coretide once carried the catalogue as a JSON schema, brute-forced from HarfangLab's console pages.

Sigma itself has no checker in the editor either. SigmaHQ's rules, and every team that writes `.sigma` or `.yml` rules for another product, get no completion on modifiers and no error on a condition that names a search that is not there. The same engine that checks a HarfangLab block checks any Sigma rule if the language is a language and the product's vocabulary is a dialect.

## Research

Done on 2026-12-19, and the pySigma comparison again on 2026-12-23, with pySigma 2.5.0, the Sigma specification 2.1.0 (2025-08-02), SigmaHQ/sigma at commit `5ba74f2` (`tests/logsource.json` version 20251205), and opentidehq/coretide at `dd66cb3`.

### What Sigma 2.1.0 defines

Three documents (rules, correlations, filters) with JSON schemas; a modifiers appendix of 31 modifiers; a taxonomy appendix of log sources and fields; a condition language with `and`, `or`, `not`, `1 of`, `all of`, `them`, patterns, and parentheses, and the precedence "or, and, not, x of, ( )". Sigma 1's aggregation and `near` were removed in 2.0 for correlation rules.

### pySigma against the specification

pySigma, the reference implementation, is stricter and looser than the text in places. These are the ones the diagnostics rest on, each checked by running pySigma 2.5.0:

| Fact | Consequence |
|------|-------------|
| Condition keywords (`and`, `or`, `not`, `of`, `1`, `all`, `any`) are case-sensitive; `a AND b` fails with "Expected end of text". | An upper-case keyword is `sigma_parse_error`. |
| A selector takes `1`, `any`, or `all`; `2 of x*` fails. | `N of` for N other than 1 is `sigma_parse_error`; `any of` is `1 of`. |
| An identifier is `[A-Za-z0-9_-]+`; a pattern adds `*`; an `_`-prefixed identifier is matched only by a pattern that starts with `_`. | The condition grammar and `sigma_pattern_matches_none`. |
| An unknown identifier, a pattern matching nothing, an unknown modifier, a flag without `re`, `exists` with a string, a numeric modifier with a quoted number, `re` or `cidr` after another modifier, an invalid RE2 regular expression, and an invalid CIDR each fail to load. | Errors. |
| A duplicate key loads (PyYAML keeps the last); `all` on one value loads; a bare `utf16` loads; a `YYYY/M/D` date loads; a `description` over 65,535 characters loads; a correlation without `group-by` loads; a `taxonomy` other than `sigma` loads. | `sigma_duplicate_key` is an error by YAML (an oracle exception); the others are warnings or no finding. |
| `re` is RE2: back-references and look-around fail; `\d`, `\w`, `(?:`, and lazy quantifiers load. | `sigma_invalid_regex`. |
| A correlation condition with two comparison keys fails ("exactly one condition item"), though the text of 2.1.0 allows a range with two. | pySigma wins: an error. |
| The pipe syntax fails: "deprecated and replaced by Sigma correlations". | `sigma_aggregation` is an error under `standard`. |
| `timespan` is `[0-9]+[smhdwMy]`, above zero; `value_median` is a correlation type; `ignorecase`, `multiline`, and `dotall` are modifiers. | Accepted, beyond the specification's list. |

pySigma 2.5.0 loads **all 3,807 rules** under SigmaHQ's `rules*` directories at `5ba74f2`. In that corpus, no rule uses aggregation, `N of`, `any of`, an upper-case keyword, a correlation, or a filter; none has `all` on one value or a bare `utf16*`; 207 field keys use `re`, and of their 222 values 125 use `\d`, `\w`, `\s`, or `\b`, 29 use `(?:`, 16 use an inline flag group, and 9 a lazy quantifier. Two top-level keys outside the specification occur (`regression_tests_path`, `simulation`). The regular-expression warning is therefore limited to the last two, the constructs with a dedicated modifier or a defined meaning in the appendix, and never fires on `\d` or `(?:`.

### HarfangLab

HarfangLab's Sigma engine is server-side and not public. On 19 December the nearest source was [opentidehq/coretide](https://github.com/opentidehq/coretide)'s `Framework/Meta Schemas/Sub Schemas/MDR Systems Deployment/HarfangLab.yaml` (EUPL-1.2), a transcription of HarfangLab's in-console documentation, in which every (product, category) pair has its own field list with descriptions: 3 products (`windows`, `linux`, `macos`), 37, 12, and 6 categories (55 pairs), 740 (pair, field) entries (416 distinct names), and 21 modifiers. It says nothing about aggregation, `service`, correlation, or filters. Its selection model (`name`, `field`, `modifiers`, `value`) is the one [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) already has and assembles into a Sigma document.

The 21 modifiers are a subset of Sigma 2.1.0's 31. The ten outside it are `neq`, `i`, `m`, `s`, `minute`, `hour`, `day`, `week`, `month`, and `year`.

### Revisions before acceptance

On 21 and 22 December opentide's dialect was compared with HarfangLab's 6.3.25 documentation, the 2,521 Sigma rules HarfangLab ships, and live deploys to a 6.3.25 tenant ([opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227)). Several draft decisions rested on not knowing what the tenant does, and changed:

| The draft said | Accepted | Evidence |
|----------------|----------|----------|
| Every departure from HarfangLab's list is a warning | `sigma_modifier_unsupported` and a `count()` aggregation are errors; other aggregations, log sources, and fields stay warnings (sigma-1.0 1.3) | [opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196), [opentidehq/opentide#4203](https://github.com/opentidehq/opentide/issues/4203) |
| 21 modifiers | 22: HarfangLab's own `version`; a misuse is a warning (1.3, 1.5) | 60 shipped rules use it ([opentidehq/opentide#4201](https://github.com/opentidehq/opentide/issues/4201)); [opentidehq/opentide#4303](https://github.com/opentidehq/opentide/issues/4303) |
| 55 pairs, 740 field entries | 64 pairs, 745 entries, 5 field families by prefix | [opentidehq/opentide#4198](https://github.com/opentidehq/opentide/issues/4198) |
| `re` is RE2 under both dialects, and an inline flag group is a warning | Rust `regex` syntax under `harfanglab`, and no inline-flag warning there (1.1) | [opentidehq/opentide#4202](https://github.com/opentidehq/opentide/issues/4202), [opentidehq/opentide#4203](https://github.com/opentidehq/opentide/issues/4203) |
| Condition keywords are lower case | Also the exact `AND` and `OR` between two operands, under `harfanglab` only (1.1) | [opentidehq/opentide#4206](https://github.com/opentidehq/opentide/issues/4206) |
| 17 codes | 18: `sigma_comparison_decimal`, `harfanglab` only (1.1) | [opentidehq/opentide#4220](https://github.com/opentidehq/opentide/issues/4220) |
| A selection is one AND map; a log source needs a `category` | A list of AND maps too, and a `service` with or without a `category` (1.4) | [RFC 0043](0043-harfanglab-rule-block-corrections.md), which owns both |
| An error means pySigma refuses the rule, or the YAML is broken | Two more meanings, outside Sigma 2.1.0 and refused by HarfangLab's tenant, with the exceptions that follow listed (1.6) | pySigma 2.5.0 beside the engine, 2026-12-23: no difference on SigmaHQ's 3,807 rules, and the exceptions found by constructed rules |

## Detailed design

The normative text is [sigma-1.0](../specs/languages/sigma-1.0.md) and [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md#sigma-language-and-dialect). This section restates the decisions and their reasons; where they differ, the spec wins.

### 1. Affected specs

| Path | Change |
|------|--------|
| `specs/languages/sigma-1.0.md` | New, 1.0; normative at 1.6 |
| `specs/platforms/harfanglab-1.0.md` | 1.9 to 1.10: the Sigma answers, the assembled document, the diagnostic mapping, the modifiers and the catalogue. 1.26 at acceptance: the sources and the reasons for each severity. Schema id unchanged |
| `specs/platforms/index.md` | 1.25 to 1.26: Sigma is checked offline for HarfangLab |
| `specs/validation.md` | 1.34 to 1.35: the Sigma codes join the language diagnostics |
| `fixtures/languages/sigma/` | New: 11 valid and 27 invalid conformance files at acceptance |
| `scripts/test_language_sigma.py` | New: ties the spec, the fixtures, and the examples together, and runs pySigma on them when it is installed |

### 2. Decisions

| Decision | Reason |
|----------|--------|
| **Sigma is a language, HarfangLab a dialect** (the ADR 0015 call). | Sigma has its own reference (the specification, pySigma) and a condition grammar that no existing language has. HarfangLab runs the same grammar with its own catalogue and severities, as Graylog and Carbon Black run the Lucene grammar. There is no profile: a Tide block is assembled into a whole document, so every input is a file. |
| **Id `sigma`, suffix `.sigma` only.** `.yml` and `.yaml` are Tide's and are never mapped globally. | A `.yml` file is a Tide object far more often than a Sigma rule. The language server recognises a YAML document that is not a Tide object and reads as Sigma; `validate query --platform harfanglab` takes `.yml` and `.yaml`, because there the author has said what the file is. |
| **One tree.** A context-aware lexer and a recursive-descent parser build one lossless tree for the YAML and the condition, with Sigma's structure layered on by key path. | A `condition` is inside a YAML scalar, and a diagnostic on it needs a range in the file. A separate YAML crate and a separate condition parser would put the second one's offsets in the first one's strings. |
| **Errors are what pySigma refuses, broken YAML, or a rule outside what Sigma 2.1.0 defines;** under `harfanglab`, also what the tenant refuses. | The oracle can hold it. pySigma converts some values the specification's own schemas refuse (`level: Low`, a number in `references`); another Sigma tool may refuse them, so they are errors, each a listed exception. Everything stricter is a warning or a hint, so a rule SigmaHQ publishes never fails opentide and, under `standard`, a rule pySigma refuses never passes. |
| **The standard dialect is open.** Taxonomy advice is a hint, never a failure. | The taxonomy is the convention of one repository. A team's log sources and field names are its own, and an EDR's, a firewall's, and a cloud's differ. |
| **The HarfangLab dialect is closed: errors for modifiers and `count()`, warnings for log sources and fields.** | The modifier list is complete and the tenant refuses what is outside it. The tenant refuses an unknown field or category too, but the catalogue of those is known to be incomplete ([opentidehq/opentide#4197](https://github.com/opentidehq/opentide/issues/4197), [opentidehq/opentide#4199](https://github.com/opentidehq/opentide/issues/4199)), so there a departure is evidence and not a verdict. The two codes become errors, by a revision of the spec, once the catalogue holds what HarfangLab documents. |
| **Same-name entries of a selection merge into one AND map; a repeated field with the same modifiers is `sigma_duplicate_key`.** | It is the model the block has, and the answer to #68 question 4, which [RFC 0043](0043-harfanglab-rule-block-corrections.md) widens with OR groups. A merge that quietly kept the last entry would lose a test. |
| **`sigma_aggregation` is an error under `standard`; under `harfanglab`, an error for `count()` and a warning for the others.** | pySigma refuses the syntax, and Sigma removed it. HarfangLab's tenant refuses `count()`. What it does with the others was not recorded, so they are not an error without evidence. |
| **Condition keywords are lower case; `N of` is not accepted.** Departures from the design notes, which had case-insensitive keywords and `N of`. | pySigma 2.5.0 refuses both, and neither is in 2.1.0 or in any of the 3,807 SigmaHQ rules. The oracle decides. HarfangLab's tenant takes `AND` and `OR`, so its dialect does. |
| **The HarfangLab tables hold names, not descriptions.** | The descriptions are HarfangLab's transcribed text under EUPL-1.2; this repository is CC-BY-4.0. The names are facts and enough to check a rule; descriptions serve hover and live in opentide's catalogue with the licence notice. |
| **The Tide block is checked as the document deploy assembles.** Each diagnostic maps back to a block field. The schema-level #1703 checks are retired. | One Sigma implementation. Two checkers would disagree on the same condition. |

### 3. Diagnostics

18 codes, in [sigma-1.0](../specs/languages/sigma-1.0.md#diagnostics): 11 errors that both dialects report (five of them with a warning form, `sigma_aggregation`'s under `harfanglab` only), 2 errors that only `harfanglab` reports (`sigma_modifier_unsupported`, `sigma_comparison_decimal`), 1 warning (`sigma_unused_identifier`), 2 codes that are hints under `standard` and warnings under `harfanglab`, and 2 hints. The severities, triggers, and examples are in the spec, and each has a conformance file under `fixtures/languages/sigma/invalid/`.

### 4. Fixtures and proof

- `fixtures/languages/sigma/valid/` and `invalid/`: every code has a file, per dialect where severity differs. A warning form of an "error; warning for" code has a `.warning.sigma` file.
- pySigma 2.5.0 loads each valid file, refuses each error-severity invalid file, and loads each warning- and hint-severity one, except where the [exceptions](../specs/languages/sigma-1.0.md#the-pysigma-oracle) say otherwise. `scripts/test_language_sigma.py` runs that check when pySigma is installed.
- In opentide: the corpus gate, a vendored unmodified SigmaHQ subset with `.broken` twins, the oracle job on every SigmaHQ rule at a pinned commit, a fuzz target, and throughput budgets, as [add-language](https://github.com/opentidehq/opentide/blob/development/.agents/skills/add-language/SKILL.md) lists.

### 5. Upgrade path

A HarfangLab Sigma block that validated before may now report warnings (a field or category the catalogue lacks, a modifier outside the 21) and errors that the schema-level checks did not find (an unknown identifier in `condition`, an invalid `cidr` value). The schema-level codes `harfanglab_sigma_condition` and `harfanglab_sigma_modifier` are retired: that is a breaking output change in opentide, and its changelog says so.

## Drawbacks

- The HarfangLab catalogue is a transcription of vendor documentation that nobody can diff against a parser, and today it is incomplete. A field HarfangLab adds, or documents and we lack, is a spurious warning until the catalogue follows; and a field the tenant refuses is only a warning until then.
- A second YAML reader. The engine's subset must agree with PyYAML on what Sigma rules use; the oracle on 3,807 rules and the fixtures hold it, and the exceptions list is the cost.
- An error for Sigma 1 aggregation under `standard` fails a rule that older tools still accept.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| **A condition-only language with block context**, as Falco is checked: the condition is the language and the rule's keys are the host's. | A Sigma rule has no host: a `.sigma` file is the whole document, and the diagnostics that matter (an identifier the detection lacks, a modifier on a field key) cross the condition and the YAML. |
| **A Lucene-like dialect.** | Sigma conditions combine named searches, not terms. There is no field, no value, and no wildcard in the condition grammar. |
| **Keeping the #1703 schema tokenizer** (`harfanglab_sigma_condition`, `harfanglab_sigma_modifier`). | It is a second condition parser, it knows nothing of identifiers, and it covers only the HarfangLab block. Every improvement would exist twice. |
| **Mapping `.yml` and `.yaml` to Sigma.** | They are Tide's suffixes; a global mapping would read every Tide object as a broken Sigma rule. |
| **A catalogue with free fields for HarfangLab** (the "stay free" option of #68 question 3). | The vendor documents a closed list per category. Warnings give the benefit of a closed list and do not fail a rule HarfangLab accepts. |
| **Errors for every HarfangLab departure.** | Right for modifiers, and taken there. For fields and log sources the catalogue is incomplete; see the dialect decision. |

## Unresolved questions

Each has a position, which the spec states. None blocks acceptance: an answer from a tenant or from HarfangLab's documentation changes the severity of one finding under one dialect, never the grammar, a code, or the `standard` dialect.

1. **What HarfangLab's compiler refuses.** Closed for `re|i`, `count()`, decimals in a comparison, `\Q…\E`, and octal escapes: a 6.3.25 tenant refuses them, and they are errors. The other nine modifiers outside its list are errors because the list is closed; no refusal was recorded for each, so a tenant that takes one is a known risk. The other aggregations (`max`, `near`) are unverified and stay warnings.
2. **Does HarfangLab read `service`, `definition`, or a `taxonomy`?** `service`: yes, eight Windows event log services, of which four are recorded, with spellings that are opentide's and unverified ([RFC 0043](0043-harfanglab-rule-block-corrections.md), question 1). `definition` and `taxonomy`: the block has no key for either, so no deploy sends one; in a file they are read as Sigma defines them.
3. **Case of field names.** Position: exact, with the nearest name suggested. HarfangLab documents `Imphash`, `md5`, and `sha1` in those cases; whether its tenant takes another case is unverified, and a wrong guess costs a warning.
4. **Collection actions** (`action: global`, `reset`, `repeat`). Closed: not part of the language. Sigma 2.1.0 does not define them and no SigmaHQ rule uses them. `action` is `sigma_unknown_attribute`, each document is checked as a rule of its own, and the difference from pySigma is a listed exception.
5. **Extended correlation conditions** (a boolean expression in `condition` of a `temporal` rule). Closed: not accepted, since 2.1.0's schema takes a map only. A string there is `sigma_attribute_type`, a listed exception. A Sigma release that defines the form is a revision of the spec.
6. **Taxonomy updates.** Closed: the catalogue is generated from a pinned commit of SigmaHQ, and a taxonomy change is a hint change, never a spec change.
7. **Where the engine is looser than pySigma.** Found at acceptance and settled in the spec's favour: pySigma refuses, and so the spec makes errors of, a `cidr` network with host bits set (`10.0.0.1/8`), `.inf` and `.nan` as a field value, a `logsource` with no `category`, `product`, or `service`, a `related` entry with no `type`, and a filter `condition` that is a list. opentide's `development` reports none of them on 2026-12-23; its fix is an opentide issue. No SigmaHQ rule has one.

## References

- [opentidehq/specifications#68](https://github.com/opentidehq/specifications/issues/68): the Sigma and YARA dialect questions for HarfangLab
- [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227): HarfangLab 6.3.25, its documentation, shipped rules, and tenant answers
- [opentidehq/opentide#1561](https://github.com/opentidehq/opentide/issues/1561) and [#1703](https://github.com/opentidehq/opentide/issues/1703)
- [Sigma specification 2.1.0](https://github.com/SigmaHQ/sigma-specification) (public domain): rules, correlation rules, filters, the modifiers, taxonomy, and tags appendices, and the JSON schemas
- [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) `tests/logsource.json` (Detection Rule License 1.1) and its rules, at `5ba74f2`
- [pySigma](https://github.com/SigmaHQ/pySigma) 2.5.0 (LGPL-2.1), the conformance reference; never shipped
- [opentidehq/coretide](https://github.com/opentidehq/coretide), `HarfangLab.yaml` (EUPL-1.2): HarfangLab's products, categories, fields, and modifiers
