# RFC 0036: Sigma language and its HarfangLab dialect

- **RFC:** 0036
- **Title:** Sigma language and its HarfangLab dialect
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-19
- **Issue:** answers the Sigma half of [opentidehq/specifications#68](https://github.com/opentidehq/specifications/issues/68); implementation request [opentidehq/opentide#1561](https://github.com/opentidehq/opentide/issues/1561)
- **Spec:** [specs/languages/sigma-1.0.md](../specs/languages/sigma-1.0.md) 1.0 (draft); amendments to [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) 1.10, [platforms](../specs/platforms/index.md) 1.25, and [validation](../specs/validation.md) 1.34
- **Related:** [RFC 0015](0015-yara-language.md) (the YARA half of #68, and the HarfangLab block's other language), [RFC 0022](0022-datadog-cloud-siem-platform.md) (a language with its own grammar and a conformance reference), [RFC 0014](0014-sysdig-falco-platform.md) (Falco, a YAML-hosted condition language)
- **Implementation:** opentidehq/opentide: the language `opentide-sigma` and its HarfangLab dialect, planned for opentide 1.5.0 ([#1561](https://github.com/opentidehq/opentide/issues/1561)). The schema-level checks of the HarfangLab block (`harfanglab_sigma_condition`, `harfanglab_sigma_modifier`, [#1703](https://github.com/opentidehq/opentide/issues/1703)) are retired in favour of the engine.

This RFC is not marked `- **Type:** platform`. It adds a language and answers questions about an existing block, and it changes no key, no request, and no deploy step of the HarfangLab block; [RFC 0015](0015-yara-language.md) and [RFC 0020](0020-yara-x-reference-language.md), which did the same for YARA, are not platform RFCs either.

## Summary

Add **Sigma** as a language spec, `specs/languages/sigma-1.0.md`: language id `sigma`, `.sigma` files, and every diagnostic code `sigma_*`. A Sigma file is one or more YAML documents, each a detection rule, a correlation rule, or a filter of the [Sigma specification 2.1.0](https://github.com/SigmaHQ/sigma-specification) (public domain). The spec defines the YAML subset, the condition grammar and its precedence, 17 diagnostics, highlighting, and the catalogues, with **pySigma as the conformance reference**: pySigma loads a rule exactly when the engine reports no error.

The language has two **dialects** that share one grammar and every error and differ in what they consult and how loudly they say it:

- `standard` (default): the SigmaHQ taxonomy. Log sources and fields are open; the taxonomy only hints.
- `harfanglab`: HarfangLab's closed catalogue of products, categories, fields, and modifiers. Departures are warnings.

[harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) 1.10 answers the four Sigma questions of #68 (Sigma 2.1.0; 21 modifiers, closed for warnings; 55 (product, category) pairs with their fields; a selection is one AND map), holds the catalogue, and says how the block is assembled into a document and where each diagnostic lands on it.

The change is additive: a new language, a new offline check for an existing block, and no change to any block's keys. Sigma was previously "not checked".

## Motivation

HarfangLab's `sigma` block takes free strings for `field`, `modifiers`, and `logsource`, and a `condition` that is "a Sigma condition expression". Nothing offline knows what is valid, and HarfangLab has no dry run, so a typo in a field name or a modifier is found when a rule never fires. Two stopgaps exist and neither is a language: opentide's schema-level checks of #1703 tokenise the condition and the modifier list in the block's model, and coretide once carried the catalogue as a JSON schema, brute-forced from HarfangLab's console pages.

Sigma itself has no checker in the editor either. SigmaHQ's rules, and every team that writes `.sigma` or `.yml` rules for another product, get no completion on modifiers and no error on a condition that names a search that is not there. The same engine that checks a HarfangLab block checks any Sigma rule if the language is a language and the product's vocabulary is a dialect.

## Research

Done on 2026-12-19 with pySigma 2.5.0, the Sigma specification 2.1.0 (2025-08-02), SigmaHQ/sigma at commit `5ba74f2` (`tests/logsource.json` version 20251205), and opentidehq/coretide at `dd66cb3`.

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

HarfangLab's Sigma engine is server-side and not public. The nearest source is [opentidehq/coretide](https://github.com/opentidehq/coretide)'s `Framework/Meta Schemas/Sub Schemas/MDR Systems Deployment/HarfangLab.yaml` (EUPL-1.2), a transcription of HarfangLab's in-console documentation, in which every (product, category) pair has its own field list with descriptions: 3 products (`windows`, `linux`, `macos`), 37, 12, and 6 categories (55 pairs), 740 (pair, field) entries (416 distinct names), and 21 modifiers. It says nothing about aggregation, `service`, correlation, or filters. Its selection model (`name`, `field`, `modifiers`, `value`) is the one [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) already has and assembles into a Sigma document.

The 21 modifiers are a subset of Sigma 2.1.0's 31. The ten outside it are `neq`, `i`, `m`, `s`, `minute`, `hour`, `day`, `week`, `month`, and `year`.

## Detailed design

The normative text is [sigma-1.0](../specs/languages/sigma-1.0.md) and [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md#sigma-language-and-dialect). This section restates the decisions and their reasons; where they differ, the spec wins.

### 1. Affected specs

| Path | Change |
|------|--------|
| `specs/languages/sigma-1.0.md` | New, 1.0, `status: draft` |
| `specs/platforms/harfanglab-1.0.md` | 1.9 to 1.10: the Sigma answers, the assembled document, the diagnostic mapping, the modifiers and the catalogue. Schema id unchanged |
| `specs/platforms/index.md` | 1.24 to 1.25: Sigma is checked offline for HarfangLab |
| `specs/validation.md` | 1.33 to 1.34: the Sigma codes join the language diagnostics |
| `fixtures/languages/sigma/` | New: 8 valid and 24 invalid conformance files |
| `scripts/test_language_sigma.py` | New: ties the spec, the fixtures, and the examples together, and runs pySigma on them when it is installed |

### 2. Decisions

| Decision | Reason |
|----------|--------|
| **Sigma is a language, HarfangLab a dialect** (the ADR 0015 call). | Sigma has its own reference (the specification, pySigma) and a condition grammar that no existing language has. HarfangLab runs the same grammar with its own catalogue and severities, as Graylog and Carbon Black run the Lucene grammar. There is no profile: a Tide block is assembled into a whole document, so every input is a file. |
| **Id `sigma`, suffix `.sigma` only.** `.yml` and `.yaml` are Tide's and are never mapped globally. | A `.yml` file is a Tide object far more often than a Sigma rule. The language server recognises a YAML document that is not a Tide object and reads as Sigma; `validate query --platform harfanglab` takes `.yml` and `.yaml`, because there the author has said what the file is. |
| **One tree.** A context-aware lexer and a recursive-descent parser build one lossless tree for the YAML and the condition, with Sigma's structure layered on by key path. | A `condition` is inside a YAML scalar, and a diagnostic on it needs a range in the file. A separate YAML crate and a separate condition parser would put the second one's offsets in the first one's strings. |
| **Errors are what pySigma refuses, or broken YAML.** | The oracle can hold it. Everything stricter is a warning or a hint, so a rule SigmaHQ publishes never fails opentide and a rule pySigma refuses never passes. |
| **The standard dialect is open.** Taxonomy advice is a hint, never a failure. | The taxonomy is the convention of one repository. A team's log sources and field names are its own, and an EDR's, a firewall's, and a cloud's differ. |
| **The HarfangLab dialect is closed, for warnings.** | The catalogue is a transcription of documentation, not a parser. It can lag the product, so a departure is evidence and not a verdict. |
| **A selection is one AND map; same-name entries merge; a repeated field with the same modifiers is `sigma_duplicate_key`.** | It is the model the block has, and the answer to #68 question 4. A merge that quietly kept the last entry would lose a test. |
| **`sigma_aggregation` is an error under `standard` and a warning under `harfanglab`.** | pySigma refuses the syntax, and Sigma removed it. HarfangLab's support is not published, so it is not an error without evidence. |
| **Condition keywords are lower case; `N of` is not accepted.** Departures from the design notes, which had case-insensitive keywords and `N of`. | pySigma 2.5.0 refuses both, and neither is in 2.1.0 or in any of the 3,807 SigmaHQ rules. The oracle decides. |
| **The HarfangLab tables hold names, not descriptions.** | The descriptions are HarfangLab's transcribed text under EUPL-1.2; this repository is CC-BY-4.0. The names are facts and enough to check a rule; descriptions serve hover and live in opentide's catalogue with the licence notice. |
| **The Tide block is checked as the document deploy assembles.** Each diagnostic maps back to a block field. The schema-level #1703 checks are retired. | One Sigma implementation. Two checkers would disagree on the same condition. |

### 3. Diagnostics

17 codes, in [sigma-1.0](../specs/languages/sigma-1.0.md#diagnostics): 10 errors (four of them with a warning form), `sigma_aggregation` (an error under `standard`, a warning under `harfanglab`), 2 warnings, 2 codes that are hints under `standard` and warnings under `harfanglab`, and 2 hints. The severities, triggers, and examples are in the spec, and each has a conformance file under `fixtures/languages/sigma/invalid/`.

### 4. Fixtures and proof

- `fixtures/languages/sigma/valid/` and `invalid/`: every code has a file, per dialect where severity differs. A warning form of an "error; warning for" code has a `.warning.sigma` file.
- pySigma 2.5.0 loads each valid file, refuses each error-severity invalid file, and loads each warning- and hint-severity one, except `sigma_duplicate_key` and `sigma_aggregation.harfanglab`, the documented exceptions. `scripts/test_language_sigma.py` runs that check when pySigma is installed.
- In opentide: the corpus gate, a vendored unmodified SigmaHQ subset with `.broken` twins, the oracle job on every SigmaHQ rule at a pinned commit, a fuzz target, and throughput budgets, as [add-language](https://github.com/opentidehq/opentide/blob/development/.agents/skills/add-language/SKILL.md) lists.

### 5. Upgrade path

A HarfangLab Sigma block that validated before may now report warnings (a field or category the catalogue lacks, a modifier outside the 21) and errors that the schema-level checks did not find (an unknown identifier in `condition`, an invalid `cidr` value). The schema-level codes `harfanglab_sigma_condition` and `harfanglab_sigma_modifier` are retired: that is a breaking output change in opentide, and its changelog says so.

## Drawbacks

- The HarfangLab catalogue is a transcription of vendor documentation that nobody can diff against a parser. A field HarfangLab adds is a spurious warning until the catalogue follows.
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
| **Errors for HarfangLab departures.** | The catalogue is not a parser; see the dialect decision. |

## Unresolved questions

1. **HarfangLab's server-side Sigma parser is not public.** The modifier list and the absence of aggregation support come from coretide's transcription of the in-console documentation, so every departure is a warning. A tenant probe (a rule with `neq`, with an aggregation, with a field outside its category) would settle each; none has been run. Position: warnings until a probe says otherwise.
2. **Does HarfangLab read `service`, `definition`, or a `taxonomy`?** The catalogue has none. Position: not checked.
3. **Case of field names.** The catalogue lists `Imphash`, `md5`, and `sha1` in different cases, and the engine matches exactly. Whether HarfangLab matches case-insensitively is unknown. Position: exact, with the nearest name suggested.
4. **Collection actions** (`action: global`, `reset`, `repeat`) are Sigma 1 and are processed by pySigma 2.5.0, though 2.1.0 does not define them and no SigmaHQ rule uses them. Position: an `action` key is an unknown attribute (a hint); a collection that relies on it can differ from pySigma and goes in the oracle's exceptions.
5. **Extended correlation conditions** (a boolean expression in `condition` of a `temporal` rule) are pySigma's and not in 2.1.0. Position: not accepted; a string there is `sigma_attribute_type`.
6. **Taxonomy updates.** `logsource.json` changes with SigmaHQ's commits. Position: the catalogue is generated from a pinned commit, and a taxonomy change is a hint change, never a spec change.

## References

- [opentidehq/specifications#68](https://github.com/opentidehq/specifications/issues/68): the Sigma and YARA dialect questions for HarfangLab
- [opentidehq/opentide#1561](https://github.com/opentidehq/opentide/issues/1561) and [#1703](https://github.com/opentidehq/opentide/issues/1703)
- [Sigma specification 2.1.0](https://github.com/SigmaHQ/sigma-specification) (public domain): rules, correlation rules, filters, the modifiers, taxonomy, and tags appendices, and the JSON schemas
- [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) `tests/logsource.json` (Detection Rule License 1.1) and its rules, at `5ba74f2`
- [pySigma](https://github.com/SigmaHQ/pySigma) 2.5.0 (LGPL-2.1), the conformance reference; never shipped
- [opentidehq/coretide](https://github.com/opentidehq/coretide), `HarfangLab.yaml` (EUPL-1.2): HarfangLab's products, categories, fields, and modifiers
