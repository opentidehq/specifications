---
spec: language-sigma
version: "1.15"
schema_id: null
status: normative
supersedes: null
---

# Sigma language

## Summary

Sigma is the open, vendor-neutral format for detection rules over log data: a YAML document with a log source, a set of named searches, and a condition that combines them. It is the language of a HarfangLab `sigma` block ([harfanglab-1.0](../platforms/harfanglab-1.0.md)), of the rules SigmaHQ publishes, and of `.sigma` files. The opentide language id is **`sigma`**, a Sigma file ends in **`.sigma`**, and every diagnostic code starts with `sigma_`.

A Sigma file is one or more YAML documents. Each document is a **detection rule**, a **correlation rule**, or a **filter**. opentide parses the whole file with its own YAML reader and its own condition grammar into one lossless tree, and checks it against the [Sigma specification 2.1.0](https://github.com/SigmaHQ/sigma-specification) (public domain), with pySigma as the conformance reference: a rule pySigma refuses is an error here, and a rule pySigma loads is not, but for the [exceptions](#the-pysigma-oracle) this spec lists.

Sigma has no vendor behind it. What differs between products is the vocabulary: which log sources exist, which fields each one has, and which modifiers the product's engine runs. This spec therefore defines the language once and the vocabulary as a **dialect**:

- **`standard`**, the default: the SigmaHQ taxonomy. Log sources and fields are open. The taxonomy advises (a hint) and never fails a rule.
- **`harfanglab`**: HarfangLab's closed catalogue of products, categories per product, fields per category, and modifiers ([harfanglab-1.0](../platforms/harfanglab-1.0.md#sigma-language-and-dialect)). What HarfangLab's tenant was recorded refusing (a modifier outside its list, a `count()` aggregation, a log source or a field it does not know) is an error; any other departure from its catalogue is a warning.

The two dialects share one grammar, one tree, and every error of the Sigma specification. They differ in the catalogue they consult, in the severity of the findings that consult it, and in the errors `harfanglab` adds for what HarfangLab's tenant refuses (`sigma_comparison_decimal`, `sigma_modifier_unsupported`, a `count()` aggregation, and an unknown log source or field). The design and its evidence are in [RFC 0036](../../rfcs/0036-sigma-language.md).

## Requirements

- A file MUST be checked under exactly one [dialect](#dialects). A host that names none MUST use `standard`. A HarfangLab `sigma` block MUST be checked under `harfanglab`.
- A file MUST be read as a YAML stream of documents. Each document MUST be classified as a [correlation rule](#correlation-rules) when its top level has a `correlation` key, else as a [filter](#filters) when it has a `filter` key, else as a [detection rule](#detection-rules).
- A document that does not parse MUST get exactly one diagnostic, its first syntax error (`sigma_parse_error`), and no other check MUST run on that document: advice on a tree that error recovery rebuilt is noise. The documents after the next `---` marker are still checked.
- Static validation MUST report every [error](#diagnostics) as a failure ([validation](../validation.md#language-diagnostics)). A warning or a hint MUST NOT fail validation.
- What pySigma refuses MUST be an error under `standard`. An error MUST mean one of four things: pySigma refuses the rule; the YAML is broken (`sigma_parse_error`, `sigma_duplicate_key`); the rule is outside what Sigma 2.1.0 defines, though pySigma reads it; or, under `harfanglab`, HarfangLab's tenant refuses it. An error on a rule pySigma loads MUST be one of the [exceptions](#the-pysigma-oracle). A warning MUST mean the dialect's closed catalogue says no, or the form loads and does not do what it seems to. A hint MUST be advice from a taxonomy or a convention.
- Under `standard`, an implementation MUST NOT fail a rule, and MUST NOT warn, because a field, a product, a category, or a service is outside the taxonomy: the taxonomy is a convention of SigmaHQ's repository, and a team's log sources are its own.
- A file is analysed alone. An implementation MUST NOT resolve `related`, `correlation.rules`, or `filter.rules` against other files, and MUST NOT apply a filter to a rule or expand a correlation: a reference is a name, and what it names is another file's.
- An alias, an anchor, or a tag is parsed. A check MUST NOT look through an alias: a value that is an alias has no known type and is never reported for its type.
- A `sigma` rule MUST NOT be reported as matching events, and an implementation MUST NOT convert it to a backend query. Matching is the product's.
- Deploy MUST send a rule as assembled. The engine never rewrites one.
- The engine MUST agree with the [pySigma oracle](#the-pysigma-oracle): on every rule, pySigma loads it exactly when the engine reports no error, except where the oracle's exceptions say otherwise, with a reason.

## Definition

### Files and document kinds

| Where | How Sigma is recognised |
|-------|-------------------------|
| A file ending `.sigma` | Always Sigma, under the dialect the host names, else `standard`. |
| A file ending `.yml` or `.yaml` | Never Sigma by its suffix: those suffixes are Tide's. `opentide validate query --platform harfanglab` is the exception: it accepts `.yml` and `.yaml` as Sigma, under `harfanglab`. |
| The language server, a YAML document | Analysed as Sigma under `standard` when it does not read as a Tide object (a Tide object has a top-level `metadata` with a `schema`, [metadata](../metadata.md)) and its top level has `detection` and `logsource`, or `correlation`, or `filter`. An editor language id of `sigma` selects Sigma for any file. |
| A Tide `configurations.harfanglab.sigma` block | Assembled into one Sigma document, the one deploy sends ([harfanglab-1.0](../platforms/harfanglab-1.0.md#sigma-language-and-dialect)), and analysed under `harfanglab`. |

Any command that takes a query file reads a `.sigma` file as Sigma. `.yml` and `.yaml` MUST NOT be mapped to Sigma globally.

### Dialects

| Dialect | Used for | Catalogue | Findings |
|---------|----------|-----------|----------|
| `standard` | `.sigma` files, a Sigma YAML document in an editor | The SigmaHQ taxonomy: log sources, and the fields of the log sources whose fields it lists ([Catalogues](#catalogues)) | Hints only: `sigma_unknown_logsource`, `sigma_unknown_field`. Sigma 1 aggregation is an error. |
| `harfanglab` | A HarfangLab `sigma` block, `validate query --platform harfanglab` | HarfangLab's products, categories, fields, and 16 modifiers: 15 of the specification's that its tenant accepts and its own `version` ([harfanglab-1.0](../platforms/harfanglab-1.0.md#modifiers)) | Errors: `sigma_modifier_unsupported` and a `count()` aggregation (`sigma_aggregation`), which the tenant refuses, and `sigma_unknown_logsource` and `sigma_unknown_field` where the tenant was recorded refusing the name ([harfanglab-1.0](../platforms/harfanglab-1.0.md#unknown-log-sources-and-fields)). Warnings: the same two codes elsewhere, the other aggregations. A `product` is required, with a `category`, a `service`, or both. A `service` outside the platform's [services](../platforms/harfanglab-1.0.md#services) list is an error, since the tenant refuses it (two the tenant's API lists are a warning); a `service` with no `category` has the platform's `eventlog` family, and another field is an error; a field under `event_data.` or `user_data.` is a field under a `service` or `eventlog`, and an error elsewhere. HarfangLab's engine also differs in four places: a `re` value is Rust `regex` syntax, an inline flag group (`(?i)`) draws no warning, an upper-case `AND` or `OR` between two operands is a keyword, and a decimal with a comparison modifier is the error `sigma_comparison_decimal` (not with `version`, which compares version numbers). |

An implementation SHOULD offer a dialect for a platform by the platform's id (`harfanglab`). Adding a dialect adds a catalogue and a severity column to the [diagnostics](#diagnostics); it never adds grammar. The one exception is the upper-case `AND` and `OR` that HarfangLab's engine accepts: the grammar reads them in operator position under every dialect, and the `standard` dialect reports them (see [Condition grammar](#condition-grammar)).

### Lexical structure and the YAML subset

The file is UTF-8. A byte-order mark at the start is ignored. Line feed and carriage return plus line feed end a line. The parser reads the YAML that Sigma rules use, and no other:

| Element | Rule |
|---------|------|
| Documents | Separated by `---`. A document may end with `...`. An empty document (a trailing `---`) is ignored. |
| Comments | `#` to the end of the line, where it starts a word or the line. |
| Block mappings and sequences | By indentation, spaces only. A tab in indentation is `sigma_parse_error`. |
| Flow mappings and sequences | `{ }` and `[ ]`, nested. A condition is never a flow collection. |
| Scalars | Plain, single-quoted (`''` is a quote), and double-quoted (the escapes `\\`, `\"`, `\n`, `\t`, `\xNN`, `\uNNNN`). A plain scalar ends at a comment or a line end, and may continue on more-indented lines. |
| Block scalars | `\|` (literal) and `>` (folded), with chomping (`-`, `+`) and indentation indicators. |
| Anchors, aliases, tags | `&name`, `*name`, `!tag`, `!!tag`. Parsed and kept in the tree; see [Requirements](#requirements). |
| Keys | A scalar. An explicit key (`? key`) and a non-scalar key are `sigma_parse_error`. |

A value's text is the one YAML loads, and the checks of a value read that text: a quoted scalar's with its escapes read, a plain or quoted scalar's over several lines folded, and a block scalar's without its indentation, folded where its header says so, and with the last line breaks its header keeps. So `cidr: |-` with `10.0.0.0/8` under it is the network. `cidr: |` keeps the line break after the network, so it is `sigma_invalid_cidr`, and pySigma refuses it too; only where the file ends right after the network is there none to keep.

A plain scalar's type is the one PyYAML's `safe_load` gives it, which is what pySigma reads: null (`null`, `~`, empty), boolean (`true` and `false` in the three YAML spellings, and the YAML 1.1 words `yes`, `no`, `on`, `off`), integer, float, timestamp (`2024-01-31`), else string. A quoted scalar is a string, unless a tag types it: a standard tag gives a scalar its type, quoted or not (`!!int '5'` is a number, `!!str 5` a string). The type decides what [modifiers](#value-modifiers) accept: `'5'` is a string and `5` a number.

A key that repeats in one mapping, once quotes are removed, is `sigma_duplicate_key`. YAML 1.2 forbids it; PyYAML silently keeps the last, so a detection would lose a test without a word.

YAML nests at most `NESTING_CEILING` levels, and so do condition parentheses; one more is `sigma_parse_error`. An implementation MUST be linear in the size of its input on any input, and MUST NOT overflow its stack on deep input.

### Detection rules

A document is a detection rule when it has neither `correlation` nor `filter`. Its top-level keys:

| Key | Type | Required | Check |
|-----|------|----------|-------|
| `title` | string, at most 256 characters | yes | `sigma_missing_attribute`; `sigma_attribute_type` |
| `id` | string, a UUID | no | `sigma_attribute_type` |
| `related` | list of maps with `id` (a UUID) and `type` (`derived`, `obsolete`, `merged`, `renamed`, `similar`) | no | `sigma_attribute_type` |
| `name` | non-empty string | no | `sigma_attribute_type` |
| `taxonomy` | non-empty string, default `sigma` | no | `sigma_attribute_type` |
| `status` | `stable`, `test`, `experimental`, `deprecated`, `unsupported` | no | `sigma_attribute_type` |
| `description` | string, at most 65,535 characters | no | `sigma_attribute_type` |
| `license`, `author` | string | no | `sigma_attribute_type` |
| `references`, `fields`, `falsepositives`, `scope` | list of strings | no | `sigma_attribute_type` |
| `date`, `modified` | date, `YYYY-MM-DD` | no | `sigma_attribute_type` |
| `logsource` | map: `category`, `product`, `service`, `definition`, each a string; at least one of the first three | yes | `sigma_missing_attribute`; `sigma_attribute_type` |
| `detection` | map: search identifiers and `condition` | yes | `sigma_missing_attribute` |
| `level` | `informational`, `low`, `medium`, `high`, `critical` | no | `sigma_attribute_type` |
| `tags` | list of strings, each `namespace.name` | no | `sigma_attribute_type` |

A top-level key that is not in the table is a custom attribute, which the specification allows: `sigma_unknown_attribute` (a hint). A `taxonomy` other than `sigma` is read as written; the engine checks field names and log sources only under the taxonomy `sigma`, and a rule whose `taxonomy` names another gets no `sigma_unknown_logsource` or `sigma_unknown_field`.

`detection` MUST have a `condition`, and at least one search identifier. Its `logsource` keys are checked by the dialect ([Diagnostics](#diagnostics)); the standard dialect reads only lower-case values with `_`, `.`, and `-` and never reports the spelling.

### Search identifiers and field keys

Every key of `detection` but `condition` is a **search identifier**; so is every key of a filter's `filter` map but `rules` and `condition`. The identifier's value is:

| Value | Meaning |
|-------|---------|
| A map | An AND of its entries. Each key is a **field key**, `Field` or `Field\|mod\|mod`, and each value is a scalar or a list of scalars (an OR of them, or an AND with the `all` modifier). A scalar may be `null`, which matches an absent or empty field. |
| A list of maps | An OR of the maps. |
| A list of scalars | A **keyword list**: an OR of strings searched in the whole event. A scalar value alone is a one-item keyword list. |
| Anything else | A field value that is a map or holds a list, or an empty map or list as the identifier's value: pySigma refuses it, and it is the error `sigma_attribute_type`. So is a value Sigma has no type for: an unquoted date, with or without a time, a number past the largest float, `!!binary` data. A date in a HarfangLab `sigma` block is a string: the assembled rule holds it in quotes. |

A field key is cut at its pipes into one **field name** and zero or more **modifiers**. The key `'|all'` has no field name and is a keyword list with the modifier `all`. A field name is matched exactly, case included. Inside a string value, `*` matches any run of characters and `?` exactly one; a backslash escapes `*`, `?`, and a backslash, and any other backslash is a backslash. `%name%` is a placeholder only with the `expand` modifier.

### Value modifiers

A modifier is a word after a pipe in a field key. Modifiers apply in order. The catalogue of modifiers is [Sigma's appendix 2.1.0](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md), and pySigma's long names for the regular-expression flags:

| Modifier | Class | Takes |
|----------|-------|-------|
| `all` | generic | Two or more values. On one value it is `sigma_modifier_combination` (a warning). |
| `startswith`, `endswith`, `contains` | generic | A string. |
| `exists` | generic | A boolean. |
| `cased` | generic | A string. |
| `neq` | generic, numeric | Any value. |
| `windash` | string | A string. |
| `re` | regular expression | A quoted string. The first modifier. |
| `i`, `m`, `s` | regular-expression flag | After `re`. `ignorecase`, `multiline`, and `dotall` are pySigma's long names for them, accepted. |
| `base64`, `base64offset` | encoding | A string without wildcards. |
| `utf16le`, `utf16be`, `utf16`, `wide` | encoding | A string. `wide` is `utf16le`. Followed by `base64` or `base64offset` in practice. |
| `lt`, `lte`, `gt`, `gte` | numeric | A number (an unquoted number). Under `harfanglab`, beside HarfangLab's own `version` ([harfanglab-1.0](../platforms/harfanglab-1.0.md#modifiers)): a version: a string of digits separated by dots, quoted (`'3.2.1'`, `'3.10'`; an unquoted `3.2.1` is a string too). Any other value is `sigma_modifier_combination`, a warning whose hint is to quote the version: a number, since YAML reads `3.10` as the float `3.1` and a deploy sends `3.1`; a boolean; a null; a date; or another string (`latest`, `3.2.1-rc1`). |
| `minute`, `hour`, `day`, `week`, `month`, `year` | time | A number: the part of a date to compare. |
| `cidr` | IP | A string, an IPv4 or IPv6 network. The first modifier. |
| `expand` | specific | A string with `%name%` placeholders. |
| `fieldref` | specific | A string: the name of another field. |

A word that is none of these is `sigma_unknown_modifier`. A combination pySigma refuses is `sigma_modifier_combination` (an error); one that loads and never does what it seems is the same code as a warning. A regular expression that cannot compile is `sigma_invalid_regex`: under `standard` against RE2 syntax (pySigma compiles with google-re2), under `harfanglab` against the Rust `regex` crate's syntax, which HarfangLab's engine compiles with. Under `harfanglab`, `(?x)`, `(?i-u)`, `\u2800` and `a{1,1001}` are taken and `\Q…\E` and the octal `\101` are refused. A decimal with `lt`, `lte`, `gt`, or `gte` is `sigma_comparison_decimal` under `harfanglab`, whose engine refuses it; an integer is not reported. A decimal is a YAML float as PyYAML's `safe_load` reads it (see [the scalar types](#lexical-structure-and-the-yaml-subset)): `1.5`, `-1.5`, `+1.5`, `2.`, `.5`, `1.5e+3`, `1_0.5`, `1:30.5`, `.inf`, `-.inf`, `.nan`. PyYAML's YAML 1.1 rules read an exponent without a sign (`1e3`, `1.0e3`) and a signed leading dot (`-.5`) as strings, so with a comparison modifier those are `sigma_modifier_combination`, not this code. A `cidr` value that is not a network is `sigma_invalid_cidr`: a network is an address and a prefix length with no host bits set (`10.0.0.0/8`, never `10.0.0.1/8`), or one address. `.inf`, `-.inf`, and `.nan` are not values Sigma compares: as a field value each is `sigma_attribute_type` (`sigma_comparison_decimal` under `harfanglab` with a comparison modifier).

### Condition grammar

A `condition` is a string, or a list of strings (each is a query; the queries are an OR). The grammar is read inside the scalar, which may be plain, quoted, or a block scalar:

```ebnf
condition   = or_expr , [ aggregation ] ;
or_expr     = and_expr , { "or" , and_expr } ;
and_expr    = not_expr , { "and" , not_expr } ;
not_expr    = "not" , not_expr | operand ;
operand     = selector | identifier | "(" , or_expr , ")" ;
selector    = quantifier , "of" , pattern ;
quantifier  = "1" | "any" | "all" ;
pattern     = "them" | id_pattern ;
identifier  = id_char , { id_char } ;
id_pattern  = ( id_char | "*" ) , { id_char | "*" } ;
id_char     = letter | digit | "_" | "-" ;       (* letter and digit are ASCII *)
aggregation = "|" , ( "near" , or_expr | function , [ "(" , [ word ] , ")" ] , [ "by" , word ] , [ comparison , word ] ) ;
function    = "count" | "min" | "max" | "avg" | "sum" ;
comparison  = "<" | "<=" | ">" | ">=" | "=" ;
word        = ? a run of characters other than a blank, and other than ( ) | < > = , ! ' " and a backslash ? ;
```

Binding, from least to most: `or`, `and`, `not`, a selector (`1 of`, `any of`, `all of`), a parenthesised expression. `a or b and not c` is `a or (b and (not c))`. The keywords `and`, `or`, `not`, and `of` are lower case and match whole words: `notepad` is an identifier. `and`, `or`, and `not` are reserved: a search identifier with one of these names cannot be named in a condition, and a condition that has the word where an operand stands is `sigma_parse_error`. A pattern reaches such an identifier (`1 of not*`). The exact words `AND` and `OR` are keywords only between two operands (operator position), where an identifier could never stand; anywhere else they are identifiers. HarfangLab's engine accepts them there. pySigma does not, so under `standard` an upper-case `AND` or `OR` in operator position is `sigma_parse_error`. This version defines only the exact words `AND` and `OR`. `any of` reads as `1 of`. A number other than `1` before `of` is `sigma_parse_error`: neither Sigma 2.1.0 nor pySigma has `2 of`.

`them` is every search identifier that does not start with `_`. A pattern with `*` matches the identifiers it spans; an identifier that starts with `_` is matched only by a pattern that starts with `_`. A pattern that matches nothing is `sigma_pattern_matches_none`. An identifier the detection lacks is `sigma_unknown_identifier`.

An aggregation (`selection | count() > 5`, `selection | near other`) is Sigma 1 syntax, removed in 2.0 and replaced by [correlation rules](#correlation-rules). It is parsed into its own node, so the tree stays whole, and reported as `sigma_aggregation`; what its words name is not checked. After the pipe, what is not Sigma 1's form (`selection | foo`, `selection | count(a, b) > 5`) is `sigma_parse_error`.

### Correlation rules

A correlation rule has `title` (required), the shared attributes `id`, `name`, `taxonomy`, `status`, `description`, `author`, `references`, `date`, `modified`, `falsepositives`, and `level`, and a `correlation` map:

| Key | Type | Required |
|-----|------|----------|
| `correlation.type` | `event_count`, `value_count`, `temporal`, `temporal_ordered`, `value_sum`, `value_avg`, `value_percentile`; pySigma also reads `value_median` | yes |
| `correlation.rules` | a list of rule ids or names (a string is one) | yes |
| `correlation.timespan` | a number and a unit: `s`, `m`, `h`, `d`, `w`, `M`, `y`, the number above zero | yes |
| `correlation.group-by` | a list of field names | the specification requires it; pySigma loads without (`sigma_missing_attribute`, a warning) |
| `correlation.aliases` | a map of alias names to maps of rule names to field names | no |
| `correlation.condition` | a map: exactly one of `gt`, `gte`, `lt`, `lte`, `eq`, `neq` with a number, and `field` (a string or a list) and `percentile` (an integer) where the type takes them | `event_count`, and every `value_*` type |
| `correlation.generate` or top-level `generate` | a boolean | no |

A `value_*` type also requires `correlation.condition.field`. The specification allows two comparison keys for a range (`gt: 100` and `lte: 200`); pySigma refuses a condition with more than one, and so does this language (`sigma_attribute_type`). A correlation condition is a map, never a string: the extended boolean form that pySigma reads for `temporal` types is not in 2.1.0, and a string there is `sigma_attribute_type`.

A correlation rule has no `logsource` and no `detection`. A reference in `rules` is a name resolved elsewhere ([Requirements](#requirements)).

### Filters

A filter has `title` and `logsource` (required), `id`, `description`, `date`, `modified`, `taxonomy`, and a `filter` map with `rules` (required: a rule id or name, a list of them, or `any`), a `condition` (a string, required), and the search identifiers (`selection` conventionally). Search identifiers and the condition follow the detection rule's grammar and checks. A filter has no `level` and no `status`.

### Catalogues

Catalogues serve hover, completion, and the dialect checks. They are data, not grammar: opentide generates them from the sources below, each a fact table with its licence, and a `NOTICE` ships beside them.

| Catalogue | Dialect | Source | Holds |
|-----------|---------|--------|-------|
| Attributes | both | The JSON schemas of the Sigma specification 2.1.0 (public domain) | Each attribute's key, type, required flag, enum values, and summary |
| Modifiers | both | Sigma's modifiers appendix 2.1.0 (public domain), and pySigma's modifier names (LGPL-2.1; names only, no code) | Each modifier's class, what it needs, its value type |
| Taxonomy | `standard` | The taxonomy appendix 2.1.0 (public domain) and SigmaHQ's `tests/logsource.json` (Detection Rule License 1.1) | Log sources: products, categories, services; the fields of each log source, with the `common` fields of its product |
| HarfangLab | `harfanglab` | What a HarfangLab 6.3.25 tenant's compiler accepts, recorded by dry-run compiles of 898 candidate names, over opentidehq/coretide's `HarfangLab.yaml` (EUPL-1.2), a transcription of HarfangLab's console documentation | The 3 products, 93 (product, category) pairs, 11,127 field entries across them, 16 field families with listed members, and 16 modifiers |

At the pinned sources (Sigma 2.1.0, `logsource.json` version 20251205), the taxonomy has 31 products, 40 categories, and 83 services, and lists fields for the log sources whose fields it knows. A log source whose list is empty is unchecked, and so is one whose list holds only its product's `common` fields. The HarfangLab catalogue's tables are in [harfanglab-1.0](../platforms/harfanglab-1.0.md#sigma-catalogue). The taxonomy makes no error; the HarfangLab catalogue does where its tenant is known to refuse the name ([diagnostics](#diagnostics)).

The standard dialect finds a field's valid names this way: the category's list when the rule's `category` is one the product has, else the service's list when the `service` is, else, when the rule names neither, the product's own list; plus the product's `common` fields. A rule with no product, or a product outside the taxonomy, uses the lists of the empty product. A field name is the text before the first pipe of a field key.

### Highlighting

Captures are from opentide's frozen HighlightSpec ([`highlights/spec.toml`](https://github.com/opentidehq/opentide/blob/development/highlights/spec.toml)). This language adds no capture. A capture comes from a token's kind and the node that holds it, and is the same under both dialects.

| Token | Example | Capture |
|-------|---------|---------|
| An attribute key and any other key outside `detection` | `title`, `logsource`, `product`, `timespan` | `property` |
| A field name | `Image`, `CommandLine` | `variable` |
| A search identifier, where it is defined and where a condition uses it | `selection`, `filter_main` | `constant` |
| A modifier | `endswith`, `base64offset` | `function` |
| The pipe of a field key or an aggregation | `\|` | `operator.pipe` |
| A condition keyword | `and`, `or`, `not`, `of`, `them`, `all`, `any`, `1` | `keyword` |
| A pattern's `*`, and a wildcard in a value | `*`, `?` | `operator` |
| A condition parenthesis, a flow bracket | `( )`, `[ ]`, `{ }` | `punctuation.bracket` |
| A YAML colon, dash, comma, and document marker | `:`, `-`, `,`, `---` | `punctuation.delimiter` |
| A string, plain or quoted | `'cmd.exe'` | `string` |
| A number | `4624` | `number` |
| A boolean | `true` | `boolean` |
| A null | `null`, `~` | `constant` |
| A date | `2026-12-19` | `string` |
| An anchor, an alias, a tag | `&a`, `*a`, `!!str` | `type` |
| A comment | `# note` | `comment` |
| A token in an error node | | `error` |

Tide YAML does not inject this language. A `.sigma` file, a YAML document the language server reads as Sigma, and a HarfangLab `sigma` block's assembled document carry it.

### Diagnostics

Codes are stable. The engine reports each with a range; the messages are not normative. Every code has a conformance file that triggers it, `fixtures/languages/sigma/invalid/<code>.<dialect>.sigma`, and reports nothing else. A code whose severity or trigger differs by dialect has a file for each dialect. The file's name names its code and its dialect, as the Datadog fixtures do.

A severity of the form "error; warning for X" means the code is an error, except for X, which it reports as a warning. A pair of severities (`error` / `warning`) is the standard dialect's and then the `harfanglab` dialect's.

| Code | Severity | Trigger | Example |
|------|----------|---------|---------|
| `sigma_parse_error` | error | A YAML syntax error (a tab in indentation, an unclosed quote or flow collection, bad indentation, a non-scalar key, nesting past the ceiling), or a condition syntax error (an empty condition, an unbalanced parenthesis, a dangling operator, two operands in a row, an upper-case `AND` or `OR` between two operands under `standard`, `N of` for a number other than 1). Once per document, the first. | `condition: selection and`; `condition: a AND b` |
| `sigma_duplicate_key` | error | A mapping repeats a key: a search identifier, a field key (the same field with the same modifiers twice), or an attribute. | `Image: a` twice in one selection |
| `sigma_missing_attribute` | error; warning for `correlation.group-by` | A required key is missing: `title`, `logsource`, `detection`, `detection.condition`, or no search identifier; a `logsource` with no `category`, `product`, or `service`; a correlation's `correlation`, `type`, `rules`, `timespan`, the `condition` its type needs, and the `condition.field` its `value_*` type needs; a filter's `logsource`, `filter`, `filter.rules`, `filter.condition`. A correlation without `group-by` is the warning. | a rule with no `logsource` |
| `sigma_attribute_type` | error; warning for a `YYYY/M/D` date and an over-long `description`, and under `harfanglab` for a tag with no namespace (HarfangLab's model takes free-form tags such as `ransomware`) | A value of the wrong type or outside its enum: `status`, `level`, `related[].type`, correlation `type`; `id` or a `related` id not a UUID in its dashed form; a `related` entry without its `id` or `type`; a `title` over 256 characters or not a string; a `description` over 65,535 characters (the warning); `date` or `modified` not `YYYY-MM-DD` (the slash form `YYYY/M/D` pySigma accepts is the warning); `logsource` not a map; a correlation `timespan` not a number above zero and a unit; a correlation `condition` that is not a map of exactly one comparison with a number, or has an unknown key; a field value that is a map or holds a list, a field value or a keyword that is `.inf`, `-.inf`, `.nan`, a number past the largest float in any base, an unquoted date, with or without a time (`2024-01-31`), or binary data (`!!binary`), unless another code reports it (a date beside `lt` or `exists` is `sigma_modifier_combination`); a null as a search identifier's whole value; anywhere in the document, what stops YAML's load: a value that is a date the calendar does not have (`2024-13-45`) or a radix without digits (`0b_`), a tag on a value or a key that PyYAML's `safe_load` has no constructor for (`!foo`), or one that does not fit (`!!int x`); a search identifier that is an empty map or list; a filter's `condition` that is not a string; an item of `references`, `fields`, `falsepositives`, or `scope` that is not a string; `tags` not a list of strings, or a tag with no namespace; a boolean `generate` that is not. | `level: severe` |
| `sigma_unknown_identifier` | error | A condition names a search identifier the detection (or the filter) does not define. | `condition: selection2` |
| `sigma_pattern_matches_none` | error | `1 of`, `any of`, or `all of` with a pattern, or `them`, that matches no search identifier (an identifier that starts with `_` counts only for a pattern that starts with `_`). | `1 of filter*` with no `filter` search |
| `sigma_unknown_modifier` | error | A modifier that is not in the [modifier table](#value-modifiers). | `Image\|bogus: a` |
| `sigma_modifier_combination` | error; warning for a bare encoding, `all` on one value, and under `harfanglab` a misused `version` other than `version` alone | Error: `re` or `cidr` after another modifier; a flag (`i`, `m`, `s`, or a long name) with no `re` before it; `exists` with a value that is not a boolean; `lt`, `lte`, `gt`, `gte`, or a time modifier with a value that is not a number (under `harfanglab`, a comparison beside `version` takes a version string instead), or two comparison modifiers; a modifier that takes a string (`contains`, `startswith`, `endswith`, `windash`, `cased`, `expand`, `base64`, `base64offset`, `utf16le`, `utf16be`, `utf16`, `wide`, `cidr`, `fieldref`, `re`) with a number, a boolean, or a null; `fieldref` or `re` with a date; a modifier that takes a string beside `exists`, a comparison without `version`, or a time modifier; `base64` or `base64offset` after a modifier that adds wildcards (`contains\|base64offset`) or with a wildcard in the value; under `harfanglab`, `version` as the key's only modifier, which a HarfangLab 6.3.25 tenant refuses ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196)). Warning: `utf16`, `utf16le`, `utf16be`, or `wide` with no `base64` or `base64offset` after it; `all` on a single value; under `harfanglab`, `version` with no `lt`, `lte`, `gt`, or `gte` beside another modifier, or beside a modifier other than `lt`, `lte`, `gt`, or `gte`, and a value beside `version` and a comparison that is not a string of digits separated by dots (`'3.2.1'`): a number (`3.10` reads as `3.1`), a boolean, a null, a date, or another string; the hint is to quote the version. These `version` checks are warnings until HarfangLab documents what its tenant refuses ([opentidehq/opentide#4303](https://github.com/opentidehq/opentide/issues/4303)); the tenant was recorded refusing `version` alone and accepting `gte\|version`, nothing more. | `Image\|i: a`; `EventID\|lt: '5'` |
| `sigma_invalid_regex` | error; warning for constructs outside the appendix | Error: a `re` value that RE2 syntax refuses (a back-reference, a look-around, an unclosed group); under `harfanglab`, one the Rust `regex` crate's syntax refuses (`\Q…\E`, an octal escape, a look-around, nesting past 250). Warning: an inline flag group under `standard` (`(?i)`, which the `i` sub-modifier replaces; HarfangLab's engine takes `(?i)` and refuses `re\|i`, so `harfanglab` does not report it) or a lazy quantifier (`.*?`), which the appendix does not list. The escapes `\d`, `\w`, `\s`, `\b`, and `(?:` are never reported: every backend takes them and most SigmaHQ regular expressions use them. | `Image\|re: '(unclosed'` |
| `sigma_invalid_cidr` | error | A `cidr` value that is not an IPv4 or IPv6 network with a prefix length, or one address: a bad address or length, host bits set (`10.0.0.1/8`), a netmask in place of the length (`10.0.0.0/255.0.0.0`), an IPv6 zone id (`fe80::1%eth0`). | `DestinationIp\|cidr: '10.0.0.300/8'` |
| `sigma_comparison_decimal` | error (`harfanglab` only) | A decimal (a YAML float as PyYAML's `safe_load` reads it, [value modifiers](#value-modifiers); `1e3` is a string) with `lt`, `lte`, `gt`, or `gte`: HarfangLab's engine refuses it. An integer is not reported, and the standard dialect has no such code. | `SourceProcessId\|gt: 1.5` under `harfanglab` |
| `sigma_aggregation` | error; warning under `harfanglab` for an aggregation other than `count()` | A `\|` after a condition: Sigma 1 aggregation (`count`, `min`, `max`, `avg`, `sum`, `by`) or `near`. Removed in 2.0; pySigma refuses it. Under `harfanglab`, `count()` is an error, since the tenant refuses it; HarfangLab's support of the others is not published, so they are the warning. `count` is the word after the pipe as YAML reads it (`\x63ount` in a double-quoted condition is `count`), followed by its parenthesis. | `selection \| count() > 5` |
| `sigma_modifier_unsupported` | error (`harfanglab` only) | A modifier the specification has and the dialect's list does not: HarfangLab's tenant refuses the rule. A tenant refusal was observed for `re\|i` ([opentidehq/opentide#4203](https://github.com/opentidehq/opentide/issues/4203)); the other nine are refused because HarfangLab's list is closed, not observed one by one, so a tenant that accepts one of them is a known risk. The standard dialect has no such list. | `Image\|neq: a` under `harfanglab` |
| `sigma_unknown_logsource` | hint / error; warning under `harfanglab` for a log source its tenant is not known to refuse | `harfanglab`: no `product`, neither a `category` nor a `service`, a `product` outside `windows`, `linux`, `macos`, a `category` the product does not have, or a `service` outside the platform's [services](../platforms/harfanglab-1.0.md#services) list; the platform spec says [which are warnings](../platforms/harfanglab-1.0.md#unknown-log-sources-and-fields). `standard`: a `product`, `category`, or `service` that no taxonomy row has, under the taxonomy `sigma`. | `product: plan9` |
| `sigma_unknown_field` | hint / error; warning under `harfanglab` for a field its tenant is not known to refuse | A field name outside the log source's fields, with the nearest name suggested. `harfanglab`: when the (product, category) pair is in the catalogue, an error for a field of another pair and for the seven names the tenant refuses on `eventlog`, and a warning for any other name ([which are errors](../platforms/harfanglab-1.0.md#unknown-log-sources-and-fields)); with a listed `service` and no `category`, the fields are those of `eventlog`, and another is an error. A field name that starts with `event_data.` or `user_data.` (a Windows event log member) is never reported under a `service` or `eventlog`, and is an error elsewhere. `standard`: only when the taxonomy lists fields for the log source. A keyword list has no field. | `Imagee: a` |
| `sigma_unused_identifier` | warning | A search identifier no condition reaches: it is not named, not matched by a pattern, not covered by `them`, and does not start with `_`. | a `filter` search no condition uses |
| `sigma_all_of_them` | hint | `all of them`, which Sigma discourages: it stops a downstream user from adding a filter. | `condition: all of them` |
| `sigma_unknown_attribute` | hint | A top-level key the specification does not define. Custom attributes are allowed. | `simulation:` |

A hint is reported as a note in `--json` output and never fails a run, `--strict` included. `opentide explain <code>` describes each code.

### The pySigma oracle

pySigma 2.x (LGPL-2.1, used as a test tool and never shipped) is the conformance reference. opentide's oracle job loads every SigmaHQ rule at a pinned commit with pySigma, runs the engine on the same file, and compares: pySigma raises an error exactly when the engine reports an error. pySigma 2.5.0 loads all 3,807 rules of SigmaHQ's `rules*` directories at commit `5ba74f2`, and the engine reports no error on any of them (run on 2026-12-23 against opentide's `development`).

The oracle's exceptions are the cases where the engine is deliberately stricter or looser than pySigma:

| Code | Why it differs |
|------|----------------|
| `sigma_duplicate_key` | pySigma reads YAML with PyYAML, which keeps the last of a repeated key. The engine reports it: a detection loses a test silently. |
| `sigma_parse_error` | The engine reads a YAML subset and refuses what PyYAML tolerates outside it: an explicit key (`? key`) or a non-scalar key, and nesting past the ceiling. A search identifier named `and`, `or`, or `not` that a condition names (`selection and not`): pySigma reads the word as the identifier where no operator fits, so the rule loads and a forgotten operand goes unseen. What HarfangLab's tenant does with one is **Unverified**. |
| `sigma_attribute_type` | Values the specification's JSON schemas refuse and pySigma converts or does not check: an item of `references`, `fields`, `falsepositives`, or `scope` that is not a string; a `level` or `status` not in lower case; an `id` without its dashes; a tag whose namespace or name is empty (`.x`, `a.`); a quoted number in a correlation's comparison; a `name` or a `taxonomy` of blanks alone; a string as the `condition` of a `temporal` correlation (pySigma's extended form); a search identifier whose value is null, or a list that holds a list (`[[a]]`) or maps beside anything else (`[{Image: a}, b]`); a YAML merge key in a search (`<<: {Image: a}`), which the engine reads as a field. |
| `sigma_invalid_cidr` | A netmask or a host mask in place of the prefix length (`10.0.0.0/255.0.0.0`): pySigma reads it through Python's `ipaddress`; CIDR notation has a length. An IPv6 zone id (`fe80::1%eth0`, `fe80::%eth0/64`): `ipaddress` reads one; a zone names an interface of one host, so it is no part of a network, and pySigma drops it when it expands one (`fe80::*`). |
| `sigma_missing_attribute` | A document with `action: global`, `reset`, or `repeat`: Sigma 1's collections, which pySigma still merges and 2.1.0 does not define. Each document is checked as a rule of its own, and `action` is `sigma_unknown_attribute`. |

What pySigma refuses and the engine does not report yet:

- A value behind an alias (`custom: &d 2024-01-31`, then `Image: *d`): no check looks through one.
- A key that is no string: a field (`2024-01-31:`), a search identifier (`5:`), or, untagged, any key YAML cannot load (`2024-13-45: x`).
- A plain `=` or `<<` as a value, and a merge key whose value is not a map (`<<: a`).
- Outside a search: `!!binary` data that is not base64, a decimal of more than 4,300 digits, a base 60 float too large to compute, and `!!omap` or `!!pairs` on a list of anything but one-key maps.
- `!!set`, as such, on the document, a `logsource`, a `correlation`, its `condition`, or an item of `related`.
- The tags of a document with a `%TAG` directive.
- A block scalar with no digit in its header whose first line of text is indented less than a blank line before it: PyYAML ends the scalar there and cannot read the document, and the engine reads on. (Where that line starts with `#`, PyYAML takes it for a comment and loads an empty value.)
- A quoted key over two lines in a flow mapping (`{"a`, then `b": c}`).

One more exception is not tied to a code: PyYAML takes the characters U+0085, U+2028, and U+2029 for line breaks, as YAML 1.1 does, and the engine reads them as text, as YAML 1.2 does, except after a backslash in a double-quoted scalar, where it follows PyYAML. So an unquoted `cidr: 10.0.0.0/8` with one of them after it is `sigma_invalid_cidr`, and pySigma loads it.

Under `harfanglab` the engine follows HarfangLab's tenant, and pySigma has no dialect:

| Code | Why it differs |
|------|----------------|
| `sigma_modifier_unsupported`, `sigma_comparison_decimal`, `sigma_unknown_logsource`, `sigma_unknown_field` | An error where the tenant refuses the rule; pySigma loads it. |
| `sigma_invalid_regex` | Both ways: a value is read as Rust `regex` syntax, and pySigma's RE2 takes some it refuses (`\Q…\E`) and refuses some it takes (`(?x)`). |
| `sigma_aggregation`, other than `count()` | A warning; pySigma refuses it. |
| `sigma_modifier_combination` for a misused `version`, and `version` itself | A warning, or nothing when it is used well; pySigma does not know the modifier. `version` alone is an error, which pySigma refuses too. |
| `sigma_parse_error` | An upper-case `AND` or `OR` between two operands is a keyword; pySigma refuses it. |
| `sigma_attribute_type` for a tag with no namespace | A warning; pySigma refuses it. |

Each file the job reads that falls under an exception is listed in opentide's `crates/testdata/oracles/exceptions.toml`, under `[[sigma]]`, with the reason. A difference nobody has listed fails the job.

## Relationships

- [harfanglab-1.0 platform](../platforms/harfanglab-1.0.md): a block's `sigma` is assembled into one document and checked under `harfanglab`; the dialect's catalogue and the code-to-field mapping are there
- [validation](../validation.md#language-diagnostics): how language errors, warnings, and hints are reported
- [yara-1.0](yara-1.0.md): the other language of a HarfangLab block (`sigma` or `yara`, never both)
- [RFC 0036](../../rfcs/0036-sigma-language.md): the decisions, the alternatives, the evidence, and the positions on what only a tenant can settle
- [specifications#68](https://github.com/opentidehq/specifications/issues/68): the Sigma questions that this answers for HarfangLab

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| Dialect of a `.sigma` file | `standard` | the host: `validate query --platform harfanglab` selects `harfanglab` |
| Dialect of a HarfangLab block | `harfanglab` | none |
| Dialect of a YAML document an editor reads as Sigma | `standard` | none |
| `taxonomy` | `sigma` | the rule's `taxonomy` key; any other turns the taxonomy checks off |
| A field or a log source outside the taxonomy | a hint | none |
| Condition keywords | lower case; `AND` and `OR` between two operands under `harfanglab` | none |
| Empty file | no finding | none |

## Examples

A detection rule (dialect `standard`):

```yaml
title: Whoami Execution
description: Detects a whoami.exe execution
references:
    - https://speakerdeck.com/heirhabarov/hunting-for-privilege-escalation-in-windows-environment
author: Florian Roth
date: 2019-10-23
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\whoami.exe'
    condition: selection
level: high
```

A rule with a selector, a filter search, and several modifiers (dialect `standard`):

```yaml
title: Encoded PowerShell From An Office Process
id: 6f3a1c9e-3b1d-4f5e-9b1c-2a1d6e6a7b10
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\winword.exe'
            - '\excel.exe'
    selection_cli:
        CommandLine|contains|all:
            - 'powershell'
            - '-enc'
        CommandLine|re|i: '[a-z0-9+/]{40,}'
    filter_main:
        User|startswith: 'adm_'
    condition: all of selection_* and not 1 of filter_*
level: high
```

A HarfangLab rule (dialect `harfanglab`), with only fields of its category:

```yaml
title: Suspicious Whoami Execution
id: 0a52f0b5-4a1c-4d38-9d0f-7a3c0a6a1d2e
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\whoami.exe'
        ParentImage|endswith: '\cmd.exe'
    condition: selection
level: medium
```

A correlation (dialect `standard`): many failed logins, then a success, from [the specification's example](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md):

```yaml
title: Correlation - Multiple Failed Logins Followed by Successful Login
id: b180ead8-d58f-40b2-ae54-c8940995b9b6
status: experimental
correlation:
    type: temporal_ordered
    rules:
        - multiple_failed_login
        - successful_login
    group-by:
        - User
    timespan: 10m
level: high
---
title: Multiple failed logons
name: multiple_failed_login
correlation:
    type: event_count
    rules:
        - failed_login
    group-by:
        - User
    timespan: 10m
    condition:
        gte: 10
---
title: Single failed login
name: failed_login
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID:
            - 529
            - 4625
    condition: selection
---
title: Successful login
name: successful_login
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID:
            - 528
            - 4624
    condition: selection
```

A filter (dialect `standard`):

```yaml
title: Filter Administrator account
description: The valid administrator account start with adm_
logsource:
    category: process_creation
    product: windows
filter:
    rules:
        - 6f3e2987-db24-4c78-a860-b4f4095a7095
        - df0841c0-9846-4e9f-ad8a-7df91571771b
    selection:
        User|startswith: 'adm_'
    condition: selection
```

| What | Diagnostic |
|------|------------|
| `condition: selection and not filter` with no `filter` search | `sigma_unknown_identifier` (error) |
| `condition: 1 of filter*` with no search starting `filter` | `sigma_pattern_matches_none` (error) |
| `condition: selection AND filter` | `sigma_parse_error` (error) under `standard`: the keywords are lower case. No finding under `harfanglab` (read as `selection and filter`) |
| `Image\|re: '(?i)cmd'` | `sigma_invalid_regex` (warning) under `standard`; nothing under `harfanglab` |
| `Image\|re: '\Q.*\E'` | nothing under `standard` (RE2 quotes it); `sigma_invalid_regex` (error) under `harfanglab` |
| `SourceProcessId\|gt: 1.5` under `harfanglab` | `sigma_comparison_decimal` (error); `gt: 2` is not reported |
| `DestinationIp\|cidr: '10.0.0.1/8'` | `sigma_invalid_cidr` (error): host bits set; write `10.0.0.0/8` |
| `logsource:` with only a `definition` | `sigma_missing_attribute` (error) |
| `Image\|bogus: a` | `sigma_unknown_modifier` (error) |
| `Image\|contains\|re: a` | `sigma_modifier_combination` (error): `re` is the first modifier |
| `CommandLine\|all: a` | `sigma_modifier_combination` (warning): one value |
| `Image\|neq: a` under `harfanglab` | `sigma_modifier_unsupported` (error) |
| `AgentVersion\|gte\|version: '3.10'` under `harfanglab` | nothing: `version` is HarfangLab's own modifier, and its value is a version string. `sigma_unknown_modifier` (error) under `standard` |
| `AgentVersion\|gte\|version: 3.10` under `harfanglab` | `sigma_modifier_combination` (warning): YAML reads the float `3.1`, which a deploy would send; quote the version. Not `sigma_comparison_decimal` |
| `AgentVersion\|gte\|version: latest` under `harfanglab` | `sigma_modifier_combination` (warning): not a version |
| `AgentVersion\|version: '3.2.1'` under `harfanglab` | `sigma_modifier_combination` (error): the tenant refuses `version` without a comparison |
| `CommandLine\|windash\|contains: ' -e '` under `harfanglab` | `sigma_modifier_unsupported` (error): a 6.3.25 tenant refuses `windash`, although HarfangLab's documentation lists it |
| `AgentVersion\|contains\|version: '3.2'` under `harfanglab` | `sigma_modifier_combination` (warning): `version` compares, and `contains` is not a comparison |
| `Imagee: a` under `harfanglab`, `windows`/`process_creation` | `sigma_unknown_field` (warning), suggesting `Image`: no log source has it, and it is not known to have been tried |
| `QueryName: a` under `harfanglab`, `windows`/`process_creation` | `sigma_unknown_field` (error): a field of `dns_query`, which the tenant refuses here |
| `product: windows`, `category: dns` under `harfanglab` | `sigma_unknown_logsource` (error): no `dns` category; `dns_query` is the name |
| `product: windows`, `service: security`, no `category`, under `harfanglab` | nothing; `event_data.TargetUserName: a` under it is not reported either |
| `product: windows`, `service: windefend` under `harfanglab` | `sigma_unknown_logsource` (error): the tenant refuses `windefend`; `defender` is in the platform's services list |
| `product: windows` alone under `harfanglab` | `sigma_unknown_logsource` (error): neither a `category` nor a `service` |
| `condition: selection \| count() > 5` | `sigma_aggregation` (error) under both dialects |
| `condition: selection \| max(Size) > 5` | `sigma_aggregation`: an error under `standard`, a warning under `harfanglab` |

Fixtures: [fixtures/languages/sigma/valid/](../../fixtures/languages/sigma/valid/) (each clean under the dialect its name gives, `<name>.<dialect>.sigma`, and loaded by pySigma, except `upper-case-keywords.harfanglab.sigma`: its upper-case `AND` and `OR` are the `harfanglab` dialect's, which pySigma refuses and `standard` reports as `sigma_parse_error`) and [invalid/](../../fixtures/languages/sigma/invalid/) (at least one per code and per dialect where severity differs, `<code>.<dialect>.sigma`, each reporting its code and nothing else). The fixtures of the error codes pySigma refuses were checked with pySigma 2.5.0, which refuses each; the exceptions above are the ones it loads. opentide's engine (`crates/opentide-sigma`) reports exactly these verdicts: its conformance test runs the fixtures it copies from here, and all of them were run on 2026-12-23.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-12-19 | Initial draft ([RFC 0036](../../rfcs/0036-sigma-language.md)): language id `sigma`, `.sigma` files, detection rules, correlation rules, and filters of Sigma specification 2.1.0, the condition grammar with its precedence, the `standard` and `harfanglab` dialects, 17 stable `sigma_*` diagnostics, highlighting on the existing HighlightSpec captures, and the attribute, modifier, taxonomy, and HarfangLab catalogues. pySigma 2.x is the conformance oracle. Answers the Sigma half of [specifications#68](https://github.com/opentidehq/specifications/issues/68). |
| 1.1 | 2026-12-21 | The `harfanglab` dialect follows HarfangLab 6.3.25's engine, as live tests against a tenant found ([opentide#4227](https://github.com/opentidehq/opentide/issues/4227)): a `re` value is read as Rust `regex` syntax, not RE2 ([opentide#4202](https://github.com/opentidehq/opentide/issues/4202)); the inline-flag warning is `standard`'s alone, since the tenant takes `(?i)` and refuses `re\|i` ([opentide#4203](https://github.com/opentidehq/opentide/issues/4203)); an upper-case `AND` or `OR` between two operands is a keyword, which `standard` reports as `sigma_parse_error` ([opentide#4206](https://github.com/opentidehq/opentide/issues/4206)); and a new code, `sigma_comparison_decimal` (18 codes), for a decimal with a comparison modifier ([opentide#4220](https://github.com/opentidehq/opentide/issues/4220)). |
| 1.2 | 2026-12-22 | Two valid fixtures of the `harfanglab` dialect, from the review of 1.1: `upper-case-keywords.harfanglab.sigma` (upper-case `AND` and `OR` between operands, clean under `harfanglab`; the one valid fixture pySigma does not load) and `comparison-integer.harfanglab.sigma` (an integer with `gt` and `lte`, never `sigma_comparison_decimal`). No code or rule changes. |
| 1.3 | 2026-12-22 | The `harfanglab` dialect refuses what HarfangLab's tenant refuses ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196)): `sigma_modifier_unsupported` is an error, not a warning, and `count()` after a condition is the error `sigma_aggregation` (the other aggregations stay warnings). A tenant refusal was observed for `re\|i` ([opentidehq/opentide#4203](https://github.com/opentidehq/opentide/issues/4203)); the other nine are refused because HarfangLab's list is closed, not observed one by one, so a tenant that accepts one of them is a known risk. HarfangLab's own modifier `version` joins the dialect's list, which is 22 ([opentidehq/opentide#4201](https://github.com/opentidehq/opentide/issues/4201)): a comparison beside it takes a version string or a number, and a decimal beside it is not `sigma_comparison_decimal`. The pySigma exceptions of [RFC 0036](../../rfcs/0036-sigma-language.md) §4 change: `sigma_modifier_unsupported` under `harfanglab` is an error pySigma loads, and only an aggregation other than `count()` under `harfanglab` is a warning pySigma refuses. |
| 1.4 | 2026-12-22 | The `harfanglab` dialect takes a log source with a `service` ([RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md), [harfanglab-1.0](../platforms/harfanglab-1.0.md) 1.14, [opentide#4205](https://github.com/opentidehq/opentide/issues/4205)): a `product` with a `category`, a `service`, or both, where 1.3 required a `category`; a `service` outside the platform's [services](../platforms/harfanglab-1.0.md#services) list is the warning `sigma_unknown_logsource`; a field that starts with `event_data.` or `user_data.` is never `sigma_unknown_field`, and with a `service` and no `category` no field is checked. Valid fixture `service-event-data.harfanglab.sigma`. A rule that drew no warning under 1.2 draws none now. |
| 1.5 | 2026-12-22 | Under `harfanglab`, a misused `version` is a warning form of `sigma_modifier_combination` ([opentidehq/opentide#4303](https://github.com/opentidehq/opentide/issues/4303)): `version` with no `lt`, `lte`, `gt`, or `gte`, or beside a modifier other than `lt`, `lte`, `gt`, or `gte`; and, beside `version` and a comparison, any value that is not a string of digits separated by dots: a number (YAML reads `3.10` as `3.1`, and a deploy would send `3.1`), a boolean, a null, a date, or another string. The hint is to quote the version. Warnings until HarfangLab documents what its tenant refuses; unverified: whether a version may carry a suffix (`3.2.1-rc1`); this version warns on one, which cannot break a deploy. Fixture `sigma_modifier_combination.harfanglab.warning.sigma` (`version: 3.10`). |
| 1.6 | 2026-12-23 | Normative: [RFC 0036](../../rfcs/0036-sigma-language.md) is accepted. What an error means, restated so that it is true: pySigma refuses the rule, the YAML is broken, the rule is outside what Sigma 2.1.0 defines, or HarfangLab's tenant refuses it. The [oracle's exceptions](#the-pysigma-oracle) now name every difference found by running pySigma 2.5.0 beside the engine on SigmaHQ's rules and on constructed ones: the values the specification's schemas refuse and pySigma converts, a netmask in `cidr`, Sigma 1's `action` collections, and every difference of the `harfanglab` dialect. Errors that follow from pySigma's refusals and were not spelled out: a `cidr` network with host bits set (`10.0.0.1/8`), `.inf` and `.nan` as a field value, a `logsource` with no `category`, `product`, or `service`, a `related` entry without `id` or `type`, and a filter `condition` that is a list. No code is added or removed. |
| 1.7 | 2026-12-23 | `sigma_modifier_combination` names every modifier that takes a string, with a number, a boolean, or a null ([opentidehq/opentide#4529](https://github.com/opentidehq/opentide/issues/4529)): `cidr: 10`, `contains: null`. The [value modifiers](#value-modifiers) table already said they take a string and pySigma refuses the rest, but the code's row listed only a number under four of them. One beside `exists`, a comparison, or a time modifier is an error whatever the value: pySigma refuses every such pair. No code is added. |
| 1.8 | 2026-12-23 | Values pySigma cannot load or compare are the error `sigma_attribute_type` ([opentidehq/opentide#4529](https://github.com/opentidehq/opentide/issues/4529)): an unquoted date, a number past the largest float, or `!!binary` data in a search; and, anywhere in the document, a value that is a date the calendar does not have or a radix without digits, and a tag YAML does not know or that does not fit. A standard tag types a quoted scalar too. An IPv6 zone id in `cidr` stays the error `sigma_invalid_cidr`, now a named exception to pySigma, as are a null and a mixed list as a search identifier's value and a merge key in a search. What pySigma refuses and the engine does not report yet is listed. No code is added or removed. |
| 1.9 | 2026-12-23 | Two invalid fixtures of the `harfanglab` dialect, for exceptions 1.8 named: `sigma_attribute_type.harfanglab.sigma` (a search identifier with no value) and `sigma_invalid_cidr.harfanglab.sigma` (an IPv6 zone id). pySigma loads both. No code or rule changes. |
| 1.10 | 2026-12-23 | States what was left unsaid ([opentidehq/opentide#4529](https://github.com/opentidehq/opentide/issues/4529)): a value's text is the one YAML loads, so a block scalar is checked without its indentation and with the line breaks its header keeps. More differences from pySigma are listed: a block scalar that starts with a wider blank line, a quoted key over two lines in a flow mapping, a `name` of blanks, and U+0085, U+2028, and U+2029. No code or rule changes. |
| 1.11 | 2026-12-23 | The `harfanglab` dialect follows [harfanglab-1.0](../platforms/harfanglab-1.0.md) 1.32 ([opentide#4205](https://github.com/opentidehq/opentide/issues/4205)): a `service` outside the platform's eight is the error `sigma_unknown_logsource`, since the tenant refuses it, and the two its API lists are the warning; a `service` with no `category` has the platform's `eventlog` family, and another field is the error `sigma_unknown_field`; a field under `event_data.` or `user_data.` is a field under a `service` or `eventlog`, and the error `sigma_unknown_field` elsewhere. No code is added or removed. |
| 1.12 | 2026-12-23 | Under `harfanglab`, what a HarfangLab 6.3.25 tenant was recorded refusing ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196), [harfanglab-1.0](../platforms/harfanglab-1.0.md) 1.34): `version` alone is an error of `sigma_modifier_combination`, with an invalid fixture (`sigma_modifier_combination.harfanglab.sigma`); the dialect accepts 16 modifiers, not 22, as `exists`, `cased`, `windash`, `wide`, `utf16`, and `expand` become `sigma_modifier_unsupported`. The other misuses of `version` stay warnings. |
| 1.13 | 2026-12-23 | The `harfanglab` dialect's catalogue is what a HarfangLab 6.3.25 tenant accepts ([harfanglab-1.0](../platforms/harfanglab-1.0.md#sigma-catalogue) 1.35; [opentidehq/opentide#4197](https://github.com/opentidehq/opentide/issues/4197) to [#4200](https://github.com/opentidehq/opentide/issues/4200)): 93 pairs, 11,127 field entries, and 16 field families whose members are listed, where 1.11 counted 64 pairs, 738 entries, and 5 families by prefix with the `eventlog` family. No code or severity changes. |
| 1.14 | 2026-12-24 | Under `harfanglab`, `sigma_unknown_logsource` and `sigma_unknown_field` are errors where a HarfangLab 6.3.25 tenant was recorded refusing the name, and stay warnings where that is not known ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196), [harfanglab-1.0](../platforms/harfanglab-1.0.md#unknown-log-sources-and-fields) 1.40). Each code has a fixture for both severities: `sigma_unknown_field.harfanglab.sigma` now names a field of another category, and `Imagee` moves to the `.warning` file. No code is added or removed. |
| 1.15 | 2026-12-25 | `and`, `or`, and `not` are reserved words of a condition: the grammar called them keywords and did not say that a search identifier of that name cannot be named. The [oracle's exceptions](#the-pysigma-oracle) name it. It was the one difference in 554,667 short conditions put to pySigma 2.5.0 and to the engine ([opentidehq/opentide#4821](https://github.com/opentidehq/opentide/issues/4821)). New fixture, for both dialects: `sigma_parse_error.harfanglab.sigma`. The grammar of an aggregation is Sigma 1's form, where it said that any text may follow the pipe: another text is `sigma_parse_error`. The engine already does both. |
