---
spec: mir
version: "1.0"
schema_id: mir::1.0
status: normative
supersedes: null
---

# The detection MIR

## Summary

The **MIR** (mid-level intermediate representation) is one small language that every detection query lowers to: KQL, SPL, ES|QL, EQL, Kibana KQL, Lucene, CQL, S1QL and PowerQuery, YARA-L, Datadog, Exabeam, Falco and Sigma. Query languages say the same things under different hidden rules: whether `==` ignores case, what a missing field does to a `not`, which row `dedup` keeps, how many rows a subsearch returns. Lowering turns each hidden rule into a written value of a node, so that a tool can read, compare or run any query without knowing its language.

A MIR **module** is a set of named **plans** (how rows flow) made of **predicates** (three-valued tests on a row) and **terms** (values computed from a row), and an **alert** level (when rows become alerts). This spec defines the nodes, what each means, how a query lowers, three readings every consumer needs (provenance, lineage and position), and the JSON form, whose structure is [`mir.1.0.schema.json`](../schemas/mir.1.0.schema.json).

The MIR says what a query means. It does not say whether the query is right, how to run it fast, or how to prove anything about it: linters, provers and simulators are built on it and defined elsewhere.

## Requirements

Lowering:

- Lowering MUST be total: every query that parses gives a module. What cannot be given a meaning MUST become a [box](#boxes) with its span and reason, and MUST NOT be dropped, approximated or replaced by a nearby node.
- Every value the query's text does not state (letter case, missing-field outcome, row order, limit, window edge) MUST be written in the module as the language's [profile](#profiles) gives it. Where the profile leaves it open, or it depends on something outside the query, it MUST be an [open value](#open-values), never a guess.
- A limit, window or bin the engine adds MUST be in the module, marked `default` or `engine`.
- `and`, `or` and `not` MUST keep the shape the query wrote, and literals the value it wrote. A lowering MUST NOT simplify, reorder or merge conditions.
- Every node, test and call MUST carry the span it came from, and the expansions it went through. What an [exclusion](#lowering) adds has the entry's name in place of a span.
- One implementation MUST give the same module, byte for byte, for the same query text, profile and context. Two implementations MUST give modules that mean the same.

Reading:

- A consumer MUST treat an open value as every candidate it lists. A linter MUST NOT report a finding that holds for only some of them, unless the report says so. A tool that runs a module for one choice of them MUST say which.
- A consumer MUST treat a box as any answer its signature allows. An evaluator that has no answer for a box MUST say so and MUST NOT make one up.
- A consumer that meets a node, key, option or version it does not know MUST reject the module. It MUST NOT skip the part it does not know.
- An evaluator MUST give the results of [Meaning](#meaning), on every fixture of `fixtures/mir/`.

## Definition

### Values

| Type | Values |
|---|---|
| `bool`, `int`, `real` | `int` is a 64-bit signed integer, written without a fraction or exponent; `real` an IEEE 754 double. A result that is a whole number, time or duration and does not fit 64 bits is `missing` |
| `string` | a sequence of Unicode code points; `""` is a value |
| `time`, `duration` | nanoseconds since the epoch, in UTC; nanoseconds |
| `ip` | an IPv4 or IPv6 address |
| `list` | a sequence of values, also a field with several values |
| `map` | names to values: JSON objects and property bags |
| `missing` | no value: an absent field, a null, a failed conversion |

- There is one `missing`. No supported language tells an absent field from a null one in a test. A language that reads an absent field as a value of its type (KQL's strings as `""`, YARA-L's fields as `""`, `0` or `false`) has that written in a `map` directly above the source: `coalesce(field, "")`.
- **A list of one value is that value** in every test, key, aggregate and scalar function, also as an element of a list. Search engines store one value and a list of one alike. A column whose value is a list of one reads as that value before anything sees it, but for an [`expand`](#plans), which takes the lists of its columns as they stand, and for [`held`](#terms), which reads one so. To a function of lists, a value that is no list is a list of it: `size(5)` is 1 and `get(5, 0)` is 5, so `get(u, 0)` of a column that holds a map, or a list of one map, is that map. A list that a function made is not unwrapped by a function of lists: `size(list(5))` is 1 and `get(list(5), 0)` is 5.
- **A number beyond the greatest double** is no number. Written in a module, a trace or an environment (`1e999`) it is refused, and a text that writes one does not convert. No value is an infinity. A whole number that does not fit an `int` is a `real`, wherever digits write it: in a trace, an environment, a JSON text or a text that is cast. In a module it is refused. A time or a duration that does not fit 64 bits of nanoseconds is refused the same way (`9999-12-31T23:59:59Z`), and a text that writes one is no time.
- Durations are written `"15m"`, `"1h30m"`, `"7d"` (`ns`, `us`, `ms`, `s`, `m`, `h`, `d`, `w`); times in RFC 3339.
- **A text is a time** when it is an RFC 3339 `date-time`: a date that the calendar has, `T`, `t` or a space, a time of day to the second, up to nine more digits after a point, and `Z`, `z` or an offset. The 60th second of a leap second is no time, since the nanoseconds since the epoch do not count it.
- **A text is an address** when it is four numbers from 0 to 255 with a point between them, none with a zero before it, or an IPv6 address as RFC 4291 section 2.2 writes one, without a zone (`%eth0`). A **network** is an address, `/`, and the length of its prefix, from 0 to 32 or 128; bits after the prefix are ignored. `::ffff:10.0.0.1` is an IPv6 address, and is not `10.0.0.1`. The canonical form is RFC 5952's, without its section 5: every part of an IPv6 address is written in hexadecimal.
- **As text**, a `bool` is `true` or `false`; an `int` its decimal digits; a `real` as the [canonical form](#json-form) writes it, the shortest decimal form that reads back, without a trailing `.0` (`2`, `0.00001`, `1e+21`), and a zero of either sign `0`; a time RFC 3339 in UTC without trailing zeros; a duration its units from `d` down, each once and none of 0 (`1h30m`, `-1s500ms`; `0s` for none); an address its canonical form; a map its JSON, as `to_json` writes it. A list of several has no text, and `to_json` prints one. A test that compares it as a whole (`"elements": "whole"`) with a text is undecided with `"as": "string"`, and false without `as`. A language that prints them otherwise calls `format_time` or `format_number`.

### Traces, rows and environments

An **event** has an identity, a source, a time it happened, a time it became searchable, and fields. Its fields hold what the engine's own reads return, after its index or parser has done its work: Elasticsearch drops repeated values of a `keyword` field, and an address is in its canonical form. What storing does to a value is not part of a module. A **trace** is a finite set of events. A **row** maps column names to values; a column that a row lacks reads as `missing`, and a field of an event or a reference table that is null is a column the row lacks. A **table** is a multiset of rows: a table has no order, and every node whose result depends on order states it.

A row of a source has the event's fields, and four columns of the module's own:

| Column | Value |
|---|---|
| `$time` | when the event happened (`TimeGenerated`, `_time`, `@timestamp`) |
| `$arrived` | when it became searchable (`ingestion_time()`, `_indextime`) |
| `$id` | the event's identity: equal for two rows exactly when they are the same event (`_id`, `metadata.id`) |
| `$source` | the name of the source it is read from (KQL's `Type`, `_index`) |

A query's own name for one of them, which its profile lists, is read as that column. Where the query puts it in its output (a projection, a rename, a key), a `map` or the key gives it the query's name again: `table _time` sets `_time` from `$time`.

**Names.** A name that starts with one `$` is the module's own: these four, and any column a lowering needs and the query does not name. It is never part of a result, so two results that differ only in such columns are the same. A field whose own name starts with `$` is written with two (`$$ref`). A sigil of the language is not part of the name (YARA-L's `$host` is `host`), a prefix that tells two fields apart is (Datadog's `@host`, an attribute, and `host`, a tag). A column a query computes keeps the name the query gives it, also when that is `_time`.

**Time zones.** Every `zone` of a module is a name of the IANA time zone database (`Europe/Paris`, `UTC`) or a fixed offset from UTC, written `+hh:mm` or `-hh:mm` with at most 23 hours and 59 minutes. In `-08:00` the clocks are 8 hours behind UTC the whole year. No other spelling is a zone: a lowering writes a vendor's `-8`, `GMT-8` or `PST` as one of the two. An evaluator that does not know a name MUST refuse it by name.

How far a named zone's clocks are ahead of UTC at a time is what the database's file for the zone says (TZif, [RFC 9636](https://www.rfc-editor.org/rfc/rfc9636)): the last change at or before the time, the file's first kind of time before every change, and after the last one the rule in its footer. Where a time is read from a text without an offset, the zone's clocks decide which time it is: one that they show twice is the first of the two, and one that they skip is read with the offset from before the change (in `Europe/Paris`, 02:30 on 2026-03-29 is 03:30, 01:30 UTC).

**Dots** are part of a name. When a row has no column `a.b.c`, the name reads into a map: the longest existing column that is a prefix of it, then key by key, and into each map of a list, which gives the list of what they have there. Two columns `a.b` and `a` may both exist.

An **environment** fixes what neither the query nor the trace does: the contents of each reference table, one candidate for each open value, the answers of each box, and the engine's pick wherever a node leaves one. A module's result is therefore a set, one result per environment. A module with no open value, box or pick has exactly one. [JSON form](#json-form) gives the file a trace and an environment are written in.

### Limits

A **limit** is a number or duration a node takes: a count of rows, a window, a length. In JSON it is the bare value when the query's text states it, and otherwise says who set it:

| Form | Means |
|---|---|
| `5` | the query states it |
| `{"value": 5, "from": "rule"}` | a key of the rule's platform block states it |
| `{"value": 5, "from": "default"}` | the engine's default: the author could have stated another |
| `{"value": 5, "from": "engine"}` | the engine's fixed behaviour: no text can change it |

The keys that take a limit are marked **L** below. Three more things carry `from` beside their keys, for the same reason: a `const` a rule key supplies (`{"const": 250, "from": "rule"}`), and a `filter` or a test the query does not write. Every other key is written bare.

A length is never negative: a negative count or duration is refused in every key that takes a limit, among the candidates of an open value too, but for the `width` of a [`bin`](#functions), which a query computes. So a duration there has no sign, and `-0s` is refused too, while `-0.0` is the number 0. `every`, `snap`, `size`, `step`, the `per` of a `cap` or a `guardrail` and the `unit` of a `cast` are above 0. A length of 0 elsewhere means what it says: `"max_gap": "0s"` with `"edge": "stays"` keeps rows of one instant together. A `path` whose `max` is below its `min` has no chain.

A **distance** is what lies between two times, two durations or two numbers, and no other two values have one: a duration in the first two cases, a number in the last. A limit on a distance (`within`, `max_gap`, `max_span`, the `span` of a frame, the `step` of a `fill`) is of the same kind. One of the other kind measures nothing: no row is beyond it, none is in its frame, and the `fill` adds none.

Only the limits the profile names are written. A limit no node can state (memory, bytes read, open transactions) is a `bound` of the module: `{"name", "max" L, "reason", "at"}`. The module means what the engine does as long as no bound is passed, and a consumer MUST say so when it reports on a module that has one.

### Open values

`{"open": [a, b], "id": "…", "reason": "…"}` stands for one of its candidates, where the query, its context and the vendor's documentation do not say which. It MAY stand wherever a term, a predicate, a limit, an order or an option does; it MUST NOT stand for a node, a name, an `op` or the [`empty`](#nothing-to-read) of an aggregate. Nor for these options:

- of a node: `kind`, `window` and `frame`; of a [box](#boxes): `reads`, `same_answer`, `on_failure` and `rows`;
- of an [aggregate](#aggregates): `elements`, `p`, `offset` and `estimate`. Where one of the first three is not known, the node has an aggregate for each value, and a `map` above it the open term between them;
- of a [function](#functions): `lists`, `chars`, `pattern`, `flags`, `group`, `to`, `part`, `format`, `digits`, `charset`, `algorithm`, the `unit` of `cast` and `date_diff`, the `count` of `date_diff`, the `base` of `log`, and every option of `format_number`. Where one is not known, the call is the open term, with a candidate for each value;
- of the [alert level](#the-alert-level): `unit`, the `what` of a `suppression`, and the `zone` of `active`.

The order of the candidates says nothing about which is likelier. Where a vendor's documentation and its source code or its engine disagree, the value is open until it is measured.

Open values with the same `id` share one answer: if one is its second candidate, all are, so their lists have the same length. `"open": "any"` has no known candidates, and every value the key takes is one. When the vendor shows a value only as an example, that is `any` with the value under `example`: an evaluator MAY run with it when it says so, and it proves nothing about the rest. An answer to an `any` is one of the values that the key takes where it stands, written as the key writes it: `1h` for a duration limit, `5` for a count, a word of the option, for a term a value, with its type where JSON has none, and for a predicate or an order what the module would have there. An evaluator MUST refuse any other. An `any` MUST NOT stand for a `list_key`, whose values depend on the node: its candidates are listed.

An `id` is the name of the profile's row, `<language>:<row>`, with `:<field>` behind it where the answer differs by field.

Example: whether Kibana KQL's `process.name: cmd.exe` matches the whole value or a word of it depends on the field's index mapping. The predicate is open between an `eq` test and a `word` test, with the `id` `mapping:process.name`, and so is a group key that the same mapping would lowercase.

### Terms

A term is an object with exactly one of these keys:

| Term | JSON | Value |
|---|---|---|
| column | `{"field": "x"}`, with `"of": "a"` inside a join or a sequence | the row's value ([Names](#traces-rows-and-environments)); of a list of one, that one value |
| column as it stands | `{"held": "x"}`, with `"of"` as a `field` has | the value of the same column as the row has it: a list of one is a list, and what reads it treats it as a list that a function made ([Values](#values)). It is for a language whose lists and single values differ in storage too: KQL's `array_length(d)` is 1 of `["a"]` and null of `"a"`, and `isnotnull(d)` is true of `[null]`. An engine that stores the two alike has no use for it |
| constant | `{"const": v}`, with `"type"` for `time`, `duration`, `ip` and `real` | v; `null` is `missing` |
| call | `{"call": f, "args": […], …options}` | [Functions](#functions) |
| choice | `{"choose": [[p, t], …], "else": t}` | the first t whose p is true; without `else`, `missing` |
| test as a value | `{"bool": p}` | `true`, `false`, or `missing` when p is unknown |
| one-row plan | `{"scalar": plan, "column": c, "params": […]}` | c of the plan's row; `missing` when it has none; the engine's pick when it has several. `params` as in [`apply`](#plans), so a lookup of one row by key is a `scalar` |
| run | `{"run": "now"}`, `"start"`, `"end"` | the run's time, and the ends of the window it reads ([The alert level](#the-alert-level)) |
| parameter | `{"param": "x"}` | a value `apply` or `scalar` passes in |
| element | `{"element": "x"}` | the element a list function, `some` or `every` is looking at |
| the whole row | `{"row": "values"}` | a list of every value in the row's columns, those inside maps and lists included, and those of `$` columns not. It is what a search that names no field tests (a Sigma keyword, Lucene's default field), over the columns the profile says it reads |
| each column | `{"row": "columns"}` | a list with the value of each of the row's columns as the row has it: a map or a list is one element, also a list of one. A column that is `missing` has no element, nor has one of `$`. With `some` or `every` it asks of each column what a query that names no column asks of it, by its type: KQL's `search "x"` and `* has "x"` look for a text in the keys of a map too, and `* startswith "x"` in none of its parts |
| box, open | `{"box": …}`, `{"open": …}` | [Boxes](#boxes), [Open values](#open-values) |

### Predicates

A predicate is `true`, `false` or `unknown`. A filter keeps a row when its predicate is `true`.

| Predicate | JSON | Value |
|---|---|---|
| all, any | `{"all": […]}`, `{"any": […]}` | Kleene's tables: `all` is false if one is false, else unknown if one is unknown, else true; `any` is the mirror |
| not | `{"not": p}` | swaps true and false; unknown stays unknown |
| settle | `{"settle": p}` | false when p is unknown, else p |
| literal | `{"lit": true}`, `false`, `"unknown"` | itself |
| present | `{"present": t}` | false when t is `missing`, else true; never unknown. `""` is present. `[]` is not, unless `"empty_list": true` |
| truth | `{"truth": t}` | a boolean term's value; `missing` is unknown |
| some, every | `{"some": t, "as": "x", "where": p}` | Kleene's `any` or `all` of p over the elements of a list. `missing` is unknown |
| test | `{"test": t, "op": …, "values": […], …}` | below |

`all` of nothing is true and `any` of nothing is false. Three values are needed because `not` is written outside the test it negates. ES|QL drops a row with no `user` for `user != "x"` and for `not user == "x"`; SPL's `search` drops it for the first and keeps it for the second. A grammar whose connectives are two-valued writes every `not` as `{"not": {"settle": p}}`, whatever p is: SPL's `search NOT user=x` is one. An engine may also rewrite the test itself, and then the module holds the test it runs: Splunk turns `search NOT n<5` into `n>=5`, which drops an event without `n`. A language may have several grammars that differ in this (SPL's `search` and `where`), and its profile answers for each.

A **test** compares one value with others:

| Key | Values | Meaning |
|---|---|---|
| `test` | a term | the value tested |
| `op` | below | how it is compared |
| `values` | terms | what it is compared with; constants or any other term. With none, there is nothing to compare: `any` is false and `all` true, whatever the tested value is, `missing` and an empty list included |
| `match` | `any` (default), `all` | how many of `values` must match |
| `case` | `exact`, `ascii`, `simple`, `full` | letter case: as written; A–Z only; Unicode simple or full case folding. Required on `prefix`, `suffix`, `contains`, `glob`, `regex` and `word`; on other operators `exact` by default |
| `as` | `number`, `string`, `bool`, `time`, `ip`, `auto` | converts both sides first, as [`cast`](#functions) does. Without it, values of different types never match |
| `elements` | `any`, `all`, `single`, `whole` | a tested list of several values: some element matches; every element does; the list counts as `missing`; it is compared as one value. `any` by default. A list among `values` stands for its elements, except that it too is `missing` under `single` and one value under `whole` |
| `negated` | `false` (default), `true` | the operator is written negated (`!=`, `!has`, `not in`): the result is swapped, after `match` and `elements` |
| `missing` | `true`, `false`, `"unknown"` | the whole test's value, `negated` included, when the comparison is undecided. Required |
| `both_missing` | as `missing` | only where it differs: both sides are `missing` (KQL's `null == null`). A list of several that counts as `missing` under `single` is, on either side, and an empty list is not |

A comparison is **undecided** when a side is `missing`, an empty list or does not convert, or when an order is asked between types that have none. No number converts to a time or a duration, nor one of these to a number: `as` has no `unit` to say how much one is. Undecided comparisons combine as unknown under `match` and `elements`, so one that cannot change the result does not matter.

| Written on a field with values `[a, b]` | `elements`, `negated` | Is |
|---|---|---|
| "no value is a" | `any`, `true` | false |
| "some value is not a" (SPL's `where isnotnull(mvfilter(field!="a"))`) | `all`, `true` | true |

| `op` | True when |
|---|---|
| `eq`, `lt`, `le`, `gt`, `ge` | the values compare so: numbers by value (`int` with `real` exactly), times and durations by length, strings by code point after `case`, `false` before `true`. `auto` (SPL) compares as numbers when both sides read as numbers, else as text. Values of different types are unequal, and have no order |
| `prefix`, `suffix`, `contains` | the [text](#predicates) starts with, ends with or contains the value |
| `glob` | the whole text matches the pattern: `*` any run, `?` one character, `\` escapes. `wildcards` is `"*?"` (default), `"*"` when only `*` is one, or `"%_"` for SQL's `like` |
| `regex` | the value is a [pattern](#regular-expressions) of `dialect` (`re2`, `pcre`, `java`, `lucene`, `rust`, `oniguruma`, `kusto`), with `flags` (`s`, `m`, `x`; never `i`, which is `case`) and `span`: `whole` when it must match the whole text, `part` when anywhere |
| `word` | `part` of the value occurs in the text, both cut into words by `tokenizer` |
| `cidr` | the address is in the network; an address without a prefix length is a network of one |

**Operators on texts.** `prefix`, `suffix`, `contains`, `glob`, `regex` and `word` compare two texts. Without `as`, a value of another type never matches, as with `eq`: the comparison is false, not undecided, so 5 does not contain "5". A language that reads a number as its text writes `"as": "string"`. Under `auto` these operators read both sides as text, also where both read as numbers: "007" contains "00".

A `word` test has two keys of its own:

- `tokenizer` says what a word is: `letters_digits` (a run of Unicode letters and digits), `ascii` (of `A-Z a-z 0-9`), `letters_digits_underscore`, `not_space`, `uax29` (Unicode's word boundaries), or one the module defines under `tokenizers`, as a `pcre` [pattern](#regular-expressions) of one word without backreferences: `{"exabeam": "[A-Za-z0-9_-]+"}`. Its successive matches that are not empty are the words; what lies between them separates.
- `part`: `whole`: the value occurs as written, separators included, no word of the text crosses either of its ends, and the text is cut there into the same words as the value alone (KQL's `has "#EXT"`). `prefix`, `suffix`: no word crosses its start, or its end. `phrase`: the value's words stand in a row, whatever separates them. `all_words`: they all occur, in any order.

**Unicode.** A module takes these from version 17.0.0 of the [Unicode Character Database](https://www.unicode.org/Public/17.0.0/ucd/), whatever version the engine has. No text is normalized first.

- **Letter case** of a test: `simple` replaces each character by its mapping of status C or S in `CaseFolding.txt`, `full` by that of status C or F. Those of status T, for Turkic languages, are never used. A `word` test folds both sides before it cuts them into words.
- **A letter** has a general category that starts with `L`, and **a digit** has the category `Nd`. So a combining mark, `½` and `Ⅷ` end a word of `letters_digits`.
- **White space** has the property `White_Space`: a no-break space is one, and the control characters U+001C to U+001F are not. `not_space` cuts there, and `trim` without `chars` takes it away.
- **`uax29`**: the text is cut by the default rules WB1 to WB999 of [UAX #29](https://www.unicode.org/reports/tr29/#Default_Word_Boundaries), without tailoring. The pieces that hold a letter or a digit are the words.

#### Regular expressions

A module's pattern means what the engine of its `dialect` does with it, and this section says what that is. A pattern that it does not read has no meaning: a lowering that meets one MUST make a box, and `evaluate` MUST refuse it by name. The box stands for the `regex` test, `capture` or `replace` that holds the pattern, and has that name. Its `args` are what the part reads, the pattern among them, and then each option the part is written with, as `[name, term]`: an environment answers a box by its arguments, so two groups of one pattern have to be two questions. It MUST say `"reads": "args"` and `"same_answer": "always"`, as nothing but its arguments decides what the part gives, and `"on_failure": "missing"`, so that a call that fails neither drops the row nor fails the run. That last value is this specification's choice and not measured on an engine. A test keeps its `missing` and `negated` around the box: `{"test": box, "op": "eq", "values": [{"const": true}]}`. So where engines, or versions of one, disagree, no answer rests on a guess. The rules were compared with PCRE2 10.42, RE2 (google-re2 1.1.20261208), Java 21.0.13, Lucene 10.5.2, Rust's `regex` 1.13.2, joni 2.1.48, which stands for `oniguruma`, and the Kusto emulator 1.0.9860; [regular-expressions.json](../fixtures/mir/regular-expressions.json) holds patterns with those engines' answers, and patterns that are not read. An engine's own limit on steps or on the size of a pattern is not part of its dialect.

**What is read.** A pattern is alternatives (`|`) of rows of items, each with at most one repetition. All dialects but `lucene`, which has [its own syntax](#lucenes-syntax), read:

| Item | Dialects |
|---|---|
| a character; `.`; `^`; `$`; `(…)`; `(?:…)`; `(?<name>…)`; a class `[…]` | all; `(?P<name>…)` in `re2`, `pcre`, `rust`, `kusto` |
| `*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}`, up to 1000; each lazy with a `?` behind it | all; no lazy count in `oniguruma` |
| the same, possessive with a `+` behind it; `(?>…)` | `pcre`, `java`, `oniguruma`; no possessive count in `oniguruma` |
| `(?=…)`, `(?!…)`, `(?<=…)`, `(?<!…)` | `pcre`, `java`, `oniguruma` |
| `\1` to `\9`, `\k<name>`: what a group that is closed by then holds | `pcre`, `java`, `oniguruma`; no number in `oniguruma` where a group has a name |
| `\A`, `\z`, `\b`; `\B` | all; `\B` not in `re2` |
| `\Z` | `pcre`, `java`, `oniguruma` |
| `\d`, `\w`, `\s`, and `\D`, `\W`, `\S` for every other character | all |
| `\h`, `\v`, `\H`, `\V` as sets | `pcre`, `java` |
| `\p{Lu}`, `\pL`, and `\P`: a [general category](https://www.unicode.org/reports/tr44/#General_Category_Values) in its short form | all, under `exact` only; braces are REQUIRED in `oniguruma` |
| `[:alpha:]` and its like in a class; `[:^alpha:]` under `exact` | `re2`, `pcre`, `rust`, `kusto`; no `[:^…:]` in `pcre` and `kusto` |
| `\a`, `\f`, `\n`, `\r`, `\t`; `\e`; `\v` for U+000B; `\b` in a class for U+0008 | all; `pcre`, `java`, `oniguruma`; `re2`, `rust`, `oniguruma`, `kusto`; `pcre`, `oniguruma` |
| `\x41`; `\x{1F600}`; `\u0041` | all; all but `oniguruma`; `java`, `rust`, `oniguruma`. In `oniguruma` up to 7F |
| `\` before an ASCII character that is no letter, digit, control character, `<` or `>`: that character | all |
| `\Q…\E`: the text between them, as it is written | `re2`, `pcre`, `java`, `kusto`; not in a class in `re2` and `kusto` |
| `(?i)`, `(?-s)`, `(?im-s:…)`: flags from there to the end of the group, or in the group | all, with `i`, `s`, `m`; `x` not in `re2` and `kusto`; `U`, which makes greedy lazy and lazy greedy, in `re2`, `rust` and `kusto`. In `oniguruma` the letter `m` is the flag `s`, there is no `s`, and flags without a colon stand first in their alternative |

- **The flags** of a module: `s`: `.` takes every character. `m`: `^` and `$` are the ends of a line. `x`, not in `re2` and `kusto`: white space (U+0009 to U+000D and U+0020) and what stands from `#` to the end of its line are passed over, outside classes and before and behind a repetition. `lucene` takes `s` alone, which changes nothing.
- **`case`** is `exact`, `ascii` or `simple`; under `full` no pattern is read. `(?i)` is `ascii` in `java` and `simple` elsewhere, and `(?-i)` is `exact`.
- **A class** holds characters, ranges `a-z`, sets, and escapes; `^` first takes every other character. A hyphen stands first or last, or behind `\`. A `]` stands first in `re2`, `pcre` and `rust`, else behind `\`.
- **Groups** are numbered from 1 by their opening parenthesis. In `oniguruma`, one without a name captures only where none has a name. A name is ASCII letters, digits and, but for `java`, `_`, and no digit first; no two groups share one. For a `regex` test, for a tokenizer, and wherever nothing asks what a group holds, `(…)` and `(?<name>…)` are read as `(?:…)`, unless the pattern refers back to a group.

These patterns are not read either, because engines, their versions or their documentation disagree on them, or give a group a value that no rule explains:

- a repetition of a repetition, of nothing, of a place or of a look; a group under `{0}`;
- a count above 1 of something that can be empty; there, below, "repeated" means that two passes or more are allowed;
- a `{` that starts no repetition, in `java` and `rust`, or before a digit, a comma or a space;
- a look behind that has no fixed length in each of its alternatives; in `java`, one that has no greatest length;
- a group in a negated look or in a look behind; in `java` also in any look, in `(?>…)`, in a possessive repetition, and in something repeated when it holds several groups or a group that a repetition holds already; in `java`, a possessive count from 2 up;
- in something repeated that can be empty: in `re2`, `rust` and `kusto` a lazy repetition; in `oniguruma` a group; in `java` a group, when it is always empty;
- in a class: `[.` and `[=`, and in `java`, `rust` and `oniguruma` any `[` that starts no `[:…:]` of the table; in the same three and in `kusto` `&&` and `~~`; a hyphen between members; a range with a set at either end, or that ends in `[` or `-`; in `pcre`, `[:…:]` beside `\D`, `\W`, `\S`, `\H` or `\V`; in `oniguruma`, a character past U+007F without regard to letter case;
- under `x`: U+0085, U+200E, U+200F, U+2028 and U+2029, and in `java` and `rust` also white space or `#` in a class; in `java`, a comment with U+000D, U+0085, U+2028 or U+2029 in it;
- more than the first match in `oniguruma`, which leaves to its host where the next one starts: `all` of a `capture`, and a `replace` without `first`;
- more than the first match, in `kusto`, of a pattern that can match nothing: behind an empty match Kusto goes on from the next byte, which may stand inside a character, and a text that `replace` makes so is broken;
- anything else that no row above names.

**Characters.**

| | `re2` | `pcre` | `java` | `rust` | `oniguruma` | `kusto` | `lucene` |
|---|---|---|---|---|---|---|---|
| `.` takes all but | U+000A | U+000A | U+000A, U+000D, U+0085, U+2028, U+2029 | U+000A | U+000A | U+000A | nothing |
| `\d` | `0-9` | `0-9` | `0-9` | `Nd` | `0-9` | `Nd` | `0-9` |
| `\w` | `0-9A-Za-z_` | the same | the same | a word character | `0-9A-Za-z_` | a word character | `0-9A-Za-z_` |
| `\s` | U+0009, U+000A, U+000C, U+000D, U+0020 | the same and U+000B | as `pcre` | [white space](#predicates) | as `pcre` | as `rust` | U+0009, U+000A, U+000D, U+0020 |
| `\b` is an edge of | `\w` | `\w` | `\w`, and of the marks (`Mn`) behind a letter or a digit | `\w` | a word character that is no joiner | `0-9A-Za-z_` | |

- **A word character** has the property `Alphabetic`, a category that starts with `M`, or the category `Nd` or `Pc`, or is one of the joiners U+200C and U+200D.
- `\h` is U+0009, U+0020, U+00A0, U+1680, U+180E, U+2000 to U+200A, U+202F, U+205F and U+3000; `\v` as a set is U+000A to U+000D, U+0085, U+2028 and U+2029. `[:…:]` are POSIX's classes in ASCII, and `[:word:]` is `0-9A-Za-z_`.
- **Letter case.** A character of the text is in a class or equals a character when one that is the same under `case` is: `ascii` takes A–Z and a–z for one another, `simple` characters with one simple folding. The `^` of a class is applied last: `[^a-c]` does not take `B`. Sets are as they are, with three exceptions. `[:…:]` is folded in `re2`, `rust` and `kusto`, and in `pcre` `[:upper:]` and `[:lower:]` are `[:alpha:]`. In `re2`, `\w` under `simple` holds U+017F and U+212A. In `lucene`, `ascii` leaves a range as it is written, so `[a-c]` does not take `B` and `[abc]` does. A reference `\1` compares under the `case` that holds where it stands.

**Places.** `\A` is the start of the text and `\z` its end. A line end is U+000A; in `java` also U+000D, U+0085, U+2028, U+2029, and U+000D U+000A together, between which there is no place.

| | `re2`, `rust`, `kusto` | `pcre` | `java` | `oniguruma` |
|---|---|---|---|---|
| `^` | the start | the start | the start | as under `m` |
| `$` | the end | the end, or before a line end that ends the text | as `pcre` | as under `m` |
| `^` under `m` | the start, or behind a line end | the start, or behind a line end that does not end the text | as `pcre`, but never the end of the text, even of an empty one | as `pcre` |
| `$` under `m` | the end, or before a line end | as `re2` | as `re2` | before a line end, or the end when no line end stands before it |
| `\Z` | | as `$` without `m` | as `$` without `m` | the end, or before a line end that ends the text |

**Matching.** A pattern leads from a **state** (a place in the text, and what each group holds) to its **outcomes**: a list of states, the preferred first.

- A character or a set leads behind the next character when it takes it, and else nowhere. A place leads to the same state, where it is one. A reference leads behind the text its group holds, when that stands here, and nowhere when the group holds nothing.
- A row of A and B: for each outcome of A in order, the outcomes of B from there. Alternatives: the outcomes of the first, then of the second, and so on. A group: the outcomes of what is in it, where the group now holds what lies between.
- A repetition that still needs a pass takes one. One that may stop or go on prefers to go on when greedy, and to stop when lazy. Behind a pass that took no character it stops, however many passes it still needs. In `re2`, `rust` and `kusto` such a pass leads nowhere, unless it is the first.
- `(?>…)` and a possessive repetition keep their first outcome only.
- `(?=…)` leads to the same place when what is in it has an outcome, with the groups of the first. `(?<=…)` does when what is in it leads here from some earlier place or this one. The negated ones do when there is no such outcome.

A pattern matches **from** a place when it has an outcome there, with no group holding anything at first, and the match ends at the first outcome. **The first match** is that from the earliest place. With `"span": "whole"` the match is the first outcome from the start of the text that ends at its end, whichever outcomes come before it: `a|ab` matches the whole of `ab`.

**The next match** is looked for from the end of the last one. Where the last was empty:

- in `java`, from one character further;
- in `pcre`, first at the same place, for the first outcome there that takes a character; then from one character further;
- in `re2`, `rust` and `kusto`, from one character further. There, a match that is empty and stands right behind the last one does not count, and the search goes on one character further.

So `a*` has four matches in `baac` in `java` and `pcre`: an empty one before `b`, `aa`, an empty one before `c` and an empty one at the end. In `re2` and `rust` the one before `c` does not count.

`capture` with `all`, `replace` without `first` and a tokenizer take every match. For a group that holds nothing, or that the pattern does not have, `replace` puts an empty text, `capture` gives what it gives without a match, and with `all` it leaves that match out.

##### Lucene's syntax

Lucene's `RegExp`, with all of its optional operators, as Elasticsearch and OpenSearch read `regexp`. From the loosest: `|`; `&`, for a text that both sides match; rows; `?`, `*`, `+`, `{n}`, `{n,}`, `{n,m}`, any number of them; `~`, for a text that the one item behind it does not match. An item is `.` (any character), `@` (any text), `#` (nothing, not even an empty text), `"…"` (the text as it is written), `(…)`, `()` (an empty text), a class, `\d`, `\w`, `\s` and their negations, `<n-m>`, or a character, which `\` may stand before unless it is a letter or a digit. `<n-m>` is a number in decimal digits from the lesser of the two to the greater, and written as wide as they are when both are as wide. `^` and `$` are characters. There are no groups to capture, no places and no preference, and `span` is `whole` where the engine matches a whole term.

Not read: an automaton by name (`<name>`); a repetition of something that holds `&`, `~` or `#`; a negated escape in a class with `^`; a range from U+0000; an escaped character before a `-` in a class (`[\.-9]`), which starts a range in Lucene 9 and stands for itself in Lucene 10. An escaped `\` starts none in either: `[\\-a]` is three characters.

##### What differs still

Two things are read otherwise than one engine has them, and a lowering MUST make a box where they can matter:

- `oniguruma` without regard to letter case also takes `ß` for `ss`, and other characters for two or three. Here one character is always compared with one.
- `lucene` 10 folds a few letters beyond ASCII with its flag for letter case, such as `ſ` to `s`. Here `ascii` is A–Z.

### Plans

Every plan node takes tables and gives a table. **L** marks a [limit](#limits).

**A name given twice.** Two pairs of one `set`, `keys` or `state`, two aggregates or two steps of a node, two `columns` of a `values`, and two columns of a join's `names` MUST NOT have one name: nothing says whose value stays. Between the other names that one node gives, the later one stands, in the order in which its row below names them: an aggregate replaces a key of its name, `as` replaces a column of the input, and `first` of a `session` its `as`. Of two entries of a `payload` with one name, the later one stands too. A tokenizer that the module defines replaces the one of its name here.

**Where rows come from**

| Node | Keys | Table |
|---|---|---|
| `source` | `name`: a name or a list; `clock`: `time` (default) or `arrived`; `window`: `run` (default), `all`, or `{"from": t, "to": t}` | one row per event of the named sources whose clock is in the window, from included, to excluded. An event that several names match gives one row. A window other than `run` replaces the rule's (SPL's `earliest=`); a time condition that narrows it is a `filter` |
| `reference` | `name`, `columns` | the reference table in the environment: a lookup, watchlist, list, asset or entity table. A row has every column the table has. `columns` names those the query is known to use, and takes nothing away: a query may use a table whole, and its text does not say what is in it. A named column that the table lacks is `missing`, and a consumer that sees the table SHOULD say so. One whose rows hold for a time has that interval in two columns, and the join tests it |
| `alerts` | `rule`, `clock`, `window` | the alerts a named rule raised, as events. A rule that names another only for its logic lowers that logic |
| `values` | `columns`, `rows` | the rows written |
| `ref` | `plan` | a named plan of the module |

The source is what the language's own grammar names (KQL's and ES|QL's table or index, SPL's data model) or what the rule's block does (a stream, dataset, repository). A language with neither reads `"events"`, and what narrows it is a `filter`: SPL's `index=`, `sourcetype=`, `eventtype=` and `tag=` are tests of those fields. A macro's or a saved search's name is never a source. The name is written as in the query: SPL's `datamodel=Authentication.Authentication` is that whole name, and its fields keep their `Authentication.` prefix. In a name, `*` is any run of characters, and one that starts with `-` leaves out the sources it matches; an event's `$source` is always its own full name. A source with no events, or no table, is empty.

**Row by row**

| Node | Keys | Table |
|---|---|---|
| `filter` | `input`, `where`; `from` when the query does not write it | the rows whose predicate is true |
| `map` | `input`, `set`: `[name, term]` pairs; `keep`: a list of names, and `keep_like`: a list of patterns, or `drop` and `drop_like` | each row with the new columns. Every term reads the input row, so a chain that reads its own results is several maps. `keep` lists the only input columns that stay, `drop` those that go, and [`keep_like` and `drop_like`](#columns-by-pattern) name either by pattern; set columns always stay |
| `expand` | `input`; `columns`: `[column, as]` pairs; `index`: a name; `missing`, `empty`: `drop` or `keep`; `maps`: `one` (default) or `entries` | one row per element of a list column, read as it stands: a list of one element is a list; a value that is no list is one element. Several columns are read in step, the shorter ones padded with `missing` (KQL's `mv-expand a, b`); `index` holds the element's position, from 0. `missing` and `empty` say what happens when no column gives an element: `missing` where one of them or more is missing, `empty` where each is an empty list (`keep`: one row, each `as` missing). With `entries`, a column that holds a map gives one row per key, each a map of one key; a map in a list, also in a list of one, is an element (KQL's `mv-expand`) |
| `hop` | `input`, `time`: term; `size` **L**, `step` **L**, `origin`: term, the epoch by default; `as`: two names | one row per window `[start, start + size)`, start on the grid `origin + k·step`, that holds the row's time. `partial`: `keep` (default), or `drop` for a language that does not judge a window that reaches past what the run reads; a run without a start or an end has no such window on that side. Only for windows that can overlap: a tumbling window is a `bin` key |
| `union` | `inputs`; `tag`: a name | every row of every input; the tag column holds the input's number, from 0 |

**Across rows**

| Node | Keys | Table |
|---|---|---|
| `group` | `input`; `keys`: `[name, term]`; `aggs`; [key options](#keys-order-and-frames); `max_groups` **L**, `past`: `whole`, `partial`; `on_empty`: `row`, `none` | one row per combination of keys: the keys and the [aggregates](#aggregates). With no keys, all rows are one group, and `on_empty` (required then) says whether no input still gives a row. Past `max_groups` the engine picks the groups that stay, and with `partial` these may lack rows |
| `window` | `input`; `partition`: terms; key options; `order`; `frame`; `reset`: `{"before": p, "after": p}`; `aggs` | every input row, with aggregates over its [frame](#keys-order-and-frames) |
| `session` | `input`; `partition`; key options; `order`; `time`: a term; `starts`, `ends`: predicates; `max_gap`, `max_span`, `max_rows` **L**; `edge`: `stays`, `splits`; `as`; `first`: a name | every input row with the number of its session, counted from 1 through all partitions so that no two sessions share one (the engine picks which partition is counted first), and in `first` the `time` of the session's first row. Rows are read in `order`. A row opens a new session when `starts` is true of it, when `ends` was true of the row before, when the session holds `max_rows`, or when its distance in `time` from the previous row or the session's first passes `max_gap` or `max_span`. `edge` says what a distance equal to the limit does |
| `scan` | `input`; `partition`; key options; `order`; `state`: `[name, term]`; `steps`: `[{"when": p, "set": […]}]`; `emit`: predicate | for each partition, rows in `order` update a state that starts at `state`. The first step whose `when` is true sets the state; its terms and predicates read the row and the state before it. Each row for which `emit` is true of the row and the new state is output with both |
| `fill` | `input`; `keys`: names; `axis`: name; `from`, `to`: terms; `step` **L**; `set`: `[name, term]`; `on_empty`: `row`, `none` | the input, and one row for every point `from + k·step` below `to` that a combination of `keys` in the input has no row for, holding `set`. Where `from` or `to` is missing, or the two have no distance (a time and a number), there is no grid and no row is added. Rows off the grid stay as they are. With no `keys` there is one combination, and `on_empty` (required then) says whether an empty input still has it. No event stands behind an added row |
| `keep` | `input`; `n` **L**; `per`: terms; key options; `order`; `ties`: `pick` (default), `all`; `past`: `cut` (default), `fail`, `off` | the first n rows of each `per` group in `order`: `take`, `top`, `dedup`, and every row limit an engine adds. With an empty `order` the engine picks. Past n, the rest are cut; the run gives no rows; or the platform turns the rule off |

**Several inputs**

| Node | Keys | Table |
|---|---|---|
| `join` | `kind`: `inner`, `left`, `right`, `full`, `semi`, `anti`; `left`, `right`; `on`: `[left term, right term]` pairs; key options; `where`; `names`: right column to new name; `clash`: `left`, `right` | pairs of rows equal on every `on` pair for which `where` is true (it reads the sides with `"of": "left"` and `"of": "right"`). `left`, `right` and `full` add the unmatched rows of their side. `semi` and `anti` give the left rows with and without a match. `names` MUST give no two columns one name; where the right row has a column of that name already, the renamed one's value stays unless it is missing, whatever the order of the columns. When a column is on both sides after `names`, which may name the module's own columns too, `clash` says whose value stays, the left's by default; where that one is missing, the other's does. A language in which a missing value replaces the other (ES\|QL's `LOOKUP JOIN`) has a `map` below the join that drops the column from the side that loses |
| `sequence` | [Sequences](#sequences) | one row per occurrence |
| `path` | `link`: plan; `from`, `to`: terms over a link row; `min`, `max` **L**; `time`: term; `start`, `end`: predicates; `as`: names for `first`, `last`, `hops` | one row per chain of min to max link rows in which each row's `to` equals the next row's `from`, no row is used twice and, where `time` is given, it does not decrease. `start` is a test on the first row, `end` on the last. `"max": null` has no limit. The columns of the end rows are `first.column` and `last.column`, and their own `$x` are `$first.x` and `$last.x`. Process ancestry is a path over process starts |
| `apply` | `input`; `params`: `[name, term]`; `plan`; `kind`: `inner`, `left`; `max` **L**, `past`: `cut`, `fail` | for each input row, the inner plan's rows with that row's parameters, joined to the row; a column on both sides is the inner plan's, or the row's where that is missing. `max` limits how many input rows run. A lookup that gives every match as a list (SPL's) is an `apply`, `kind: left`, of a `group` without keys over the filtered `reference` |
| `box` | `box`: its name; `inputs`; `args`; signature | [Boxes](#boxes) |
| `write` | `input`, `target` | the input unchanged; the rows are also sent elsewhere |

#### Columns by pattern

A projection may name columns by a pattern, and nobody can list the ones it matches while the schema is open: ES|QL's `KEEP event.*`, KQL's `project-away x*`, SPL's `fields x*`. In a pattern of `keep_like` or `drop_like`, `*` is any run of characters, none included. Every other character is itself, compared exactly, and there is no escape: a column whose name holds a `*` goes in `keep` or `drop`. A pattern is compared with the whole name of a column, so `a.*` matches a column `a.b` and not a map `a` that has a key `b`.

- With `keep` or `keep_like`, an input column stays when `keep` lists it or a pattern of `keep_like` matches it. With `drop` or `drop_like`, it goes when `drop` lists it or a pattern of `drop_like` matches it. A `map` MUST NOT have keys of both sides; two maps say it.
- A pattern never matches one of the module's own columns, whose names start with one `$`. So `keep_like` alone loses `$time`, `$id` and the others, also with the pattern `*`, and a lowering that needs one later lists it in `keep`. `drop_like` never takes them away.
- An empty `keep_like` keeps no column, and an empty `drop_like` takes none away. A `map` with none of the four keys keeps every column, so a `keep_like` left out is not an empty one.

#### Keys, order and frames

**Keys** are the terms that put rows together: a group's `keys`, a join's `on`, `partition`, `per` and a sequence's `by`. They compare exactly and by type, and numbers by value, so `1`, `1.0` and a text cast to either are one key. A `group` shows a whole number that fits an `int` as that `int`, also inside a list or a map: the group of `1.0` and `1` shows `1`, and the group of `-0.0` shows `0`. A `payload` shows its values the same way. Which of two such values `min`, `max`, `any` or a `percentile` by `nearest` gives, the engine picks. A language that ignores their letter case has `lower` in the term, and one whose values have no types a `cast` to `string`, there and in `set` and `distinct`. Each of these nodes has two key options, and `missing_key` is required where there is a key:

| Option | Values |
|---|---|
| `missing_key` | `same`: missing is a value like any other, equal to itself; `drop`: a row with a missing key is not in the result, nor read; `alone`: it matches no other row and stays (a `keep` lets it through uncounted, a `window` leaves its aggregates missing, a `join` treats it as unmatched) |
| `list_key` | what a key of several values does. `whole` (default): it is one value; `missing`: it counts as missing; `each`, on `group`, `join` and `sequence` only: the row is in the group of each different element, and matches when one element is shared; a sequence has one occurrence per shared element; `every`, on `group` only: as `each`, with [repeats counted](#a-key-that-repeats-a-value) |

##### A key that repeats a value

A list may hold a value twice, and SPL's `stats count by "t{}"` then counts the event twice for it. `list_key: every` says so: the row is in the group of each element once per time the element stands in the list. Every aggregate reads the row that many times, so for the list a, b, a the group a gets 2 from `count` and twice the row's value from `sum`. With several list keys it is once per combination of their elements, repeats included. The events behind a group stay a set, with the row's event in it once. An empty list is one missing key, as with `each`.

`every` is a value of a `group`'s `list_key` alone. A reader MUST reject it on every other node, also among the candidates of an open value: a row that stands twice in a partition, a join or a sequence has no meaning there.

##### Orders and frames

An **order** is a list of `{"by": term, "dir": "asc" or "desc", "missing": "first" or "last"}`. Rows equal on all of it are **tied**, and a node that must tell them apart lets the engine pick one order of them, the same throughout the node: in every partition, frame and output row of a `window`, and for all of its `first`, `last`, `row_number`, `rank`, `lag` and `lead`. A query that sorts and then cuts, numbers or scans has its sort written in the node that uses it; a sort nothing reads is left out. An engine's own running order is written the same way, from what gave it: the order of the source, then the `index` of each `expand` since, and after a `group` what the profile says of its output, open if it says nothing. SPL's `dedup host` straight after a source keeps the newest event, so its `keep` is ordered by `$time`, `desc`; after an `mvexpand` also by its `index`.

A **frame** says which rows of the partition a `window` aggregate reads:

| Frame | Rows |
|---|---|
| `"all"` | the whole partition (`eventstats`, `INLINE STATS`) |
| `{"rows": [a, b]}` | from the row at distance a to the row at distance b, counted from this one: `[-4, 0]` is the last five; `null` has no limit |
| `{"span": [a, b], "of": term, "edges": "[]"}` | rows whose term is from a to b away from this row's: `["-10m", "0s"]`; `edges` is `[]`, `[)`, `(]` or `()`. Tied rows are in it whatever their order. With `rows` as well, a row must be in both: SPL's `streamstats time_window=10s` is `["-10s", "0s"]` and `[null, 0]` |

`reset` starts the partition again before a row for which `before` is true, and after one for which `after` is.

#### Sequences

`sequence` finds rows in an order:

| Key | Values |
|---|---|
| `steps` | a list of `{"name", "input": plan, "by": [terms], "where": predicate, "times" L, "within" L, "edge", "forbid": true, "ties"}`. One at least is not forbidden, and the `by` of all of them have the same number of terms. A step the query does not name is named by its place: `1`, `2`. `where` reads the step's row, and with `"of"` the steps listed before it, or for a forbidden step all others. A forbidden step has no row, so no `where` may name one, nor the step it is of. A `where` reads a step with `times` as the last of its rows. `times` (1 by default, and never less) stands for that many steps alike, which take their rows in `order` also when `in_order` is false; other rows may lie between them, and `within` with its `edge` limits the time from the first to the last of them. A forbidden step may have its own `ties` |
| `order`, `in_order` | an [order](#keys-order-and-frames) whose first term is a time; and `false` when the steps may come in any order (`true` by default) |
| `reuse` | `false` (default): every step has a row of its own; `true`: one row may fill several steps, but not two of those that `times` stands for, and is in order with itself (Sigma's `temporal`) |
| `ties` | `apart`: tied rows are never in order; `together`: they are in every order; `pick`: the engine breaks each tie once. It breaks ties only: rows of one event, as after an `expand`, keep their own places in `order` |
| `within` **L**, `edge` | the longest time from the first row to the last, or `null`; and `stays` when a time equal to it still counts, else `splits` |
| `until` | `{"input", "by", "edges"}`, its `by` with as many terms as a step's. No such row with the same key may fall between the first row and the last; `edges` (`[]`, `[)`, `(]`, `()`) says whether the first's own place and the last's count as between |
| `settled` | REQUIRED with a forbidden last step. `false`: none has followed in what the run reads. `true`: and `within` has passed since the first row at the end of the run's window; it requires `within`. A time of exactly `within` has passed, whatever `edge` says; where the first row has no distance to that end, it never has |
| `pick` | which occurrences are output |
| key options | of `by` |

An **occurrence** gives a row to every step that is not forbidden, a different one to each unless `reuse` is true, so that `by` keys are equal, every `where` is true, the order holds and `within` holds between any two of its rows that have a distance; a row without a time is beyond none. Two rows are the same row when the same events stand behind them. The first and the last row are those in `order`, also when `in_order` is false: which step they fill says nothing.

A row of a forbidden step rules an occurrence out when it has the same key, its `where` is true and it stands in the step's place. Between two other steps, that is after the last row of the step before it and before the first row of the step after it; with `in_order: false` those two may stand the other way round, and then no row lies between them. As the first step, it is before the first row and within `within` of the last; as the last step, after the last row and within `within` of the first. A row that is one of the occurrence's own does not rule it out.

Rows of steps alike that are tied are in order as `ties` says, so with `apart` they fill no two of them. With `together` they take tied rows once, in the order in which the engine breaks the tie. So the engine decides which of them is the last, the one a `where` reads. A step whose input holds one row twice, as after a `union` or an `expand`, has two rows to take, and gives an occurrence with each.

`pick` is one of:

- `every`: all occurrences;
- `one`: per key, one that the engine picks if there is any;
- `pending`: what a state machine finds that reads rows once, in `order`, tied ones as the engine breaks the tie. It needs `in_order` and no `reuse`: a module where `pick` is `pending`, or has it among its candidates, is refused when `in_order` is `false` or lists it among its candidates, and so with `true` for `reuse`; an `any` there takes no such answer. It counts only the steps that are not forbidden. Each key has at most one unfinished occurrence waiting at each step. For each row, for the steps from the last to the first, a row that matches step i and has an occurrence waiting at step i − 1 that it can extend moves it to step i, replacing the one waiting there; a row that matches the first step then starts a new one. A row may so extend one occurrence and start another. Where a step has one row more than once under a key, the engine picks which of them it reads, at that copy's place; a row that several steps have is read where the first of those steps has it, a forbidden one too. An occurrence that fills its last step is complete and no longer waiting, also when a forbidden step or `until` rules it out; it is output unless one does.

The output row has each step's columns as `name.column`, lists in order when `times` is above 1, and `first` and `last`, the times of its first and last row. A step's own `$x` is `$name.x`, so `$login.id` is the identity of the event behind `login`.

#### Aggregates

`{"name": …, "agg": …, "of": term, "where": predicate, …}`, with `where` limiting the rows it reads. Rows where `of` is `missing` are skipped, except by `first` and `last` with `"skip_missing": false`, which no other aggregate takes. Where an aggregate has an `order`, it is evaluated for each value that `of` gives, `missing` included, and a part of it that fails there fails the run; an empty list under `"elements": "each"` and a row that a box in `of` drops give no value. `row_number`, `rank`, `lag` and `lead` go by the `order` of their `window`, and one of their own is not evaluated. A row that a box in `of`, `where` or `order` [drops](#boxes) is one that this aggregate does not read; it stays in the node and in the other aggregates. A list counts as one value unless `"elements": "each"`, which reads a list that a function made as it is, as the functions of lists do: of `list(list(1, 2))` it reads the one value `[1, 2]`. What the engine picks for `any`, `list` and `set` is an order of the values, for each aggregate on its own: two `any` of one node may give values of different rows. `first` and `last` read the elements of a list in its order.

| `agg` | Value | With no value to read |
|---|---|---|
| `count` | how many rows; with `of`, how many values | 0 |
| `distinct` | how many different values. A count of events is `distinct` of `$id` | 0 |
| `sum`, `avg`, `min`, `max` | as named | `empty`: `"missing"` (default), or [a plain value](#nothing-to-read). They add exactly and round once, so the order of the rows changes nothing. A sum of times is `missing` |
| `stdev`, `variance` | `over`: `sample` or `population`; `one`: what a sample of one value gives, `"missing"` (default) or 0 | `missing` |
| `percentile` | `p`, from 0 to 100, and `method`: `nearest`, `linear` | `missing` |
| `first`, `last` | `of` at the first or last row in `order`. Aggregates of one node with the same `order` and `where` read the same row | `missing` |
| `any` | a value the engine picks | `missing` |
| `list`, `set` | the values, all or without repeats; `max` **L**; `order`, in which `{"element": "value"}` is the value itself; with no `order`, an empty one, or a tie, the engine picks. In a `set` the first of the values that are the same [key](#keys-order-and-frames) stays, where it stands | `empty`: `"list"` (default) or `"missing"` |
| `row_number`, `rank`, `lag`, `lead` | in a `window` only, in its `order`; `lag` and `lead` with `offset`, 1 or more and 1 by default. They count places in the partition, so they read every row of it, whatever its values: `lag` gives `of` at the row `offset` places before, and `missing` where there is no such row, where its `of` is `missing`, and where a box dropped it. So `where` and `skip_missing` are refused on them. A language that skips rows has a `filter` below the node, or takes `last` over a frame | `missing` |

##### Nothing to read

`empty` is what an aggregate gives with no value to read: a number, a text, a boolean or the word `"missing"` on `sum`, `avg`, `min` and `max`, and `"list"` or `"missing"` on `list` and `set`. No other aggregate has it. It is a plain value, not a term or an option: a list, an object or a `null` there is refused, so an [open value](#open-values) is never read as a constant.

Where a profile leaves open what an aggregate of nothing gives, a `map` above the node puts the open value in its place. The node has to say that it read nothing. A `sum` or an `avg` says it with a text, `"empty": "nothing"`, which neither gives otherwise. A `list` or a `set` says it with the empty list it gives by default, unless its `max` is 0. For any other aggregate it is a `count` of 0 with the same `of`, `where` and `elements`, and the same `order` where a box in it may drop a row; that count does not serve a `sum`, which skips values that are no numbers and counts none of them. That the result is `missing` says nothing: so is a sum that does not fit, and every aggregate of a `window` for a row that `missing_key: alone` keeps out.

An aggregate the engine estimates has `"estimate"`, what its vendor says of it: `{"exact_up_to": n}`, `{"close_up_to": n}` when it is close up to n and nothing says how close, `{"rank_within": percent}` on a `percentile`, for a value between the exact percentiles that many points of `p` below and above, `{"side": "low"}` or `"high"` when it can only be too low, or too high, `{"typical": percent}` for an error that is usual and not guaranteed, or `{}`. The value is any that a guarantee allows, and any at all without one. An evaluator gives the exact value, and says that it is an estimate.

### Boxes

A **box** is a part whose answer nobody can compute from the query: a model, a script, a request to a service, a call with no definition, or something the lowering does not support. Its signature says what is known of its answer. A key left out means the worst case, and a lowering MUST leave out what neither a profile row nor this specification vouches for.

A box is the smallest call that cannot be computed, and what surrounds it is lowered as usual. Its `box` is the vendor's name for the call, and `args` are terms in the vendor's order, `[name, term]` where the call names them. A column the call reads is a `field`, also when the vendor's grammar takes its bare name (`iplocation src`); one it only names is a `const`. Arguments the query leaves out are left out. `{"row": true}` is the whole row. It stands where the call stands:

- a function is a term; one with several results gives a map with the vendor's names for them;
- a test, or a rule another rule names and nobody defines, is `{"truth": box}`, the rule's with `{"row": true}`, in a filter over the source;
- a pipeline stage, a macro or a saved search is a plan, also when it seems to add only a column. With `rows: each` or `some` it answers row by row: a row keeps its columns and its events and gains `sets`, of which one that the answer lacks is `missing`, and `some` may leave rows out.

The row that a `drop` drops is the one whose value was asked for. A `session`, a `scan`, a `sequence` or a `path` reads its input as if that row were not there; a `window` whose `reset` it stops for a row leaves out that row alone; an [aggregate](#aggregates) does not read it. In the `where` of a `join` it is the pair, which then does not match.

A table the tenant can list (a lookup, a watchlist) is a `reference`, not a box. A database inside the engine (IP geolocation) is a box that `reads` `outside`.

| Key | Values | Left out |
|---|---|---|
| `why` | `closed`: known, and not computable; `unresolved`: no definition found; `unsupported`: this implementation does not lower it; `dynamic`: the text is built at run time | required |
| `reads` | `args`, `group`, `table`, `outside` | `outside` |
| `same_answer` | `always`, `run`, `never`: whether equal inputs give equal answers, in every run, in one, or not at all. The inputs are the arguments, wherever the call stands and whatever else the row holds; and with `reads` `group` or `table`, the rows it reads too. A box that is a plan and one that is a term or a predicate are never equal inputs, whatever their arguments are: the one answers rows or the columns of a row, the other a value. What a box with `outside` reads there is no input: `always` says that it does not change | `never` |
| `on_failure` | `missing`, and of a plan with `rows: each` or `some` every column of `sets` is; `drop`, which drops the row the call is evaluated for and no other, and makes a term of the alert `missing` ([The alert level](#the-alert-level)); `fail`, which fails the run | any of them |
| `rows` | for a plan: `each` input row gives one row, `some` of them do, `any` table | `any` |
| `sets` | the columns it adds or changes. An answer's other columns are not in the table, except with `rows: any` those that a row of its inputs has | any column |
| `holds` | a predicate on the answer, `{"param": "answer"}`, that is always true. It reads the answer, constants and functions of them, and no row, run, plan, box or open value | nothing |

### Functions

A call names a function of this table and gives its options. A vendor's function that differs from a core function in an option, or on any input, MUST NOT lower to it. It lowers to an expression of core functions that is equal, which its profile gives, or to a box. So a module never names a function its reader does not know.

A function of texts reads an argument as text, and one of numbers reads a text that is a number as that number, both as `cast` does; a `bool` is no number to it. A time, a duration, a map or a list is read from no text: that takes a `cast` or a `parse_json`. A start, a count or an index is a whole number, `1.0` too. An argument that is not what the function takes is `missing`.

A function gives `missing` when an argument is `missing`, and a function of one value gives `missing` for a list of several, or with `"lists": "each"` one flat list of its values for each element, where an element that is itself a list of several gives none, unless the table says otherwise. `coalesce`, `least`, `greatest` and the functions of lists and maps (`list`, `size`, `index_of`, `slice`, `type_of`, `list_*`, `entries`, `get`, `to_json`, `join`) read a list as it is, so `index_of(list("abc"), "b")` looks for an element and gives `missing`; `least` and `greatest` give `missing` where an argument is a list of several.

| Function | Options | Value |
|---|---|---|
| `lower`, `upper` | `case`: `ascii`, `simple`, `full` | `simple`: each character by its simple mapping in `UnicodeData.txt`. `full`: the standard's `toLowercase` and `toUppercase`, with the mappings of `SpecialCasing.txt` that belong to no language. Its one condition, `Final_Sigma`, is read as it is written: a character that is both cased and case-ignorable counts as cased. `lower` is not the folding of a test: it keeps `ſ`, which folds to `s` |
| `length`, `substring` (text, start, count) | `unit`: `byte`, `utf16`, `char`; start from 0 | `substring` cuts at the ends |
| `concat` | `missing`: `"spread"` (default), or the text a missing argument prints | |
| `trim` | `chars`; `side`: `both`, `start`, `end` | without the characters of `chars` at its ends, or without [white space](#predicates) |
| `replace` (text, what, new) | `dialect` and `flags` when `what` is a [pattern](#regular-expressions); `case`; `first`: true for one | with a `dialect`, `$1` and `${name}` in `new` are groups and `$$` is a dollar sign, whatever the vendor writes |
| `capture` (text) | a [`pattern`](#regular-expressions), `dialect`, `flags`, `case`; `group`: a number or name, or `"named"` for a map of all named groups; `no_match`: `missing` (default), `empty`; `all`: true for a list of every match, at most `max` **L** | no match is `missing`, or with `empty` an empty text, for `all` an empty list, and a `max` of 0 finds no match. With `"named"` and `all`, one map for each match. A named group that holds nothing is not in its map, or with `empty` is an empty text there. With `empty` and without `all`, no match is a map of empty texts |
| `split`, `join` (list, separator), `reverse` | | an empty separator cuts nothing: `split` gives the text whole. `join` is `missing` when an element has no text: one that is `missing`, or a list that is not of one value. `reverse` turns the characters round |
| `truncate` | `max` **L**; `unit`; `past`: `cut`, `missing` | the text an engine reads when it stops at a length |
| `cast` | `to`: a type; `on_fail`: `missing` (default), `error`, also where the result does not fit its type; `unit`; `fraction`: `cut` (default), `floor`, `round`, `missing` | `error` fails the run. `unit` is REQUIRED between a number and a time or duration: how much one is. `fraction` says what an `int` does with one. A text is a number when it is an optional sign, digits with an optional point, and an optional exponent, and nothing else: no white space around it. One of digits alone that does not fit an `int` is a `real`. A `real` becomes a time through its shortest decimal form, times `unit`, to the nearest nanosecond |
| `add`, `subtract`, `multiply` | | numbers. A time minus a time is a duration; a time plus or minus a duration a time; a duration times a number a duration |
| `divide`, `modulo` | `result`: `real`, `truncate`, `floor` | dividing by zero is `missing`. A duration by a duration is a number, by a number a duration |
| `abs`, `floor`, `ceil`, `sqrt`, `log`, `exp`, `pow`, `sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2` (y, x) | `base` of `log`, which is e by default; one that is not above 0, or is 1, is refused | `missing` where it is undefined; angles in radians; the nearest `real` ([roots, logarithms and angles](#roots-logarithms-and-angles)) |
| `bit_and`, `bit_or`, `bit_xor` | | of two whole numbers, in 64-bit two's complement; else `missing` |
| `round` | `digits`; `half`: `away`, `even`, `up` | |
| `least`, `greatest` | | of the arguments that are not `missing` |
| `coalesce` | `empty`: true when `""` is skipped too | the first value that is not `missing` |
| `bin` (value) | `width` **L**, of the kind that a [distance](#limits) between two such values has; `origin`: a term of the same type; 0 or the epoch by default | the greatest `origin + k·width` that is at most the value; `missing` where `width` is not above 0. `origin` is read like an argument, also where the value is `missing` |
| `date_diff` (from, to) | `unit`: `second`, `minute`, `hour`, `day`, `week`, `month`, `year`; `count`: `elapsed`, `boundaries`; `zone` | an `int`: whole units passed, or unit boundaries crossed. `boundaries` subtracts the units that the zone's clocks show, so an hour that they skip counts and one that they show twice does not, and clocks put back can make it negative |
| `date_part` | `part`: `year`, `month`, `day`, `hour`, `minute`, `second`, `weekday` (1 is Monday), `yearday`; `zone` | |
| `format_time`, `parse_time` | `format`, in the letters of [dates in a format](#dates-in-a-format); `zone`; `on_fail` of `parse_time` | `parse_time` takes a text |
| `format_number` | `base`: 2, 8, 10 (default), 16; `width`: how many digits stand before the point at least, 1 or more, padded with zeros; `decimals`; `separator` of thousands; `case`; `negative`: `sign`, `complement_32`, `complement_64` | a `real` of any size is written in all its digits, never with an exponent. A zero of either sign has no sign, and a number below 0 keeps its sign also where its `decimals` round it to 0 (`-0.0`). Refused: `width` beside `separator`, and a complement in base 10, which has no digits for one |
| `parse_json`, `to_json` | `on_fail` | `parse_json` fails on what is no JSON text ([RFC 8259](https://www.rfc-editor.org/rfc/rfc8259)), names a key twice in one object, however it is written and however deep the object stands, holds a number beyond the greatest double, or writes half of a surrogate pair without its other half (`"\ud800"`), which is no character. A number of digits alone that does not fit an `int` is a `real`, as in a `cast`. `to_json` writes a value as the [canonical form](#json-form) writes a constant, but with the names of a map in the order of their code points |
| `get` (map or list, key) | | `missing` when there is none. A whole number is a place in a list, from 0, negative from the end, also where a map stands for the list of it; `1.0` is one too. A text is a key of a map, and on a list gives that key of each element. A key of another type finds nothing |
| `list`, `size`, `list_distinct`, `list_sort`, `list_sum`, `list_concat`, `list_zip`, `entries` | | take lists. `list` keeps `missing` out, and so does `list_concat`, one list of the elements of all its arguments; `list_zip` is the list of the first elements, the second elements and so on, as long as the shortest; `list_distinct` keeps the first of the elements that are the same [key](#keys-order-and-frames), in the order of the list: a, b, a gives a, b, and of `1` and `1.0` the one that stands first is shown; `list_sort` is ascending, numbers before texts, so its ends are the least and the greatest; `list_sum` adds exactly and rounds once, as `sum` does, and is `missing` for an empty list and for one with an element that is no number; `entries` gives a map's keys as maps of one key |
| `type_of` | | the name of the value's [type](#values) |
| `index_of` (list or text, value), `slice` (list, start, count) | | from 0; `missing` when the value is not there. A negative start counts from the end, and `slice` cuts at the ends |
| `list_map`, `list_filter` (list) | `as`, and `do`: a term, or `where`: a predicate | |
| `url_decode`, `base64_decode`, `hex_decode` | `on_fail`; `charset`: `UTF-8` (default), `UTF-16LE`, `UTF-16BE`, `ISO-8859-1`; for `url_decode`, `plus`: `keep`, `space`, and `on_fail` may be `keep` | `plus` is REQUIRED: what a `+` becomes. `on_fail: keep` gives a text that fails back unchanged. What fails is in [coded texts](#coded-texts) |
| `hash` | `algorithm`: `md5`, `sha1`, `sha256`, `sha512` | of the text's UTF-8 bytes, in lower-case hexadecimal: [RFC 1321](https://www.rfc-editor.org/rfc/rfc1321) for `md5`, [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) for the others |

#### Roots, logarithms and angles

`sqrt`, `log`, `exp`, `pow`, `stdev` and the functions of angles give a number that often no fraction writes. What they give is the `real` nearest to the exact value, half to even, as if the value were known in all its digits and rounded once. An argument counts with its exact value: a `real` is the fraction it holds, and an `int` is not rounded to a `real` first. A value that rounds past the greatest double is `missing`, and one nearer to 0 than to any other double is 0.

| Function | `missing` for | Exact values, which are given exactly |
|---|---|---|
| `sqrt` | a number below 0 | the root of a square |
| `log` | a number that is not above 0 | the `log` of 1 is 0; with a `base`, of the base's `n`th power it is `n` |
| `exp` | | `exp` of 0 is 1 |
| `pow` (x, y) | a base of 0 with an exponent below 0; a base below 0 with an exponent that is not whole | any base to the power of 0 is 1, also 0. Of two `int`s with an exponent that is not below 0, the result is an `int`, `missing` where it does not fit |
| `sin`, `cos`, `tan` | | of 0: 0, 1 and 0. Every other argument is an angle, however large it is: `sin` of `1e22` is the sine of that number, not of a remainder in fewer digits |
| `asin`, `acos` | a number below -1 or above 1 | `asin` of 0 and `acos` of 1 are 0 |
| `atan` | | of 0 it is 0 |
| `atan2` (y, x) | | the angle of the point (x, y), 0 at x = y = 0. The exact angle is above -π and at most π. A zero has no sign, so `atan2` of 0 and -1 is π |

`stdev` is the root of the exact variance, which is not rounded before.

Engines round `sqrt` so, as IEEE 754 requires, and promise less for the rest: many a neighbour of the nearest double, and some nothing. A lowering owes no box for that last digit. A query whose alert hangs on it (`exp(x) == 2.718281828459045`) may answer otherwise on its engine, and a test that holds a module against an engine compares the results of these functions to within two units in the last place, and a `log` with a `base`, which engines compute as a quotient, to within five. An engine that rounds an `int` past 2^53 to a double before it takes a sine or a root, or that sums squares for a `stdev`, may be further off. That is no matter of the last digit, and the profile says so where it is known.

#### Dates in a format

A `format` is made of these letters. Every other character stands for itself, white space and letter case included. A module whose format has another letter after a `%`, or ends in a single `%`, is refused, and so is a `parse_time` with a letter that only `format_time` takes. A lowering puts a vendor's other letters in a `box`, or builds them from other functions.

| Letters | What `format_time` writes | `parse_time` |
|---|---|---|
| `%Y`, `%y` | the year in four digits; its last two | yes. `%y` is 1969 to 2068, as in POSIX |
| `%m`, `%d`, `%H`, `%M`, `%S` | month, day, hour, minute, second, in two digits | yes |
| `%I`, `%p` | the hour from 01 to 12; `AM` or `PM` | yes |
| `%-m`, `%-d`, `%-H`, `%-I` | the same without a zero before it | yes: one digit, or two where two stand there |
| `%b`, `%B` | the month in English: `Jan`, `January` | yes |
| `%3f`, `%6f`, `%9f` | the fraction of the second in so many digits, the rest cut off | yes |
| `%z` | the offset from UTC, `+hhmm` or `-hhmm`; its seconds are cut off | yes, and `zone` then says nothing |
| `%F`, `%T`, `%R` | `%Y-%m-%d`, `%H:%M:%S`, `%H:%M` | yes |
| `%%` | `%` | yes |
| `%D` | `%m/%d/%y` | no |
| `%e` | the day in two characters, a space before a single digit | no |
| `%a`, `%A` | the day of the week in English: `Mon`, `Monday` | no |
| `%j` | the day of the year in three digits, from 001 | no |
| `%u`, `%w` | the day of the week: 1 to 7 from Monday; 0 to 6 from Sunday | no |
| `%U`, `%W` | the week of the year in two digits, from the first Sunday or the first Monday; the days before it are in week 00 | no |

`parse_time` reads a text the way `format_time` writes one, from its first character to its last: each number has its full width in the digits 0 to 9, and each name is written as in the table. It does not go back: `%-d` takes a second digit wherever there is one. It fails

- where the text has something else, or more, or less;
- where a part has no such value: month 13, day 31 of a month with 30, second 60, hour 0 for `%I`, an offset of 24 hours or 60 minutes;
- where two parts disagree: a letter that stands twice with two values, `%y` beside another `%Y`, `%I` or `%p` beside another `%H`;
- where the time does not fit 64 bits of nanoseconds.

A part that the format does not have is that of 1970-01-01T00:00:00, `%I` without `%p` is before noon, and `%p` without an hour is midnight or noon. A lowering MUST NOT rest on this where its vendor fills in something else, such as this year.

A language that reads more loosely (one digit for two, any letter case, white space left out) reads texts that `parse_time` does not. Its lowering writes the looser letters (`%-d`), or says that the rest is open.

#### Coded texts

- **`base64_decode`** reads [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) section 4: its 64 characters, in groups of four, the last one filled with `=`. The bits that the last character has beyond the last byte are ignored. Missing `=`, white space, a line break, and the `-` and `_` of the URL alphabet fail. A language that takes them removes or replaces them first.
- **`hex_decode`** reads two hexadecimal digits for each byte, in either letter case, and nothing between them.
- **`url_decode`** reads `%` and two hexadecimal digits, in either letter case, as one byte ([RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) section 2.1), and every other character as its own bytes in UTF-8. A `%` without two such digits after it fails.

The bytes are then read in `charset`. No bytes are dropped or replaced: what is no text in the charset fails. That is an ill-formed sequence in `UTF-8` ([RFC 3629](https://www.rfc-editor.org/rfc/rfc3629)), and an odd number of bytes or a surrogate without its other half in `UTF-16LE` and `UTF-16BE`. In `ISO-8859-1` each byte is the character with its number, so nothing fails. A byte order mark is a character like any other. A charset with another name is refused: a lowering puts it in a `box`.

### The alert level

`alert` says when the plan `main` runs and what its rows raise. `main` is the query as the platform sends it to its engine: a limit the engine applies to rows is a `keep` in it, and a limit the platform applies to alerts is `cap`. How the parts act from run to run is [the alert model](backtest.md#the-alert-model) of the backtest.

| Key | Values |
|---|---|
| `schedule` | `{"every" L or "times", "begins", "ends", "lookback" L, "delay" L, "snap" L, "edges", "reruns": [L]}`, or `{"stream": true, "lookback" L, "delay" L, "edges"}`: a run at the arrival of each event of its sources |
| `times` | a list of `{"in", "text", "zone", "start"}`: the calendar a scheduled rule runs by |
| `active` | `[{"days" or "dates", "from", "to", "zone"}]`: the hours outside which no run alerts |
| `unit` | what one alert is made of: `run`, all rows of the run; `row`, one row; `event`, the rows that the same events stand behind; or `group` with `group_by`: terms, the rows that are equal in these |
| `trigger` | `{"op", "count" L}` on the number of the group's rows with `unit: group`, and of all of the run's rows with any other; `op` is `gt`, `ge`, `lt`, `le`, `eq` or `ne` |
| `cap` | `{"n" L, "order", "past"}`: at most n alerts per run. Past it, the others are lost (`drop`), wait for a later run (`fold`), or are raised as one more alert, which holds the rest (`rest`) or the whole result (`all`, Sentinel's) and is not counted in n. With `per` **L** it is n in each such period, counted from the epoch, and not per run |
| `dedup` | `{"by": "events" or terms, "for" L or null}`: an alert with the same events, or values, as an earlier one, of this run or another, is not raised again; or `{"open_for" L, "at_most" L, "by"}`: matches join an open alert until `open_for` passes without one, or `at_most` since it opened |
| `consumes` | `{"per": terms}`: once an alert is raised for a key, later runs do not read that key's rows up to the alert's last event (Elastic's threshold rules) |
| `suppression` | `{"for" L, "by": terms, "missing_key", "what": "alert" or "notification"}`. As in a node, `missing_key` is required where `by` has a term |
| `guardrails` | a list of `{"n" L, "per" L, "of"}`: more alerts than this, or more rows of the plan `of`, turn the rule off |
| `payload` | `[name, term]` pairs over an alert's rows, each giving their different values: entities, titles, severities, custom details. One value stands by itself, and several are a list, whose order says nothing. Their names come from the profile, and entities of one kind are numbered in the rule's order (`Account.1.FullName`). A field the platform cannot reach from those rows (one that was not grouped by) reads `missing` |

A run at time t has `now` = t, `end` = t − `delay` and `start` = `end` − `lookback`, each cut down to a multiple of `snap`. It reads rows whose `clock` is between them, of events that had arrived by t; `edges` says whether the ends belong to it, `[)` by default. Each of `reruns` is a second run with the same `start` and `end`, that much later, which sees what has arrived since (Google SecOps). A trace names the first runs only, and the others follow each of them, also after its `now`.

**Calendars.** A rule that runs at the times of a calendar and not after a fixed interval says so in `times`, and MUST NOT be written as an `every`: `*/45 * * * *` runs at `:00` and `:45`, so its runs are 45 and 15 minutes apart. A schedule MUST have exactly one of `every`, `times` and `stream`, and MUST have `lookback` unless it is a `stream`. The rule runs at every time that one of the list gives.

- `text` is the expression as the platform receives it. The canonical form keeps it as written, so two expressions for the same times (`*/60` and `0`) make two modules.
- `in` is its grammar: `cron` (five fields, Splunk's), `quartz` (six or seven, Graylog's) or `rrule` (RFC 5545's recurrence rule, Datadog's). It is never open.
- `zone` is the time zone its times are in. It MAY be an open value, whose `example` is a name, where nothing in the rule says which (Splunk reads a cron in its search head's).
- `start` is the first time an `rrule` may give, and MAY be left out: the platform then counts from when the rule was enabled. It is a time on the clock of `zone` (`2026-01-01T09:00:00`), so unlike every other time of a module it has no offset. A `cron` or a `quartz` MUST NOT have one.

The run times come from the trace, so nothing in what a module means reads `every`, `times`, `begins` or `ends`: whoever makes the trace works them out, with the changes of a zone's clocks as [backtest.md](backtest.md#schedules-and-runs) has them. A checker therefore does not read `text`, and a well-formed module may hold an expression that its platform refuses.

`begins` and `ends` are the times before and after which the rule has no runs (CrowdStrike's `schedule.start` and `schedule.end`). Either MAY be left out, and a `stream` MUST NOT have them.

**Hours.** Each item of `active` names days and a part of them, on the clock of its `zone`, and a run alerts when its time is in any. `days` are days of the week, 1 for Monday to 7 for Sunday; `dates` are days of the month, 1 to 31 or `"last"`, for the last one (Exabeam's `MONTHLY`). An item MUST have exactly one of the two. `from` and `to` are times of day, `HH:MM` from `00:00` to `23:59`; `from` belongs to the hours and `to` does not. Hours that end no later than they start go on into the next day, and belong to the day they start on. A date that a month does not have is no day of it.

A `stream` rule runs at the arrival of each event that a `source` or `alerts` node of its module names, whatever filters stand above that node, with t that instant and `edges` `[]` by default, and raises only rows that have the new event behind them. An event of any other source starts no run, so it cannot raise an alert whose trigger holds of no rows, nor let a waiting one out. Without `lookback` its `start` is `missing` and it reads all that came before. A threshold over a sliding window (Datadog's) is a `group` over the rows of such a run, with the window as `lookback`.

The parts act in this order: `consumes`, `unit` and `trigger`, `dedup`, `suppression`, `cap`, `guardrails`. A table has no order, so where `dedup` or `suppression` lets one of several alerts of the same run through, the engine picks which. For the same reason an alert of several rows is known by one of them, which the engine picks once: the terms of `consumes`, `dedup` and `suppression` and the `order` of `cap` all read that row. A setting that both stops the query and limits its alerts (Elastic's `max_signals`) is written in both places, in `main` with the number the platform sends its engine, which may be another (`max_signals + 1`). A default that a stated limit replaces is not written. Alerts a platform adds beside the rule's own (Elastic's building blocks) are not part of a module. Where a vendor does not say whether its `now()` is t or the end of the window, the term is open between them. A query with no rule around it has `"alert": null`, reads all that has arrived, and `start` is `missing`.

**From run to run.** A run reads what the runs before it left. These rules say what that is:

- An alert is raised when it has passed every part, on its own or inside the one more alert of a `cap`. Only then does it count as an earlier alert for `dedup`, `suppression` and `consumes`, and only then does it open an alert for `open_for`. One that a part drops leaves nothing, so a later run may raise it. Within a run the order of the parts decides: `dedup` compares an alert with the others it let through, also with one that `suppression` or `cap` drops after it.
- An alert that waits (`fold`) has not been raised, but one of a later run that is the same for `dedup` is not raised beside it. The run that looks at it again does not apply its `dedup` to it. `suppression` looks at it before that run's own alerts. `cap` ranks it together with them, so an alert that its `order` puts first, or the engine without one, may be raised before it. Outside the rule's hours it goes on waiting.
- Of an alert at t, `for` of a `dedup` or a `suppression` ends at t + `for`, and an alert at that instant is raised. A match at that distance after the last one still joins an open alert, and so does one `at_most` after it opened.
- A `suppression` with no terms is the whole rule's and is decided for a run: all of its alerts are raised, or none. With terms, two alerts of one run share a key as two of different runs do. An alert that `missing_key: alone` leaves without a key is never held back, and one that `drop` leaves without is never raised.
- The one more alert of a `cap` is not counted in its n, with `per` neither. It is one alert for a `guardrail`.
- A `guardrail` looks at the time from `per` before a run, without that instant, up to the run itself. The run that crosses it still raises its alerts, and no run follows. Rows of a plan `of` that fails count as none. In a run that an event starts, a plan `of` counts the rows with that event behind them, as the alerts do, so that an event does not count again in the run of each later one.
- A run that fails leaves what the run before it left.

### Meaning

A module means a function from a trace and an environment to alerts:

1. Each run fixes `now`, `start` and `end`, and sees the events that had arrived.
2. A plan node's table is computed from its inputs' tables as [Plans](#plans) says, and `ref` is the table of the plan it names. A plan listed in `once` is evaluated once per run, and every `ref` reads that table; in any other plan, engine picks and boxes may differ between two `ref`s.
3. The alert level turns the tables of `main`, run by run, into alerts.

When any part fails the run (`past: fail`, `on_fail: error`), the run gives no rows and raises no alert, also with a trigger that no rows meet (`lt` 1): a query that failed has not found nothing. A part fails the run whatever the parts beside it give, so an `all` with a part that is false and one that fails is a failure, and so is one with a part that drops the row and one that fails, whichever is written first: the order of an `all` or an `any` never matters. Only what is not evaluated cannot fail: a case of `choose` after the one taken, the plan of an `apply` with no rows to run for, and the alert's own terms where no alert reads them.

The alert's own terms have no row of a plan to drop, so one that a `drop` stops is `missing`, and the alert stays. `group_by` is over the rows of `main`, so there the row is dropped. One that fails in `consumes`, `dedup`, `suppression` or `cap` fails the run: no alert is held back, or let through, by a key nobody could compute. The first three are read for each alert a run finds and each that waited for it, before any of them acts; `consumes` also for each event the run could read, once the rule has raised an alert; and `cap` its `order` only when there are more alerts than it lets through. A `suppression` of notifications reads none. What a later run compares with is what these terms gave in the run that raised the alert. `payload` says what an alert shows and not whether there is one, so a term that fails there is `missing`: a query that fails when a column cannot be computed has that column in `main`.

### Three readings

Every consumer needs three facts that follow from a module. They are defined here so that all consumers agree, and are computed, never stored.

**Provenance** is the events behind a row. A `source` row has its event. `filter`, `map`, `expand`, `hop`, `union`, `keep`, `session` and `write` keep their input row's. A `group` row has those of all rows in the group. A `window` row has its own; its aggregates have those of its frame. A `scan` row has its own and those of the rows that set its state. A `join`, `sequence`, `path` or `apply` row has those of the rows it combines, and a `semi` or `anti` row only its left row's. `values`, `reference` and `fill` rows have none, and a box's row any of its inputs'.

**Lineage** is where a column came from: a set of source columns, and the calls and spans on the way. It follows `map` terms, aggregates, renames and both sides of a join, through `ref` and `apply`. The value of `first`, `last`, `min`, `max`, `any`, `lag` and `lead` comes from one row, and of the others from all.

**Position** is what a filter, or a step, means for an alert. It is the list of what the part stands under on the way from `main`, outermost first:

| Stands under | The part's rows | Where |
|---|---|---|
| `branch` | are one of several ways to an alert | an input of a `union` with others; both sides of a `full` join |
| `optional` | add to rows that are there without them | the right of a `left` join, the left of a `right` one, the plan of an `apply` with `kind: left`, an aggregate's `where`, a `scalar`, a `fill`'s input, the input of a `group` without keys whose `on_empty` is or may be `row`, an input of a box whose `rows` is not `each` or `some` |
| `forbidden` | stop an alert | the right of an `anti` join, a forbidden step, `until` |

When a filter's position is empty, no row of `main` is there without a row that passed it: were its predicate always false, `main` would have no rows. A position that is not empty promises nothing either way: a filter on the right of a `left` join is `optional`, also when a later filter asks for the columns it adds. A rule whose `trigger` holds of no rows (`lt`, or `eq` 0) alerts without any, so position says nothing of those alerts. Every other node adds nothing: a filter below a `group` or on a sequence's step is as strict as one above it. A plan that several `ref`s name has one position for each.

A test's **missing outcome in place** is what happens to a filter's row when the value it tests is missing. Evaluate the filter's predicate, or the conjunct of its outermost `all` that holds the test, with what the test then gives: its `both_missing` if a value it compares with is missing too; what a test of no `values` gives, which never asks for `missing`; and its `missing` otherwise. Inside a `some` or `every`, the value is missing in one element. Every other test and every open value may turn out any way, each whatever the others do. If the result is always `true` the conjunct keeps the row, if it is never `true` the row is dropped, and when it depends it is neither. A test that is not in a filter's predicate has no such outcome.

### Lowering

Lowering takes the query's text, its language's profile, and a **context**: the rule's platform block, the definitions of macros, functions, saved searches and parsers, and what is known of the sources' columns (types, index mappings). A column whose type is not known, where the type changes the result, gives an open value.

**Exclusions.** The context also holds the [exclusions](exclusions.md) that apply, for one tenant and date. The module is that of the rule as deployed: the filter stands where the platform puts it, below the rule's groups and sequences or above `main`'s last node, on a missing event's step (`forbid`, `until`) as on any other. Such a filter has `"from": "rule"`. It, and the part of its predicate that one entry gives, name the entry in `via` (`{"name": "exclusion::build-agents", "definition": "rule"}`, or `"workspace"` for an entry of a file), and have no `at`, since the query's text does not hold them. The canonical form leaves `via` out, so an entry means what the same filter in the query would. Lowered with no entries, the module is the rule before exclusions, and a tool compares the two.

Macros, functions, saved searches and parsers are expanded first, and the expansion is kept in `via`. A text in another language (`KQL("…")`, a regex, a Grok pattern) is read by that language's rules. A pattern that [is not read](#regular-expressions) is a box, `why: unsupported`. A name with no definition is a box, `why: unresolved`. Only when the rule lacks a part its type needs is `main` itself such a box, over the source.

Six rules settle what a query's text leaves to the reader:

- A chain of one connective is one flat `all` or `any`, whatever its parentheses. A list the query writes with one operator (`in (a, b)`, `field:(a or b)`) is one test with several `values`.
- A condition that joins inputs (YARA-L's `events`, a `where` over a cross join) is taken apart: what reads one input is a `filter` below the join, in the order written; an equality between two is `on`; the rest is `where`. That an input exists (`$e` in a YARA-L condition) is what an inner join already says.
- A stage that tests nothing (`search *`) is a filter on `{"lit": true}`. A leading `(?i)` in a pattern is its `case`.
- A subscript with a text (`x["k"]`) is a `get`; on a list of key and value pairs (UDM labels) a `list_filter` on the key.
- A language that reads an absent field as a value of its type has one `map` for all columns the query reads, directly above the source, or above the `expand`s that stand for its list fields; and one again above a node that makes values missing (an outer join, `lag`). What it reads for an absent list that is not expanded is the profile's to say.
- The vendor's published schema of its own tables is part of the profile. Any other field's type or mapping is known only when the context has it, and what the lowering used of the context is listed in `context`.

#### Profiles

A language's **profile** is its lowering written down: one row per operator, function and option, with its source, and whether it is `documented`, `measured` on the vendor's engine, or `open`. It names the limits a module carries and the `id`s of its open values. A profile MUST answer, for each:

1. **Letter case** of every string operator, and of keys.
2. **Missing**: what each test (written plain and negated), function, aggregate and key does with it, and whether the connectives are two-valued, for each grammar the language has.
3. **Lists**: what each test, function and key does with several values, and whether several reads of one list field see the same element. If they do, an `expand` stands below the tests.
4. **Conversion**: whether values have types, what is compared when a literal's type and the column's differ, and what a failed conversion gives.
5. **Order**: what rows are ordered by where it matters, and who breaks ties.
6. **Limits**: rows, groups, bytes, steps and time, and what happens past each.
7. **Time**: which clock a run selects on, what `now()` is, bin origin, window edges and grid, time zone.
8. **Empty input**: which aggregates still give a row.
9. **Words**: how the engine cuts text for word tests.
10. **Fields** whose index mapping changes their value or how they match, the names of the four own columns, and the published tables' schemas.

### JSON form

A module is one JSON object, in which no object names a key twice and every whole number fits an `int`. [`mir.1.0.schema.json`](../schemas/mir.1.0.schema.json) says which keys each node takes and which it requires:

```json
{
  "mir": "1.0",
  "language": "kql",
  "profile": "kql/1",
  "plans": {
    "main": {
      "node": "filter",
      "input": { "node": "source", "name": "SecurityEvent" },
      "where": {
        "test": { "field": "Account" }, "op": "word", "tokenizer": "letters_digits", "part": "whole",
        "values": [{ "const": "admin" }], "case": "simple", "negated": true, "missing": true
      }
    }
  },
  "alert": null
}
```

- `once`: names of plans evaluated once. `tokenizers`: names to patterns of one word. `context`: what the lowering read besides the query, as names. `bounds`: [limits no node can state](#limits). Plans MUST NOT refer to themselves, directly or not.
- What a term names MUST be given where the term stands: a `param` by an `apply` (to its plan), a `scalar` or a box's `holds`; an `element` by a list function, `some`, `every`, or the order of a `list` or `set`; a side by the `where` of a join, or of a step. A plan that a `ref` names is given what is given at the `ref`, but one in `once` is evaluated by itself, and `main` and the plan a guardrail counts stand alone: nothing is given to them.
- `"at": [start, end]` on any node, predicate or term is its span, in bytes of the query's text. `"via"` lists the expansions around it, outermost first: `{"name", "at", "definition"}`. `"written"` MAY hold the operator as written.
- The **canonical form** leaves out `at`, `via`, `written`, `reason`, and every key that holds the default that [Defaults](#defaults--overrides) gives it. Keys that are names (of plans, of tokenizers, the `names` of a join) and what a constant holds (`const`, `example`, the `empty` of an aggregate) are kept whatever they are. It is serialised by RFC 8785, except that a number keeps its type and its value, which RFC 8785's doubles would not: an `int` is written in all its digits, and a `real` always with a fraction or an exponent (`1.0`), and `-0.0` with its sign. Two modules are the same when their canonical forms are.
- Every open value and every bound MUST say why it is there, in `reason`, wherever a module is written down: one that does not is refused. The canonical form has no `reason`, so that of a module with an open value or a bound is a text to compare, hash or cache, and not one to read back as a module.
- A printed form for people is not normative.

A trace is `{"now": time, "runs": [time], "events": [{"id", "source", "time", "arrived", "fields"}]}`; `arrived` is `time` when left out. `runs` are the times at which a scheduled rule runs, in order and none after `now`; left out, it runs once, at `now`. A `stream` rule and a query with no rule around it do not read them. In a trace and an environment, `{"type": "time", "value": …}` is a value of a type JSON does not have, with the types of a constant; in a module such an object is a map like any other. An alert that an `alerts` node reads is an event with the source `alerts:` and the rule's name. An environment is one JSON object, every key optional:

| Key | Holds |
|---|---|
| `references` | the rows of each `reference`, by name |
| `boxes` | the answers of each box, by name: `{"cases": [{"args": […], "gives": v}], "else": v}`. An argument that JSON has no type for is the text it shows, with its type or without. A plan box with `rows: each` or `some` answers with a map of its `sets`, or `null` for a row it leaves out; with `rows: each`, which leaves none out, `null` is an answer that is `missing`, and so are the columns of `sets`. One with `rows: any` answers with a list of rows, and `null` is a table without rows. Without a case or an `else`, there is no answer |
| `open` | the answer of each open value, by `id`: the number of a candidate from 0, or `{"value": v}` for `any` |
| `pick` | whom the engine picks among tied or unordered rows: `first`, `last`, or a number that seeds a shuffle. `first` and `last` go by the order of the trace, or of the rows a `values` or a reference table writes. Of rows that a node makes, neither name says which is meant: an evaluator reads them in an order of its own, and a case that needs one states it in an `order` |

The schema gives both under `$defs`. [`scripts/mir_reference.py`](../scripts/mir_reference.py) checks a module against this spec and runs it on such files. It is written to be read beside this text, and where the two differ, the text wins and the script has a bug.

## Verification

A wrong MIR is a wrong answer in every tool that reads it, and nothing downstream can notice. opentide's implementation MUST therefore be proved, in full, in [Verus](https://github.com/verus-lang/verus), against the one formal definition below. Another implementation MAY be held to this spec by the fixtures alone, and MUST NOT call itself verified. The reasons, and what was tried, are in [RFC 0045](../rfcs/0045-detection-mir.md#9-formal-verification).

### The formal definition

The meaning of a module is written once, as Verus `spec` functions in the crate `opentide-semantics`. It holds specifications and lemmas only, and depends on nothing but Verus's library, so no change to an implementation can change what is proved about it. Every other specification that speaks of what a query means MUST use these names and MUST NOT define its own.

```rust
/// Every rule of this spec for a module that is not in its types: what the schema requires, and what `check` adds.
pub open spec fn well_formed(m: Module) -> bool;

/// The answers `e` gives are within each box's signature. An open value always takes a candidate, and an engine pick is
/// always one order of the rows that are tied, whatever `e` holds.
pub open spec fn admits(m: Module, e: Env) -> bool;
/// `e` gives every answer that `given`, an environment file, gives.
pub open spec fn extends(e: Env, given: PartialEnv) -> bool;
/// An environment file for a trace: where it says whom the engine picks, the events are in the order of the trace.
pub open spec fn over(given: PartialEnv, t: Trace) -> PartialEnv;

/// `Err` when it drops the row, fails the run or turns the rule off.
pub open spec fn eval_term(m: Module, x: Term, e: Env, run: Run, at: Scope) -> Result<Value, Stop>;
pub open spec fn eval_pred(m: Module, p: Predicate, e: Env, run: Run, at: Scope) -> Result<Truth, Stop>;
pub open spec fn runs(m: Module, t: Trace, e: Env) -> Seq<Run>;                           // a run holds the events it sees
pub open spec fn rows(m: Module, p: Plan, e: Env, run: Run) -> Multiset<Tuple>;           // a row, and the events behind it
pub open spec fn meaning(m: Module, t: Trace, e: Env) -> Multiset<Alert>;                 // an alert holds its run's time, not its run

pub open spec fn position(m: Module, at: At)    -> ISet<Seq<Role>>;                       // one for each way from `main`
// These three are `None` when a box reads `outside`.
pub open spec fn lineage(m: Module, column: Name) -> Option<ISet<Source>>;
pub open spec fn decides(m: Module) -> Option<ISet<Source>>;                              // what the number and times of the alerts, and their rows, depend on
pub open spec fn reads(m: Module) -> Option<ISet<Source>>;                                // `decides`, and the lineage of every value an alert shows

pub open spec fn read_json(text: Text) -> Option<Json>;                                   // RFC 8259
pub open spec fn module_of(j: Json) -> Option<Module>;                                    // the schema, with every default filled in, and no `reason` asked for
pub open spec fn explained(j: Json) -> bool;                                              // every open value and every bound has its `reason`
pub open spec fn canonical(j: Json) -> Json;
pub open spec fn json_text(j: Json) -> Text;
```

- A `Module` holds what has a meaning: no `at`, `via`, `written` or `reason`, and no key left out. So two modules with one canonical form are one `Module`, and that the canonical form keeps the meaning is a theorem about `module_of`.
- A function whose kernel nobody has defined yet is a named function without a definition. `evaluate` MUST refuse it by name, so no answer rests on one. There is none at present.
- An `Env` is total: it answers every reference table, box, open value and pick, so `meaning` always has a value. What an environment file leaves out is a `PartialEnv`, and a claim made with one MUST hold for every `Env` that `admits` allows and that `extends` it.
- Each `spec` function MUST quote the sentences of this spec that it writes down. Where the two differ, this text wins, and the function has a bug.
- The arithmetic of `real` is IEEE 754's: a sum, a difference, a product or a quotient is computed exactly and rounded once to the nearest double, half to even, and one beyond the greatest double is `missing`. So is the total of an aggregate, which therefore does not depend on the order of its rows. An `int` among `real`s counts with its exact value. What a [root, a logarithm or an angle](#roots-logarithms-and-angles) gives is defined by fractions: a test accepts fractions that are at most the value and fractions that are at least the value, some of either are as close as one likes, and the result is the double to which one of each round. The test compares powers. `(1 + x/n)^n` is at most the exponential of `x`, and `1 / (1 - x/n)^n` at least it, when `n` is greater than `|x|`. For an angle it is a power of the complex number `1 + ix/n`, which is taken to be within `x²/n` of the point at the angle `x`. No series and no value of π is used. It is proved that two different doubles never come of one value. A value that lies half way between two doubles is a fraction, and is compared as one.
- `admits` MUST be proved to hold for some `Env`, for every well-formed module. A `holds` that no value meets says nothing. Otherwise "for every admitted environment" could be true of nothing.

An **alert** of `meaning` is what a consumer sees: the time of its run, its rows without the module's own columns, the identities of the events behind each, and its payload. A column of a row that is `missing` is one that is not there, and the order of the columns says nothing. It does not hold the run, which has every event it saw, so two alerts are equal when they show the same. A run that an event starts goes by that event and not by a number, so an event that nothing reads changes no other run.

`lineage`, `decides` and `reads` are sets of `Source`s. A **`Source`** is the name of a source, and what is taken of its events: that they are there (their identities, number and times), one column, or the whole row. Two traces **agree** on such a set when they have the same times, and the same events, in one order, of each source it names, with the same identity, source, `time` and `arrived`, and the same in every column it names of that source, or in the whole row. A set MUST name every source that a `source` or `alerts` node of the module names, with its events: how many there are may decide, also when no column does.

- They hold what is asked of a source, node by node, from `main` down: a `filter` asks for what is asked of it and what its predicate reads, a `map` for what its terms read and not for the columns it sets, a `group` for what its keys and aggregates read. `decides` starts from no column but those the parts of the alert read, `lineage` of a column from that column, and `reads` from every column and the payload. So the lineage of a column holds what decides that its row is there.
- They MAY hold more than is needed, and a definition that holds less may replace this one once M6 is proved of it. Today a `box`, `path`, `scan`, `session`, `sequence`, `expand` and `fill` ask for the whole row of their inputs, and a `filter` does not yet say which events of a source are left out. What needs that (RFC 0047's kinds) states it as a requirement, not as something proved.

### What is proved

Each row is a theorem that a function of `opentide-mir` MUST carry as its contract. A name may change, a guarantee may not.

| # | Function | Guarantee |
|---|---|---|
| M1 | `read` | Gives a module exactly when the text is the JSON form of a well-formed one that is `explained` and nests no deeper than the stated limit, and then that module. Otherwise it gives at least one problem, each with a place in the text |
| M2 | `write` | What it writes is the module's JSON form, as `json_text` writes it, and `read` gives the same module back |
| M3 | `check` | Accepts a module exactly when it is `well_formed` |
| M4 | `canonical_text` | Is the `json_text` of `canonical` of the module's JSON; `canonical` of a canonical form is itself; two texts are equal exactly when the two canonical forms are; and `module_of` gives the same `Module` for a module's JSON and its canonical form, so both have the same `meaning`, for every trace and environment |
| M5 | `provenance` | The events it allows behind a node's rows contain those that `rows` puts there |
| M6 | `lineage`, `decides`, `reads` | Give what the definitions of the same name give. And the definitions are right, for every admitted `Env`: two traces that agree on `reads(m)` have the same `meaning`; leaving out the events that `reads(m)` does not speak of leaves it the same; and two that agree on `decides(m)` and on the lineage of a column have the same alerts with the same values in that column, whatever the others hold |
| M7 | `position` | Gives every position, or says that there are too many. And the definition is right: where a filter's position is empty and its predicate is true of no row, `main` has no rows |
| M8 | `missing_in_place` | Says that a row stays, or goes, only if it does for every outcome of the other tests; and says "depends" only if two outcomes differ |
| M9 | `evaluate` | An answer it gives is the `meaning` for every admitted `Env` that extends the one given [for the trace](#the-formal-definition). Otherwise it [names what it lacks](#what-evaluate-lacks), and never that the module is not well-formed |
| M10 | each lowering | Any text that parses gives a `well_formed` module whose spans lie inside the text, with every `and`, `or` and `not` as written, and a box for each part it does not lower |
| M11 | each lowering | The module's `meaning` is what the language's own semantics gives the query, under [RFC 0040](../rfcs/0040-query-contracts.md#16-implementation) |

```rust
fn read(text: &str) -> (r: Result<Module, Vec<Problem>>)
    ensures
        r matches Ok(m) ==> read_json(text@) == Some(m.json()) && module_of(m.json()) == Some(m@) && well_formed(m@)
            && depth(m.json()) <= DEEPEST,
        r matches Err(ps) ==> ps@.len() > 0 && !(read_json(text@) matches Some(j) && depth(j) <= DEEPEST
            && module_of(j) matches Some(m) && well_formed(m));

fn evaluate(m: &Module, t: &Trace, given: &Environment) -> (r: Result<Vec<Alert>, Lacks>)
    requires well_formed(m@), well_formed_trace(t@),
    ensures
        r matches Ok(alerts) ==> forall|e: Env| admits(m@, e) && extends(e, over(given@, t@)) ==>
            #[trigger] meaning(m@, t@, e) == alerts@.to_multiset(),
        r matches Err(lacks) ==> asked(m@, given@, lacks@);

proof fn position_is_strict(m: Module, at: At, e: Env, run: Run)
    requires well_formed(m), position(m, at).contains(Seq::empty()), never_true(m, at, e, run),   // the filter's predicate, of any row
    ensures rows(m, main(m), e, run).len() == 0;
```

### What `evaluate` lacks

An evaluation that gives no answer MUST name one thing that it lacks. M9 proves this of what it names:

| It names | What is proved |
|---|---|
| an open value, by its `id` | The module has it. Where it is said to have no answer, the environment gives none. Where its answer is said not to fit, the environment gives one; that this one does not fit is not proved. An open order is named only when it has no candidates, because then no answer says how it places a row |
| a box, by its name | The module has a box of this name, and the environment has no answer for some arguments of it. That these are the arguments it was asked for is not proved |
| a reference table, by its name | The module reads it, and the environment has none |
| whom the engine picks, or that an estimate is taken as exact | The environment does not say. That the module depends on it is not proved: a pick may be named where every pick gives the same alerts |
| a zone | The time zone database has no zone of this name. That the module asks for it is not proved |
| a pattern | Nothing of this pattern in its own dialect |
| a function, a depth, the budget, a number or a time past its type | Nothing: these are limits of the evaluator and no part of an environment |

M9 does not say that the answer depends on what is named, or that an evaluation with everything given answers. To say the first, a second definition would be needed, of what a meaning depends on. The second would be false: an evaluation can still pass a limit that no environment lifts, such as the budget, a depth or 64 bits. The guarantee is enough without them, because a refusal that was not needed gives no answer, and so never a wrong one.

That it answers is tested instead: `evaluate` MUST answer each [fixture](#examples), with every open value answered as the fixture says, whomever the engine picks where the fixture does not say, and an estimate taken as exact. The one exception is a function that has no proved kernel yet ([rule 5](#in-full)).

### In full

"In full" is a rule for the whole of `opentide-mir`, not for chosen functions:

1. **Every function.** Every executable function is checked by Verus, the reader and writer of JSON included, and every one that is public has a contract. The crate MUST NOT hold a file or function that is left out, with or without a reason. Tests are the one exception.
2. **No escape.** No `assume`, `admit`, `external_body`, `external` or `assume_specification`, and no `unsafe`. Its dependencies are Verus's library, crates that meet these same rules, and the modules that hold what is trusted ([below](#what-is-trusted)).
3. **Always an answer.** Every function ends and none panics, overflows or exhausts the stack, for any input. An evaluation takes a budget of steps, which a caller MAY set and which has a default, and says when it is spent; what it makes counts as steps too, so a small module can't fill the memory. What an evaluation makes, copies and compares counts by its size, and the memory it holds at one time has a limit too, which is the budget's: past either, the budget is spent. Plans, terms and tests that nest deeper than the stack holds, through a `ref` too, are refused by name, and so is a list or a map that does: a `scan` can put a list inside another for each event. Neither limit changes a result: there is the `meaning`, or there is none.
4. **One answer.** The same input gives the same output, byte for byte.
5. **From the first commit.** Code whose proof is not done does not merge. A function of this spec whose proved kernel does not exist yet (a root or a logarithm) is refused by `evaluate` by name, and MUST NOT be answered by unproved code.

CI MUST check rules 1 and 2 on every change, and MUST check on a schedule that a changed operator in proved code makes a proof or a test fail.

### What is trusted

A proof is worth what it stands on. This list is complete, and a verified implementation MUST publish it:

- **the tools:** Verus, the solver it runs, the Rust compiler, and Verus's specifications of the standard library. A function of the standard library that Verus does not specify (`char::from_u32`) MAY be given one that says what its documentation says, in one module outside the crate;
- **real numbers:** that the standard library reads and prints doubles as IEEE 754 says. Adding, multiplying, dividing and comparing them is proved with whole numbers. The calls are in one module, outside the crate;
- **Unicode's tables:** that they are the files of the Unicode Character Database. They are data, in one crate outside this one; what looks a character up in them is proved;
- **the time zone database:** that the file embedded for a name is the one the IANA database publishes for it. It is handed out by one module outside the crate. Reading it is proved;
- **the definition itself:** that `opentide-semantics` says what this text says. It is held by the sentences it quotes, by review, and by its tests: `evaluate` is proved equal to `meaning`, so running it on every fixture, and against `mir_reference.py` on generated modules, tests the definition. Where they differ this text decides, and the difference becomes a fixture;
- **the vendors:** that a language's profile says what its engine does. That is measured, never proved.

## Relationships

- [RFC 0045](../rfcs/0045-detection-mir.md): the accepted proposal, its alternatives and its evidence
- [backtest.md](backtest.md#the-alert-model): how schedules, triggers, deduplication, suppression and caps act from run to run
- [platforms/index.md](platforms/index.md): the rule block each platform's schedule, trigger and entities are lowered from
- [languages/](languages/): the grammar of each query language that has a spec here
- [validation.md](validation.md): the checks that run before a query is lowered
- [Query contracts](contracts.md) and [RFC 0040](../rfcs/0040-query-contracts.md): contracts proved over this MIR

## Defaults & overrides

A key left out of a module has the value this table gives, and the canonical form leaves out a key that holds it. No configuration changes a default: a language's profile writes the other value in the module.

| Key | Default |
|---|---|
| `clock`, `window` of a `source` or `alerts` | `time`, `run` |
| `match`, `elements`, `negated`, `wildcards`, `case` of a test | `any`, `any`, `false`, `*?`, and `exact` where `case` is not required |
| `flags` of a `regex` test, `empty_list` of `present` | `""`, `false` |
| `maps` of an `expand`, `partial` of a `hop` | `one`, `keep` |
| `list_key` | `whole` |
| `ties`, `past`, `per` of a `keep` | `pick`, `cut`, `[]` |
| `clash` of a `join` | `left` |
| `order` of a `cap` | none: the engine picks |
| `in_order`, `reuse`, `times` of a `sequence` | `true`, `false`, and 1 where the step has no `within`, which requires `times` |
| `empty`, `one` of an aggregate, `skip_missing` of `first` and `last` | `"missing"` (`list` and `set`: `"list"`), `"missing"`, `true` |
| `trigger` of an alert | `{"op": "gt", "count": 0}` |
| `edges` of a schedule | `[)`; of a `stream`, `[]` |
| `missing` of `concat`, `no_match` of `capture`, `on_fail` and `fraction` of `cast` | `spread`, `missing`, `missing` and `cut` |
| `reads`, `same_answer`, `on_failure`, `rows`, `sets`, `holds` of a box | the worst case: `outside`, `never`, any, `any`, any column, nothing |

The options below mean this when they are left out, and any other option that may be left out says so where it is defined. The canonical form keeps one that is written, also with this value, so a lowering leaves it out.

| Key | Left out, it means |
|---|---|
| `offset` of `lag` and `lead`, `max` of `list` and `set` | 1, no limit |
| `delay`, `snap` of a schedule | `0s`, and that nothing is cut down |
| `by`, `at_most` of a `dedup` with `open_for` | one open alert for the whole rule, no limit |
| `side`, `chars` of `trim` | `both`, [white space](#predicates) |
| `flags`, `case`, `first` of `replace` | `""`, `exact`, `false` |
| `flags`, `group`, `all`, `max` of `capture` | `""`, 0 (the whole match), `false`, no limit |
| `base` of `log`, `digits` of `round`, `empty` of `coalesce` | e, 0, `false` |
| `zone` of a function | `UTC` |
| `on_fail` of `parse_time`, `parse_json` and the [coded texts](#coded-texts), and their `charset` | `missing`, `UTF-8` |
| `base`, `case`, `negative` of `format_number` | 10, `lower`, `sign` |
| `width`, `decimals`, `separator` of `format_number` | at least one digit, the shortest decimal form that reads back, none |

## Examples

The same idea in two languages, *failed logons by someone who is not an admin account*, gives two modules that differ where the languages do. KQL's `SecurityEvent | where Account !has "admin"` is the module of [JSON form](#json-form): the word test cuts at everything but letters and digits, ignores case, and keeps a row with no `Account`, because KQL reads an absent string as `""`.

SPL's `index=win NOT Account="*admin*" | stats count by Account | where count > 10`, in a rule that runs every hour, is:

```json
{
  "mir": "1.0",
  "language": "spl",
  "profile": "spl/1",
  "plans": {
    "main": {
      "node": "filter",
      "input": {
        "node": "group",
        "input": {
          "node": "filter",
          "input": { "node": "source", "name": "events" },
          "where": {
            "all": [
              {
                "test": { "field": "index" },
                "op": "eq",
                "values": [{"const": "win"}],
                "case": "simple",
                "missing": false
              },
              {
                "not": {
                  "settle": {
                    "test": { "field": "Account" },
                    "op": "glob",
                    "values": [{"const": "*admin*"}],
                    "wildcards": "*",
                    "case": "simple",
                    "missing": false
                  }
                }
              }
            ]
          }
        },
        "keys": [["Account", {"field": "Account"}]],
        "missing_key": "drop",
        "list_key": "each",
        "aggs": [{"name": "count", "agg": "count"}]
      },
      "where": { "test": {"field": "count"}, "op": "gt", "values": [{"const": 10}], "as": "auto", "missing": "unknown" }
    }
  },
  "alert": {
    "schedule": { "every": {"value": "1h", "from": "rule"}, "lookback": {"value": "1h", "from": "rule"} },
    "unit": "row"
  }
}
```

`NOT` is two-valued, so a row with no `Account` passes the filter; `stats` then drops it, because its key is missing. Both facts are in the module, and neither is in the query's text.

Every fixture of [fixtures/mir/valid/](../fixtures/mir/valid/) is a module, a trace and the rows or alerts it gives, an alert with the time of its run (`at`) where the fixture has several, one per rule of this text; those of [fixtures/mir/invalid/](../fixtures/mir/invalid/) say what a reader must reject.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-12-23 | Initial normative spec from accepted [RFC 0045](../rfcs/0045-detection-mir.md): values, traces and environments; limits, open values and boxes; terms, three-valued predicates, 22 plan nodes, aggregates and functions; the alert level; provenance, lineage and position; lowering and profiles; the JSON and canonical forms. |
| 1.0 | 2026-12-23 | [Verification](#verification): opentide's implementation is proved in full in Verus, against one formal definition of a module's meaning; what is proved, the rules, and what is trusted. Errata found while writing it: what the text left open now says so (numbers past 64 bits, white space in a number, a duration's text, sums of times, session numbers, steps alike, a `pending` occurrence that is ruled out, what `holds` reads, typed values, which texts are times, addresses and networks); an empty position is the only one that promises anything, and the input of a `group` without keys that gives a row from no input, or of a box that may, is `optional`; the canonical form keeps names, constants, and the type and value of every number. From the RFC review: one `missing` in a `join` too, where `clash: fill` is gone; a failed run raises nothing; what a term names must be given where it stands. |
| 1.0 | 2026-12-24 | The arithmetic of `real` is defined: exact, rounded once, half to even; `list_sum` adds as `sum` does. The trusted list no longer holds it. |
| 1.0 | 2026-12-24 | [Lowering](#lowering): the context holds the exclusions that apply, and what an entry adds names it in `via`. No node, key or meaning changes. |
| 1.0 | 2026-12-24 | [Columns by pattern](#columns-by-pattern): a `map` may name the columns that stay or go by pattern, in `keep_like` and `drop_like`. A module without the two keys means what it did. |
| 1.0 | 2026-12-24 | [The alert level](#the-alert-level): a schedule may be a calendar, in `times`. A cron or a recurrence could not be written before, and an `every` in its place says other runs. A module without the key means what it did. |
| 1.0 | 2026-12-24 | [The alert level](#the-alert-level): corrects the entry above. Exabeam's `schedule` is hours of the day, which is `active`, so `times` never stands beside `every`. An `active` item may name days of the month in `dates`, a schedule may have `begins` and `ends`, and the text says what the hours mean. |
| 1.0 | 2026-12-24 | [A key that repeats a value](#a-key-that-repeats-a-value): `list_key: every` on a `group` counts a row once per element, repeats included. Errata: `list_distinct` keeps the first of equal elements; the SPL examples of "some value is not a" and of a two-valued `not` say what Splunk does. A module without `every` means what it did. |
| 1.0 | 2026-12-25 | Errata, where the text was silent or the reference evaluator went against it: the [operators on texts](#predicates) never match a value of another type without `as`, and read both sides as text under `auto`; a [`zone`](#traces-rows-and-environments) is an IANA name or a fixed offset; a `reference` row has every column of its table, whatever `columns` names; a `fill` without a grid adds no row. The schema refused an open value for the `missing` of a `concat`, against [Open values](#open-values). |
| 1.0 | 2026-12-25 | Errata, found by running the fixtures on opentide's proved evaluator: the engine picks which partition a [`session`](#plans) counts first, and which of several equal alerts of one run [`dedup` or `suppression`](#the-alert-level) lets through, and in which order [`any`, `list` and `set`](#aggregates) read values out of lists. A `set` keeps the first of equal values. The reference evaluator took the order of the trace whatever the engine was said to pick, and placed a repeated value of a `set` where it stood last. |
| 1.0 | 2026-12-25 | Errata: the text said how the parts of [the alert level](#the-alert-level) act in a run and left open what one run leaves for the next. [From run to run](#the-alert-level) now says it: an alert counts as an earlier one, and opens one for `open_for`, only once it is raised; what the one more alert past a `cap` holds was raised; an alert of several rows is known by one of them, the engine's pick. A trace may name several `runs`, the reference evaluator keeps their history, and 17 fixtures run a rule more than once ([opentidehq/opentide#5064](https://github.com/opentidehq/opentide/issues/5064)). What a `guardrail` counts in a `stream` rule, how `cap` ranks an alert that waits, and that the order of a payload's values says nothing are now stated, and the reference evaluator applies `reruns` and the `delay` of a `stream`. [In full](#in-full) says what a budget counts, that depth has a limit too, of values as of plans, and that neither changes a result ([opentidehq/opentide#5065](https://github.com/opentidehq/opentide/issues/5065)). |
| 1.0 | 2026-12-25 | Errata, where the text was silent: [the alert level](#the-alert-level) now says what each `unit` is, and which rows a `trigger` counts. An `event` is the rows that the same events stand behind, so an `expand` of one event is one alert, and its `trigger` counts all rows of the run, as with `row`. The reference evaluator made an alert of each row and counted one row for each; opentide's proved evaluator did neither. |
| 1.0 | 2026-12-25 | Errata, where the text named a function of Unicode without saying which: [Unicode](#predicates) fixes the version, the letter case of a test, letters, digits, white space and `uax29`, and `lower` and `upper` say their mappings. The reference evaluator took U+001C to U+001F for white space and `½` for a digit, and lowered `ſ` to `s` ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)). |
| 1.0 | 2026-12-25 | Errata, where the text was silent, found while defining the functions that the proved evaluator refused ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)): the letters of a date's [format](#dates-in-a-format) are a closed list, and `parse_time` reads what `format_time` writes, at full width (`%-d` takes one digit too); [coded texts](#coded-texts) says what fails, and `charset` is one of four; a [time zone](#traces-rows-and-environments) says which time a clock time is that is shown twice or skipped. The schema refuses another letter or charset. The reference evaluator read dates more loosely, let white space stand between hexadecimal digits, and began a date without a year in 1900. |
| 1.0 | 2026-12-25 | Erratum, where the text was silent: the `boundaries` of [`date_diff`](#functions) are those that the zone's clocks show ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)). The reference evaluator did this already. |
| 1.0 | 2026-12-25 | Errata, where the text named six dialects and defined none: [regular expressions](#regular-expressions) says which patterns are read, what each matches, and what the next match is, as measured on the six engines; what is not read is a box, and `evaluate` refuses it by name. An empty match of a module's tokenizer is no word. The reference evaluator used Python's `re` for every dialect ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)). |
| 1.0 | 2026-12-25 | Erratum, where the text was silent: the box that stands for a pattern that is [not read](#regular-expressions) is named for its part and has the part's options as arguments ([opentidehq/opentide#5372](https://github.com/opentidehq/opentide/issues/5372)). |
| 1.0 | 2026-12-25 | Erratum, where the text was silent: `from` and `to` of [the hours](#the-alert-level) a rule alerts in are times of day, `HH:MM`. The schema took any text, and nothing said what another one means ([opentidehq/opentide#5066](https://github.com/opentidehq/opentide/issues/5066)). |
| 1.0 | 2026-12-25 | Erratum: the [`empty`](#nothing-to-read) of an aggregate is a number, a text or a boolean, and stands only on the aggregates whose row names it. An open value there was read as a constant object, so a sum of nothing gave that object ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)). |
| 1.0 | 2026-12-25 | Errata, where the text was silent or two readings of it were possible, found by comparing the text, the formal definition and the reference evaluator construct by construct ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)): a `drop` drops the one row whose value was asked for; a failure of the run wins over a dropped row; a node has one order of tied rows; `lag`, `lead`, `rank` and `row_number` count places; what a forbidden step's `where` may read, and `settled` is written out with one; what a `named` capture gives; an empty list of `values`; how a group shows a whole number; which lengths are above 0; what a distance is; a name given twice; what a function reads an argument as; what an index on a map gives; numbers and times past their types; `same_answer`; and what `split`, `join`, `bin`, `cast`, `format_number`, `parse_json` and `to_json` do at their edges. |
| 1.0 | 2026-12-25 | Erratum, where the text was silent: [roots, logarithms and angles](#roots-logarithms-and-angles) are the double nearest to the exact value, and the text says where each is `missing`. The reference evaluator gave what Python's library gives, and rounded a variance before its root ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)). |
| 1.0 | 2026-12-26 | Erratum: M9 said that `evaluate` answers when everything it names is given, which the evaluator's own limits do not allow, and left `asked` undefined. [What `evaluate` lacks](#what-evaluate-lacks) says what is proved of each thing it names, and why that is enough ([opentidehq/opentide#5066](https://github.com/opentidehq/opentide/issues/5066)). No meaning changes. |
| 1.0 | 2026-12-26 | Erratum, where the text was silent: the box that stands for a pattern that is [not read](#regular-expressions) says that its arguments decide its answer, and that a call that fails gives `missing`. Without that, a failure could stop a row that another part of the query finds ([opentidehq/opentide#5457](https://github.com/opentidehq/opentide/issues/5457)). |
| 1.0 | 2026-12-26 | Erratum: an [`expand`](#plans) takes a column's list as it stands. That a list of one value is that value was read as true here too, so with `maps: entries` a list of one map gave a row per key, and a list that holds one list gave a row for each element of the inner one. Kusto gives one row for each ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)). |
| 1.0 | 2026-12-27 | Errata, where the text was silent: which of `0` and `0.0` a [`percentile`](#aggregates) by `nearest` gives is the engine's pick, as for `min` and `max`, and [`format_number`](#functions) writes no exponent, as the fixture `format-number-edges` has it ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)). The reference evaluator took the first of the equal values, for `min` and `max` too. And `"elements": "each"` of an [aggregate](#aggregates) reads a made list as it is, as Kusto's `make_list` does: the reference unwrapped a list of one first, and gave the elements of the list in it. |
| 1.0 | 2026-12-28 | Errata of [`sequence`](#sequences), found against opentide's formal definition, which does what the text now says. It was wrong or silent here: a forbidden first or last step goes by the first or the last row in `order`, not by the row of the step next to it; `ties: pick` breaks ties only, so the rows of one event keep their own places; `pending` reads a row at the place of the copy the engine picked and holds `within` between any two rows; and tied rows fill steps alike once, in the order the engine picked. It was silent on a forbidden step between two rows that stand the other way round, `reuse` with `times`, a row without a time, `settled` at exactly `within`, and a forbidden row that is one of the occurrence's own. M9 is about a trace: the order of its events is what the engine's picks go by ([#479](https://github.com/opentidehq/specifications/issues/479)). No lowering writes such a module, so nobody has to act. |
| 1.0 | 2026-12-28 | Errata, where the text was silent: the `order` of an [aggregate](#aggregates) is evaluated for each value that `of` gives, `missing` included, so a part that fails there fails the run; and a row that a box in `order` drops is one that the aggregate does not read. The reference evaluator evaluated the `order` of a `list` or a `set` only for the values it kept, that of `first` and `last` also for an empty list, and that of the others never ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)). |
| 1.0 | 2026-12-28 | Errata, where the text was silent, found by comparing every refusal with opentide's formal definition ([#478](https://github.com/opentidehq/specifications/issues/478)). The text now says the bounds of `p`, `offset` and `width`, that a [length](#limits) has no sign, which options take no [open value](#open-values), which keys of a step and of the [alert level](#the-alert-level) are limits, what [each option left out](#defaults--overrides) means and which of them the canonical form leaves out, what a `max` of 0 finds, and that half of a surrogate pair is no JSON. Newly refused: a [`sequence`](#sequences) of forbidden steps alone, or whose keys, that of `until` included, differ in length; `pending` as a candidate beside an order or a `reuse` it cannot have; a `suppression` by terms without `missing_key`; and, as a [pattern that is not read](#regular-expressions), `all` of the named groups in `oniguruma`. The reference evaluator took all of these, read half of a surrogate pair, and kept a box's column that its input rows hold as `missing`. No lowering writes such a module, so nobody has to act. |
| 1.0 | 2026-12-26 | Erratum: [the formal definition](#the-formal-definition) was said to take the fractions around a [root, a logarithm or an angle](#roots-logarithms-and-angles) from a partial sum of its series. It compares powers instead, which takes less as given. No result changes ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)). |
| 1.0 | 2026-12-31 | Errata: [Lucene's syntax](#lucenes-syntax) reads no escaped character before a `-` in a class, for Lucene 9 and 10 differ there (opentide#5914). It was read as the start of a range, which Elasticsearch 9 does not do. An escaped `\` before it is itself. |
| 1.0 | 2027-01-01 | Erratum: a [regular expression](#regular-expressions) has the dialect `kusto`. The text had no dialect for KQL's patterns, and a lowering that wrote `re2` read `\d`, `\w` and `\s` in ASCII, where Kusto reads them by Unicode ([opentidehq/opentide#5980](https://github.com/opentidehq/opentide/issues/5980)). Its `\b` is ASCII's, as in `re2`, so `rust` is not it either. |
| 1.0 | 2027-01-01 | Erratum, where the text was silent: a box that is a plan and one that is a term or a predicate are [never equal inputs](#boxes) for `same_answer`. The formal definition asked one answer of both, which no vendor can give ([opentidehq/opentide#6074](https://github.com/opentidehq/opentide/issues/6074)). No lowering changes, so nobody has to act. |
| 1.0 | 2027-01-01 | A term for [each column](#terms) of the row, `{"row": "columns"}`. `{"row": "values"}` holds no key of a map and does not say which values one column holds, so a KQL search of a table whose columns nobody gives could not say what Kusto finds in a `dynamic` column ([opentidehq/opentide#6091](https://github.com/opentidehq/opentide/issues/6091)). A module without it means what it did. |
| 1.0 | 2027-01-01 | A term for a [column as it stands](#terms), `{"held": "x"}`. A `field` of a list of one is its value, so a module could not say what KQL finds in a `dynamic` column: `array_length`, an index, `isnotnull` and `coalesce` tell `[x]` from `x` there, and `[null]` from null ([opentidehq/opentide#6021](https://github.com/opentidehq/opentide/issues/6021)). A `field` reads as it did, and so does every module without the term. |
| 1.0 | 2027-01-01 | Erratum: an [`expand`](#plans) of several columns goes by its `missing` where one column is missing and the others hold empty lists. The text went by `empty` there, so it could not say what Kusto does: Kusto's `mv-expand a, b` keeps such a row and drops one where each list is empty ([opentidehq/opentide#6022](https://github.com/opentidehq/opentide/issues/6022)). |
