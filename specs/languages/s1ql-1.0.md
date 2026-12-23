---
spec: language-s1ql
version: "1.3"
schema_id: null
status: normative
supersedes: null
---

# S1QL (SentinelOne query language, queryLang 2.0)

## Summary

S1QL 2.0 is the language of a SentinelOne STAR custom detection rule's query: the `s1ql` body of a single-event rule (`queryType: events`) and each sub-query of a correlation rule (`queryType: correlation`), both created at `POST /web/api/v2.1/cloud-detection/rules` with `queryLang: "2.0"`. The opentide language id is **`s1ql`**, a query file ends in **`.s1ql`**, and every diagnostic code starts with `s1ql_`.

The body is one boolean filter expression with no pipes. Its operators are the ones of a PowerQuery initial filter, so SentinelOne documents the two together, but opentide does not parse a rule body as PowerQuery: the tree has its own shape (an implicit AND by juxtaposition, word operators with `:matchcase` and `:anycase` modifiers, list operands, `any()` and `all()` field sets, the `$"regex"` shorthand), the vendor has a reference of its own for rule bodies, and a file needs a suffix of its own. That is the test of opentide's ADR 0015 (a language, not a dialect), and [RFC 0035](../../rfcs/0035-sentinelone-s1ql-language.md) applies it.

It is not S1QL 1.0, the Deep Visibility language (`EventType = "Process Creation" AND TgtProcName Contains "cmd.exe"`). opentide always deploys `queryLang: "2.0"`; a 2.0 rule body that holds a 1.0 operator is accepted by the console and matches nothing, so 1.0 operators are errors here and the block has no `query_lang` field.

This spec states what opentide implements, as of 1.5.0 (opentidehq/opentide#1562): the grammar, the one [profile](#profiles), the [diagnostics](#diagnostics), the [highlighting](#highlighting), and the [catalogues](#catalogues). It is the contract for the analysis engine, which reports the diagnostics in `opentide validate`, `opentide lint`, the MCP server, and editors.

SentinelOne publishes no grammar. The contract is SentinelOne's own reference for PowerQuery and for rule bodies, and `pq_lint.py`, SentinelOne's offline linter, whose every rule is a behaviour measured on a live tenant; both are pinned in [Sources](#sources). No SentinelOne tenant was available to opentide: the differential against `pq_lint.py` is the [oracle](#the-oracle), and the facts below are SentinelOne's measurements, not opentide's. Research and the alternatives rejected are in [RFC 0035](../../rfcs/0035-sentinelone-s1ql-language.md).

## Requirements

- A query MUST be checked under exactly one [profile](#profiles): `rule`, for a rule body (`configurations.sentinel_one.condition.single_event.query` and `condition.correlation.sub_queries[].query`) and for a `.s1ql` file. A host that names another profile MUST use `rule`.
- A rule body is valid when STAR rule creation accepts it and it can match ([sentinel-one-1.0](../platforms/sentinel-one-1.0.md#query-validation)). The engine MUST report each form that SentinelOne's measurements show the console refuses, auto-disables, or accepts and never matches, and MUST NOT report anything else as a finding.
- A query that does not parse MUST get exactly one diagnostic, `s1ql_parse_error`, for its first syntax error. No other check runs on it: advice on a tree that error recovery rebuilt is noise. A single `|` is the one syntax error with a code of its own, `s1ql_pipe_in_rule`, and counts as a syntax error at its own offset: the first of the pipe and any other syntax error, by offset, is the one reported (`a = ) | limit 1` is `s1ql_parse_error` at the `)`; `a = 1 | b = )` is `s1ql_pipe_in_rule`).
- An unknown field MUST NOT be a diagnostic. Third-party sources carry fields of their own, and a [catalogue](#catalogues) lists only what SentinelOne documents. That includes the S1QL 1.0 field names (`EventType`, `TgtProcName`): they are fields like any other, so a 1.0 body whose only 1.0 trait is its field names parses clean and matches nothing, which the engine cannot know. The one exception is a hint: a field that is a near miss of a [catalogued](#catalogues) field MAY get `s1ql_field_near_miss` ([Diagnostics](#diagnostics)), a hint that suggests the catalogued name and never an error or a warning. A name is a near miss when it is not catalogued and is one edit from a catalogued name (two edits when it is 16 characters or longer), an edit being an insertion, a deletion, a substitution, or the swap of two adjacent characters, counted over the characters of the name as written (case matters: names are case-sensitive). When the name's first segment (its text before the first `.`) is the first segment of a catalogued name, only the catalogued names under that segment are compared: a process role is not a near miss of another (`osSrc.process.pid`, a field of the OS-source process, is two edits from `src.process.pid` and gets no finding). A second hint covers the Open Cybersecurity Schema Framework (OCSF): SentinelOne's data lake stores the OCSF attributes of normalised third-party data at the event's root, with no prefix (`actor.user.name`, `src_endpoint.ip`, `severity_id`), next to its own fields and the free-form `unmapped.*` (pitfalls, "Ternary parsed as an identifier" and "`severity_`", query `actor.user.email_addr`, `actor.user.name` and `severity_id`; [o365-fields.md](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/powerquery/references/o365-fields.md), "OCSF ↔ `unmapped.*` duality", has the same event carry an OCSF path and an `unmapped.*` twin). The root is therefore open: a name OCSF does not define may be SentinelOne's or a source's own, and only a path one edit from an OCSF path is reported. A field path MAY get `s1ql_ocsf_field` ([Diagnostics](#diagnostics)) when it has at least two segments, has no `:`, its first segment is not the first segment of a catalogued name, OCSF does not resolve it, and replacing exactly the first segment OCSF does not know with its near miss (by the edit rule above, among the attributes of that segment's parent: the event's attributes for the first segment, the object's for a later one) gives a path OCSF resolves whole. An OCSF path is resolved against the [OCSF catalogue](#catalogues): at the event's root every attribute of every class is accepted, an array is transparent, and what lies under `unmapped` or an attribute of type `json_t` is free-form. A path OCSF resolves is never a finding, neither `s1ql_ocsf_field` nor `s1ql_field_near_miss`. Every other unknown field still gets no finding.
- A literal that an OCSF attribute cannot hold MAY be a hint, `s1ql_ocsf_value` ([Diagnostics](#diagnostics)), and MUST NOT be an error or a warning. OCSF gives each of its id attributes (`severity_id`, `class_uid`, `actor.user.type_id`) a fixed list of numbers, so an OCSF-normalised event never carries another one; the event's root is shared, so another source may have a field of the same name. The comparison is checked when its operator is `=`, `==`, `!=`, `in` or `in:anycase` and its left side is a whole field path (no accessor, no quoted name, no escape, no `:`, no hyphen join) whose first segment is not the first segment of a catalogued name and which OCSF resolves, not under a free-form attribute, to an integer with an enum. A one-segment path is checked: the left side of a comparison is a field, and an event's ids are at its root. There the enum is the union over every event class, since a rule does not say which class it reads: a number is reported only when no class has it. Each literal is judged and reported on its own, those of a list included:
  - A number is compared by its value: `3_002` is 3002, `4.0` is 4, `-4` is negative and `4.5` is no integer. A quoted number is that number, since S1QL converts it ([Definition](#definition), "Ordering").
  - A uid that belongs to an OCSF extension the [catalogue](#catalogues) does not hold MUST NOT be reported: a `class_uid` whose quotient by 100000, or a `type_uid` whose quotient by 10000000, is the uid of an extension other than Linux (1), Windows (2) and macOS (3), and a `category_uid` of 30 or more. SentinelOne's own alerts carry such a class, `class_uid = 99602001` (pitfalls, on the alert stream).
  - A string that is not a number is reported. When it is a caption of the enum, compared without regard to case, the message says so; when the caption belongs to one number, that number is suggested as a replacement (`severity_id = 'High'` suggests `4`). A caption that the classes give to several numbers (`Create` is 1 or 6 of `activity_id`) has no suggestion.
  - `true`, `false`, `null`, `*`, a field, a call and arithmetic are not checked, and neither is an ordering (`severity_id >= 4`).
  - The name attributes beside the ids (`class_name`, `severity`) MUST NOT be checked: the root is shared with third-party fields, and those names are plain words any source may use for text of its own.
- Static validation MUST report every [error](#diagnostics) as a failure ([validation](../validation.md#language-diagnostics)). A warning MUST NOT fail validation. opentide 1.5.0 reports the errors in `opentide validate` (its `queries` check) and `opentide validate query`, and the warnings in `opentide lint` (its `queries` check), the MCP `validate_query` tool, and the language server.
- A form that SentinelOne refuses or auto-disables MUST be an error. A form it accepts and never matches, or matches differently from how it reads, MUST be an error when the reading is certain (a wrong result on every event) and a warning when it depends on the data.
- Deploy MUST send a query as written: the engine never rewrites one, and a diagnostic is never cleared by changing the text on the user's behalf.
- The engine MUST NOT claim that a query matches events. Only STAR rule creation accepts a rule, and only a tenant's telemetry shows what it matches. The `--live` PowerQuery run is an approximation ([sentinel-one-1.0](../platforms/sentinel-one-1.0.md#query-validation)).
- A `response.procedure.searches[]` entry with `system: sentinel_one` is not S1QL: it is PowerQuery, and opentide has no offline engine for it in 1.5.0. A host MUST NOT check such an entry with this language and MUST NOT report it as checked.

## Definition

### Sources

The grammar and the diagnostics are stated from SentinelOne's references at one commit, in this spec's own words. Facts (names, operators, values, verdicts) are used; no text of the references is reproduced beyond short quoted error messages.

| Label | Source | Pinned at | Licence | Holds |
|-------|--------|-----------|---------|-------|
| syntax | [powerquery/references/syntax-and-operators.md](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/powerquery/references/syntax-and-operators.md) | `f2bad1ab5a88` | AGPL-3.0 | Operators, text operators, `any()` and `all()`, shortcut fields, identifier rules, regex dialect and escaping, type coercion |
| rules | [powerquery/references/detection-rules.md](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/powerquery/references/detection-rules.md) | `f2bad1ab5a88` | AGPL-3.0 | What each rule type's body is, the correlation limits, the leading `!` |
| mgmt | [mgmt-console-api/references/detection-rules.md](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/mgmt-console-api/references/detection-rules.md) | `f2bad1ab5a88` | AGPL-3.0 | The create body, `queryLang`, 1.0 against 2.0 operators, the pipe refusal |
| fields | [powerquery/references/fields-and-schema.md](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/powerquery/references/fields-and-schema.md) | `f2bad1ab5a88` | AGPL-3.0 | Field paths, `event.type` and `event.category` values |
| functions | [powerquery/references/functions-reference.md](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/powerquery/references/functions-reference.md) | `f2bad1ab5a88` | AGPL-3.0 | The functions |
| pitfalls | [powerquery/references/pitfalls.md](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/powerquery/references/pitfalls.md) | `f2bad1ab5a88` | AGPL-3.0 | The measured traps: `*`, `null`, negation, backslashes, brackets, hyphens |
| lint | [powerquery/scripts/pq_lint.py](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/powerquery/scripts/pq_lint.py) | `f2bad1ab5a88` (version 1.2.3) | AGPL-3.0 | The rule table (`RULES`) and the regular expressions behind each rule. The [oracle](#the-oracle) |
| ocsf | [ocsf/ocsf-schema v1.10.0](https://github.com/ocsf/ocsf-schema/tree/2d209039d9c476ab76e83fb58b6f99374d40a994) | `2d209039d9c4` | Apache-2.0 | The OCSF schema: event classes, objects, the dictionary's attributes and their types, of the core and of the platform extensions (Linux, Windows, macOS), read through opentide's OCSF catalogue; a vendor's extension is not read |
| cases | [powerquery/tests/live/pq_live_cases.json](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/tests/live/pq_live_cases.json) | `f2bad1ab5a88` | AGPL-3.0 | The live regression cases (130), each pinning one behaviour measured on a tenant |

The diagnostics table cites a rule of `pq_lint.py` by its id (`E_BARE_STAR`), a live regression case by its id (`bare-star-initial`), and a reference by its label and section (`syntax §2`). The public rule bodies of [Sentinel-One/detection-as-code](https://github.com/Sentinel-One/detection-as-code/tree/f5b1adeae44be4a78df58b80a00641ca8b963ed1) (MIT, commit `f5b1adeae44b`) are the external conformance corpus; the 11 example rules there hold 12 bodies (5 `s1ql`, 7 `subQuery`).

### Profiles

| Profile | Used for | Difference |
|---------|----------|------------|
| `rule` | `configurations.sentinel_one.condition.single_event.query`; `configurations.sentinel_one.condition.correlation.sub_queries[].query`; a `.s1ql` file; `opentide validate query --platform sentinel_one --file query.s1ql` | None: it is the only profile. A host that names another profile (`Setting::profile`) is checked under `rule` |

There is no `search` profile in 1.0. A hunt (`response.procedure.searches[]` with `system: sentinel_one`) and `opentide query --platform sentinel_one` are PowerQuery: S1QL 2.0 as the initial filter, then `| command` stages. A PowerQuery `search` profile of this language, with the pipeline, is a follow-up ([RFC 0035](../../rfcs/0035-sentinelone-s1ql-language.md#follow-up)). Until it lands, PowerQuery is not checked offline.

Two checks apply only where Tide YAML injects the text at a correlation sub-query (`s1ql_subquery_too_long`, `s1ql_subquery_leading_not`); they are never reported for a `.s1ql` file or a single-event body.

### Lexical structure

| Element | Rule |
|---------|------|
| Whitespace | Space, tab, carriage return, and line feed separate tokens. A query may span lines. A byte-order mark at the start of the text is whitespace. |
| Comments | `//` to the end of the line, outside a string. There is no block comment. A query of comments and whitespace only is empty. A single `/` is division. |
| Keywords | `and`, `or`, `not`, `in`, `contains`, `matches`, `starts_with`, `ends_with`, `true`, `false`, `null`, in any case. A keyword is not a field name. |
| Operator modifiers | `:matchcase` and `:anycase`, touching their keyword with no space, make one operator token (`contains:matchcase`, `in:anycase`). The pairs that exist are `contains` with either, `matches`, `starts_with`, and `ends_with` with `:matchcase`, and `in` with `:anycase`; any other pairing is `s1ql_parse_error`. `=` and `==` followed by `:anycase` are one token, which is `s1ql_anycase_eq`. A word that is not a keyword (`in:foo`) is a field name. |
| Symbol operators | `=`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `/`, `%`, `!`, `&&`, `\|\|`, `?`, `:`. `&&` is `and` and `\|\|` is `or`. A single `\|` is the pipe, `s1ql_pipe_in_rule`. |
| Punctuation | `( ) [ ] ,` |
| Identifier | A run of letters, digits, `.`, `-`, `_`, and `:`, with a backslash escaping the character after it (`field\#name`, `Source\ User`). It does not start with a digit or a `-`. A hyphen without spaces joins its neighbours into one name (`a.b-c.d` is one field; `a.b - c.d` subtracts), and a colon is part of a name (`sca:ingestTime`), so a ternary needs spaces around its `:`. A `[*]` wildcard accessor may follow a segment (`resources[*].name`); `[0]` and `['key']` are read and refused ([What SentinelOne refuses](#what-sentinelone-refuses)). A run that starts with a digit and is not a [number](#lexical-structure) (`7zip`, `1.2.3`) is `s1ql_parse_error`. |
| Shortcut | `#` and a letter, then word characters (`#hash`): read as one token, and `s1ql_shortcut_field`. A `#` that is part of an identifier is escaped (`\#`). |
| String | Single quotes `'…'` and double quotes `"…"`, and `"""…"""` holding single and double quotes unescaped. A backslash escapes the character after it: `\\` is one backslash, and a literal that ends in an odd backslash never closes, which is `s1ql_parse_error`. Unterminated is `s1ql_parse_error`. |
| Raw string | `r'…'` or `r"…"` (`r` or `R` touching the opening quote, and not the end of a longer identifier). The text is not unescaped: its backslashes are text. It ends at the next quote of its kind. |
| Regex shorthand | `$"…"`: shorthand for `message matches "…"`, a whole predicate. Its backslashes are single-escaped (`$"\d+"`), unlike the pattern of `matches`. Only double quotes. |
| Number | Digits with optional `_` separators (`1_000_000`) and an optional fraction (`1.5`). A leading minus is the unary operator. |
| Backtick | A backtick outside a string or comment is read, with the name it quotes, as a field, and is `s1ql_backtick`. |
| Legacy operators | The words `ContainsCIS`, `StartsWithCIS`, `EndsWithCIS`, and `RegExp`, and the word `In` followed by `Contains` or `AnyCase`, in exactly these spellings, are single tokens read as infix operators and reported as `s1ql_legacy_operator`. The word `In` in exactly that spelling, followed by `(`, is the warning form. |

### Grammar

```ebnf
query          = [ expr ] ;
expr           = or_expr , [ "?" , expr , ":" , expr ] ;          (* ternary; the ":" has spaces around it *)
or_expr        = and_expr , { or_op , and_expr } ;
and_expr       = comparison , { [ and_op ] , comparison } ;       (* juxtaposition is AND *)
comparison     = additive , [ cmp_op , operand ] ;
additive       = multiplicative , { ( "+" | "-" ) , multiplicative } ;
multiplicative = prefix , { ( "*" | "/" | "%" ) , prefix } ;
prefix         = ( "!" | "not" | "-" ) , prefix | primary ;       (* negation binds tighter than a comparison *)

primary        = "(" , expr , ")"
               | field_set                                         (* any(…) and all(…) *)
               | call
               | "*"                                               (* all fields, or presence on the right of "=" *)
               | shortcut                                          (* "#hash": s1ql_shortcut_field *)
               | regex_short                                       (* $"regex" *)
               | field
               | literal ;

cmp_op         = "=" | "==" | "!=" | "<" | "<=" | ">" | ">=" | word_op ;
word_op        = "contains" , [ ":matchcase" | ":anycase" ]
               | "matches" , [ ":matchcase" ]
               | "starts_with" , [ ":matchcase" ]
               | "ends_with" , [ ":matchcase" ]
               | "in" , [ ":anycase" ] ;                           (* "not" may stand before a word_op: s1ql_unparenthesised_negation *)
operand        = additive | list ;                                 (* a list only after a word_op *)
list           = "(" , literal , { "," , literal } , ")" ;         (* strings, numbers, true, false *)

field_set      = ( "any" | "all" ) , "(" , field_arg , { "," , field_arg } , ")" ;
field_arg      = field | string ;                                   (* a string is s1ql_any_quoted_field *)
call           = name , "(" , [ expr , { "," , expr } ] , ")" ;    (* "(" touches the name; "name (" is a field, then a group *)
field          = path , { accessor } ;
accessor       = "[*]" | "[" , digits , "]" | "[" , string , "]" ;  (* the last two are refused *)
path           = ? an identifier, as the lexical rules define it ? ;
literal        = string | raw_string | number | "true" | "false" | "null" ;
and_op         = "and" | "&&" ;
or_op          = "or" | "||" ;
```

A group, a call, and a list nest as deeply as the engine's bound allows; one level past it is `s1ql_parse_error`. The bound is a limit of the implementation, not of SentinelOne.

Precedence, tightest first: a prefix operator (`!`, `not`, unary `-`), `*` `/` `%`, `+` `-`, a comparison, AND (written or implied), OR, the ternary. Negation binds tighter than a comparison, so `!a contains 'x'` is `(!a) contains 'x'`: it negates the bare field, matches nothing, and is `s1ql_unparenthesised_negation`; write `!(a contains 'x')`. An infix `*` is multiplication, never the start of a new term, with one exception: a `*` whose next token is `contains` or `matches` (with or without a `:matchcase` or `:anycase` modifier) starts an all-fields search, a term of its own that is joined to the one before it by the implied AND, as SentinelOne documents (`dataSource.name = 'MySource' * contains 'evil.com'`). A `-` between two operands is subtraction; it starts a new term only after `and`, `or`, `&&`, `||`, `(`, `,`, `?`, `:`, or an operator.

A call's name may carry a dotted receiver, which makes it a method call (`src.process.cmdline.len()`, `x.substr(12)`): the function checked is the last segment. A lambda (`func(x) -> expr`) is not part of the rule profile: `->` is `s1ql_parse_error`.

Where the lexical rules and the grammar leave a form no reading, the query does not parse. The forms the grammar reads on purpose and then refuses (`a[0]`, `a['k']`, a backtick, a shortcut, a quoted name in `any()`, a 1.0 operator, `!=` with `*`, `=:anycase`) get their own code, never `s1ql_parse_error`.

### Semantics

| Construct | Example | Meaning |
|-----------|---------|---------|
| Equality | `endpoint.name = 'DC-1'`, `event.type == 'Process Creation'` | `=` and `==` are synonyms. Exact, and case-sensitive for strings, also for the enum-like `event.type` (`'process creation'` matches nothing). |
| Inequality | `indicator.name != 'RawVolumeAccess'` | Exact. |
| Presence, absence | `dataSource.name = *`, `!(indicator.category = *)` | `field = *` is true when the field is present and not null. Absence is its negation, parenthesised. `field != *` is refused (`s1ql_not_star`). |
| Null | `field = null` | Refused in a rule body (`s1ql_null_comparison`). `field != null` is the same test as `field = *` and is accepted. |
| `contains` | `src.process.cmdline contains 'powershell'`, `contains ('a', 'b')` | Substring, case-insensitive by default, not for numbers. A list is the OR of its items and is faster than chained `contains`. `:matchcase` makes it case-sensitive; `:anycase` is the 2.0 spelling of 1.0 `ContainsCIS`. |
| `matches` | `src.process.cmdline matches '\\w+\\.exe'` | A `java.util.regex` pattern, case-insensitive by default, unanchored (like `contains`; anchor with `^` and `$`). `:matchcase` for case. Lookaheads, named groups, and lazy quantifiers are accepted. At most 1,000 bytes. Backslashes are doubled (see [backslashes](#backslashes)). |
| `starts_with`, `ends_with` | `src.process.name ends_with '.exe'` | Case-insensitive by default; `:matchcase` for case. The same rows as the anchored regex. |
| `in` | `severity in (3, 4, 5)`, `event.login.type in:anycase ('network')` | Exact match against any item, case-sensitive by default (the opposite of `contains`); `:anycase` folds case. Numbers and booleans are bare. It cannot match null. |
| Ordering | `dst.port.number >= 1024` | Numbers compare numerically, strings lexicographically. In the initial filter a quoted number against a raw numeric field converts (`dst.port.number = '443'` is `= 443`). |
| All fields | `* contains 'evil.com'`, `* matches 'regex'` | Text in any indexed field. Slow in a rule body (`s1ql_all_field_search`). It also matches SentinelOne's own `alert`, `indicator`, and `ActivityFeed` records. |
| Regex shorthand | `$"powershell\s+-enc"` | `message matches "…"`, with single-escaped backslashes. |
| Field set | `any(src.process.name, tgt.process.name) = 'svchost.exe'`, `all(…) contains '.exe'` | The comparison applied to each field and ORed (`any`) or ANDed (`all`). The field list takes bare names; an unquoted name with an escaped space parses (`any(actor.email, Source\ User) contains 'x'`). Not an expression: it stands as the left side of a comparison. |
| Negation | `!(a contains 'x')`, `NOT (a = 'y')` | Parenthesise a negated comparison. `!` before a function call (`!net_rfc1918(dst.ip.address)`) negates the call. |
| Boolean | `a = 1 b = 2`, `a and b`, `a && b` | AND by juxtaposition, word, or symbol. `a or b`, `a \|\| b` is OR. |
| Ternary | `cond ? x : y` | Spaces around the `:`. |
| Calls | `net_ipsubnet(dst.ip.address, '10.0.0.0/8')`, `lower(a)` | A function of the [catalogue](#catalogues). |
| Wildcard accessor | `resources[*].name` | Any element of an array. |

#### Backslashes

A string literal passes through two parsers, the query's and then, for `matches`, the regex engine, so a single backslash is consumed by the first and the second never sees it. SentinelOne measured the effect ([pitfalls](#sources), "Regex backslashes eaten"): the doubled form is the norm.

| Where | Literal backslash | Regex escape such as a digit class or an escaped dot |
|-------|-------------------|--------------------------------------------------|
| A plain string (`a = 'C:\\x'`) | `\\` | not a regex |
| The pattern of `matches` | `\\\\` | `\\d`, `\\.` |
| `$"…"` | `\\` | `\d`, `\.` |
| A raw string `r'…'` | `\` | `\d`, `\.` (as written) |

### What SentinelOne refuses

These forms are read by the grammar so that the engine can say what is wrong, rather than report a syntax error. Each is an error unless noted:

- a pipe (`| limit 1`, `| group …`): a rule body is one filter expression;
- `*` alone, or a query that starts with `*` that is not an all-fields search;
- a shortcut field (`#hash`, `#cmdline`, `#ip`, …): the rule is auto-disabled with `Don't understand [#]`;
- an indexed array (`resources[0].name`, or the same text quoted), a bracketed key (`field['key']`), and a backtick-quoted name: HTTP 400;
- `field != *`, `field = null`, `field == null`, and `=:anycase`;
- a quoted name inside `any()` or `all()`;
- a negation that binds to the bare field, and `not in`;
- a 1.0 operator, which SentinelOne accepts at create and never matches.

### Catalogues

Facts about SentinelOne's schema, generated from the pinned references by `scripts/engine/sync_s1ql_catalog.py` in opentide (facts only, with a `SOURCES.md` beside them; no AGPL text or code is copied or shipped). They serve hover and completion. Only the five marked below make a finding, and none of them makes an error or a warning for an unknown name ([Requirements](#requirements)): the fields catalogue makes a hint for a name that is a near miss of one it lists, the OCSF catalogue one for an OCSF path one edit from a path it resolves, and another for a literal outside an enum it holds. The OCSF catalogue is not SentinelOne's: it is generated in opentide from the pinned OCSF release (facts only: names, types, and the numbers and captions of the enums; no description is copied), and is shared with the Datadog engine.

| Catalogue | Source | Holds | Makes a finding |
|-----------|--------|-------|-----------------|
| Fields | fields | Field paths with a type and a summary written for opentide: process (`src.process.*`, `tgt.process.*`, the OS-source `osSrc.process.*`), file, network, DNS, login, indicator, registry, module, Windows Event Log, threat intelligence, and the endpoint and agent fields | `s1ql_field_near_miss` (a hint), for a name that is one edit (two for 16 characters or more) from a field it lists; and to clear `s1ql_hyphen_field` for a name it lists |
| OCSF | ocsf | The OCSF 1.10 schema's event attributes (every class's, at the event's root) and objects, with their types and the enums of the id attributes: the core and the platform extensions (Linux, Windows, macOS); a vendor's extension is not read | `s1ql_ocsf_field` (a hint), for a path outside it that is one edit from a path it resolves, and `s1ql_ocsf_value` (a hint), for a literal outside the enum of the attribute it is compared with, both under the conditions of [Requirements](#requirements); hover gives an OCSF path's type and the caption of an enum's number, and completion the attributes under an OCSF object |
| `event.type` values | fields | The documented values (`Process Creation`, `File Modification`, `IP Connect`, `DNS Resolved`, `Registry Value Create`, `Login`, …); the HTTP method for `url` events | `s1ql_event_type_case`, for a literal that equals one only without regard to case |
| `event.category` values | fields | `process`, `file`, `registry`, `ip`, `dns`, `url`, `module`, `named_pipe`, `scheduled_task`, `cross_process`, `indicators`, `logins`, `driver`, `command_script`, `threat_intelligence_indicators` | `s1ql_event_type_case`, as above |
| Functions | functions | The function names (and methods) of the reference, with their arity and a summary | `s1ql_unknown_function`, for a call that is not listed. Arity serves signature help; a wrong argument count is not a diagnostic |
| Operators | syntax | The text operators and their modifiers | No |
| Shortcut fields | syntax | The twelve shortcuts: `#cmdline`, `#dns`, `#filepath`, `#hash`, `#ip`, `#md5`, `#name`, `#sha1`, `#sha256`, `#storylineid`, `#uid`, `#username` | No: every `#name` is `s1ql_shortcut_field` |

### Highlighting

Captures are from opentide's frozen HighlightSpec ([`highlights/spec.toml`](https://github.com/opentidehq/opentide/blob/development/highlights/spec.toml), legend 0.3.4). This language adds no capture: a field is `property` and a regular expression is a `string`, since the legend has no `field` and no `regexp`. A capture comes from a token's kind and the node that holds it.

| Token | Example | Capture |
|-------|---------|---------|
| A field path, an `any()` or `all()` argument | `src.process.name`, `resources[*].name` | `property` |
| A shortcut | `#hash` | `variable` |
| A word operator, with its modifier, and `&&`, `\|\|` | `and`, `or`, `not`, `in`, `contains:matchcase`, `starts_with`, `&&` | `keyword` |
| A symbol operator, the ternary, a prefix `!`, and `*` | `=`, `!=`, `>=`, `+`, `?`, `!`, `*` | `operator` |
| `any` and `all`, a call of the functions catalogue | `any(`, `net_ipsubnet(`, `lower(` | `function.builtin` |
| A call of a name the catalogue does not list | `round(` | `function` |
| A string, a raw string, a triple-quoted string | `'cmd.exe'`, `"x"`, `"""it's"""`, `r'\d'` | `string` |
| A regex pattern, and the `$"…"` shorthand | `'\\d+'`, `$"-enc"` | `string` |
| A number | `1_000`, `4444` | `number` |
| `true`, `false` | | `boolean` |
| `null` | | `constant` |
| A comment | `// why` | `comment` |
| A bracket | `( ) [ ]` | `punctuation.bracket` |
| The comma of a list or a call | `,` | `punctuation.delimiter` |
| A token in an error node, a pipe | `\|` | `error` |

The TextMate grammar scopes the word operators case-insensitively, as the lexer reads them.

Tide YAML injects the language at `configurations.sentinel_one.condition.single_event.query` and `configurations.sentinel_one.condition.correlation.sub_queries[].query` (profile `rule`). A `response.procedure.searches[]` entry with `system: sentinel_one` is PowerQuery and is not injected ([sentinel-one-1.0](../platforms/sentinel-one-1.0.md)).

### Diagnostics

Codes are stable. The engine reports each with a range; the messages are not normative. The severity follows `pq_lint.py --type events` where `pq_lint.py` has the rule, and the table says why where it differs. The last column is SentinelOne's evidence: the rule id in `pq_lint.py`, the live regression case id, and the reference section ([Sources](#sources)).

| Code | Severity | Trigger | Example | SentinelOne evidence |
|------|----------|---------|---------|----------------------|
| `s1ql_parse_error` | error | The first syntax error: an unbalanced bracket or parenthesis, a dangling operator (`a AND`), an empty group, a comparison with no right side, a list that holds a non-literal, an operator modifier the operator does not take, an unterminated string (a literal that ends in a backslash escapes its own closing quote), a digit-led word that is not a number, `->`. One diagnostic, and no other check | `(a = 1`; `a = 'C:\` | `E_BACKSLASH_QUOTE`; case `trailing-backslash-unterminated` (400 `Start quote with no matching end quote`) |
| `s1ql_pipe_in_rule` | error | A single `\|` (not `\|\|`) outside a string and a comment, at any depth. The tree holds the rest as an error node | `a = 1 \| limit 1` | `E_EVENTS_PIPE`; mgmt, "Pick the right `queryType`" (`events` answers 400 `Don't understand [\|]`) |
| `s1ql_bare_star` | error | The query, after comments, is `*`, or starts with a `*` that is not the left side of `contains` or `matches` | `*` | `E_BARE_STAR`; case `bare-star-initial` (400 `Don't understand [*]`); pitfalls, "`*` alone as a filter returns 400" |
| `s1ql_not_star` | error | `field != *` | `src.process.name != *` | `E_NOT_STAR`; case `not-star-400` |
| `s1ql_null_comparison` | error | `field = null` or `field == null`. `field != null` is accepted | `src.process.name == null` | `E_NULL_EQ`; case `null-eq-filter-500` (500 `Illegal value [null]`); pitfalls, "Null fields". The case measured a `\| filter`; the reference extends it to the initial filter, which is all a rule body has |
| `s1ql_unparenthesised_negation` | error | A `!` before a field path, whether or not a comparison follows; a `not` before a field path that a `=`, `==`, `!=`, `in`, `contains`, `matches`, `starts_with`, or `ends_with` follows; a `not` before a word operator (`x not in (…)`, `x not contains …`). A `!` before a call or a parenthesis is correct | `!src.process.name contains 'svchost'`; `NOT a = 'y'`; `a not in ('x', 'y')`; `!a.b` | `E_BARE_NEGATION`, `E_NOT_IN`; cases `bare-bang-initial-every-row`, `not-in-silent-zero`, `not-without-parens-is-silent-zero`, `bang-without-parens-is-silent-zero`; syntax §1 |
| `s1ql_legacy_operator` | error; warning for `In (` | A 1.0 operator token: `ContainsCIS`, `StartsWithCIS`, `EndsWithCIS`, `RegExp`, `In Contains`, `In AnyCase`, in these spellings (error). The word `In` in exactly that spelling before `(` (warning: the 2.0 spelling is `in`). A 1.0 operator in a 2.0 body is accepted at create and matches nothing | `a ContainsCIS 'x'`; `a In ('x')` (warning) | `E_QUERYLANG_1_OPERATOR`, `W_QUERYLANG_1_OPERATOR`; syntax §2 note; mgmt, "Operational notes" |
| `s1ql_shortcut_field` | error | A `#name` shortcut in a rule body | `#hash = 'abc'` | `E_SHORTCUT_FIELD`; pitfalls, "Shortcut fields"; rules, First Seen "Not supported" (the rule is auto-disabled with `Don't understand [#]`) |
| `s1ql_any_quoted_field` | error | A string literal in the field list of `any()` or `all()` | `any(actor.email, 'Source User') = 'x'` | `E_ANY_QUOTED_FIELD`; case `any-quoted-field` (400 `Expected ")"`); case `any-escaped-space-field-runs` is the valid form |
| `s1ql_indexed_array` | error | `name[digits]` after a path, or a string literal that is an indexed field name where a field stands: a whole term, or the left side of a comparison (`'a[0].b' = 'x'`, `'a[0].b' contains 'x'`), outside parentheses and not after an operator. A string is an indexed field name when the whole of its text matches `[A-Za-z_][\w.]*\[\d+\][\w.]*` (`pq_lint.py`'s full match): free text that holds one (`'failed for user list[1] now'`) is not | `resources[0].name = 'x'`; `'a[0].b'`; `'a[0].b' = 'x'` | `E_INDEXED_ARRAY`, `E_INDEXED_ARRAY_QUOTED`; case `indexed-array-400`; pitfalls, "Bracket array indexing" |
| `s1ql_bracket_key` | error | `[` and a string literal `]` after a path | `a.b['key'] = 'x'` | `E_BRACKET_KEY`; case `bracket-key-400` |
| `s1ql_backtick` | error | A backtick outside a string or comment | `` `src.process.name` = 'x' `` | `E_BACKTICK`; case `backtick-400` |
| `s1ql_anycase_eq` | error | `=` or `==` followed by `:anycase` | `src.process.name =:anycase 'svchost.exe'` | `E_ANYCASE_EQ`; case `anycase-eq-zero-rows` (0 rows where `in:anycase` matches) |
| `s1ql_unknown_function` | error | A call whose name (the last segment of a method call, any case) the functions catalogue does not list. `any` and `all` are field sets | `round(a) > 1` | `E_UNKNOWN_FUNCTION`, which lists the commonly mistaken names (`round`, `count_distinct`, `coalesce`, …); case `unknown-function-400`; functions §2 notes. The catalogue is wider than that list, see [the oracle](#the-oracle) |
| `s1ql_regex_backslash` | error; warning | In the pattern of `matches` (a plain string, one or each of a list; not a raw string, not `$"…"`), a single backslash that the string drops. Error when the dropped backslash stands before a letter or digit, a regex operator (`+ * ? ( ) [ ] { } \| ^ $`), a `-` inside `[…]`, or ends the pattern, since the regex changes. Warning when it stands before a dot or other punctuation (not `/`, `:`, or `-` outside `[…]`, whose regex is the same). `\\`, `\'`, and `\"` are kept escapes, and a kept `\\` escapes the character after it for the regex, so a `[` or `]` after one opens or closes no class (`a matches '\\[\-\\]'` has no finding) | `a matches '\d+'` (error); `a matches 'x\.exe'` (warning) | `E_REGEX_BACKSLASH`, `W_REGEX_BACKSLASH`; cases `regex-single-backslash-overmatch`, `regex-lone-dot-is-any-char`; pitfalls, "Regex backslashes eaten" |
| `s1ql_literal_backslash` | warning | In a plain string that is not a `matches` pattern, a single backslash not followed by `\`, `'`, or `"`. Not a raw string, not `$"…"` | `a = 'C:\Temp'` | `W_LITERAL_BACKSLASH` |
| `s1ql_regex_dot` | warning | In a `matches` pattern, or in a `$"…"` shorthand (read as written: its text is single-escaped, so `\.` is an escaped dot), an unescaped dot between two word characters, which matches any character. Not reported for a pattern that already has `s1ql_regex_backslash` | `a matches 'a.b'` | `W_REGEX_DOT` |
| `s1ql_regex_too_long` | error | A `matches` pattern of more than 1,000 bytes (UTF-8, after the string's escapes are read), or a `$"…"` shorthand whose text between the quotes is more than 1,000 bytes as written (it has no escapes to read) | | syntax §2 (`matches`) and §5: "Regex has a 1,000-byte ceiling". `pq_lint.py` has no rule for it |
| `s1ql_contradiction` | error | In a query with no `or` or `\|\|` outside strings and comments, one field compared with `=` or `==` to two different literals (strings by exact text, numbers by value) in the top-level AND chain: not inside parentheses and not under a `!` or `not`, and not a field with an accessor (`resources[*].name = 'a' AND resources[*].name = 'b'`: `[*]` is any element, so two elements can each carry one value). No event carries both | `x = 'a' AND x = 'b'`; `x = 1 x = 2` | `E_CONTRADICTION` |
| `s1ql_hyphen_field` | warning | A field path with a `-` between two parts that each hold a dot (`a.b-c.d`), read as one name that is null when no such field exists. Not reported for a path the fields catalogue lists | `src.process.pid-tgt.process.pid > 3` | `W_HYPHEN_FIELD`; case `hyphen-raw-fields-one-name`; pitfalls, "`a-b` without spaces is a name". `pq_lint.py` checks it only in `let`, `group`, and `columns` stages; a rule body has none |
| `s1ql_all_field_search` | warning | `* contains …` or `* matches …`: valid, slow, and not valid in PowerQuery Alerts | `* contains 'evil.com'` | `W_ALL_FIELD_SEARCH`; syntax §2 "Wildcards" |
| `s1ql_event_type_case` | warning | A string compared with `=`, `==`, `!=`, or `in` to `event.type` or `event.category` that equals a catalogue value only without regard to case. `event.type` is matched exactly | `event.type = 'process creation'` | syntax §2 "Equality" (`'process creation'` returns nothing); fields, "Core event fields". `pq_lint.py` has no rule: it is the catalogue's |
| `s1ql_field_near_miss` | hint | A field path that the fields catalogue does not list and that is one edit from a name it lists (two edits when the path is 16 characters or longer), with the catalogued name suggested as a replacement; when the path's first segment begins a catalogued name, only the names under that segment are compared. Reported only for a path the grammar reads as a whole field: not one with an accessor (`resources[*].name`), not a quoted name, and not a one-segment name (no `.` or `:`) unless it is the left side of a comparison or an argument of `any()` or `all()`, since a bare word is a text search. Never an error or a warning; a name further than that from every catalogued field gets no finding ([Requirements](#requirements)) | `src.process.nmae = 'cmd.exe'` (suggests `src.process.name`) | fields, "Field paths": the catalogue lists only what SentinelOne documents, so the hint is advice from a convention and not a verdict of the console |
| `s1ql_ocsf_field` | hint | A field path of two or more segments, with no `:`, whose first segment does not begin a catalogued name, that OCSF does not resolve, and in which replacing the first segment OCSF does not know with its near miss (one edit, two from 16 characters) among the attributes of its parent gives a path OCSF resolves whole; that path is suggested as a replacement. The same paths as `s1ql_field_near_miss` are excluded (an accessor, a quoted name, an escape, a hyphen join). A path OCSF resolves, one under `unmapped` or a `json_t` attribute, a one-segment name, and a path whose fixed form still fails get no finding: the event's root is shared with SentinelOne's fields and third-party ones, so only a near miss is reported ([Requirements](#requirements)) | `actor.usr.name = 'alice'` (suggests `actor.user.name`) | pitfalls, "Ternary parsed as an identifier" and "`severity_`": OCSF paths at the event's root (`actor.user.email_addr`, `severity_id`); ocsf: the attribute names |
| `s1ql_ocsf_value` | hint | A literal compared with `=`, `==`, `!=`, `in` or `in:anycase` to a whole field path whose first segment does not begin a catalogued name and that OCSF resolves to an integer attribute with an enum, when the literal is a number, quoted or not, that no event class's enum holds, or a string that is no number. One finding for each such literal, at the literal. A caption that one number has is suggested as that number. Not reported for a uid of an extension the catalogue does not hold, for `true`, `false`, `null`, `*`, a field, a call or arithmetic, for an ordering, or for a name attribute (`class_name`, `severity`) ([Requirements](#requirements)) | `severity_id = 7`; `severity_id = 'High'` (suggests `4`) | pitfalls, "`severity_`" (`severity_id` compared with 3, 4 and 5) and the alert stream (`class_uid=99602001`); [sdl-log-parser](https://github.com/Sentinel-One/ai-siem/blob/f2bad1ab5a88544c4861f7a5da0fc3d11249cf1a/plugins/s1-secops-skills/skills/sdl-log-parser/SKILL.md), which gives `severity_id` the values 0 to 6 and 99 and calls any other invalid OCSF; ocsf: the enums |
| `s1ql_subquery_too_long` | error | Tide only: a correlation sub-query of more than 8,192 characters (Unicode scalar values) | | `E_SUBQUERY_TOO_LONG`; rules, correlation (400 `sub_query exceeds maximum length of 8192 characters`; the cap is per sub-query) |
| `s1ql_subquery_leading_not` | warning | Tide only: a correlation sub-query whose first token is `!`. The API accepts it, so nothing catches it at save time | `!(a = 1) AND b = 2` | `W_SUBQUERY_LEADING_NOT`; rules, correlation ("Do not start a sub-query with `!`") |

A hint is reported as a note in `--json` output and never fails a run, `--strict` included. `opentide explain <code>` describes each code.

A form not in the table is not a diagnostic. In particular: an unknown field that is not a near miss of a catalogued one or of an OCSF path, an unknown `event.type` value, a bare field (a text search in the initial filter), a quoted number against a numeric field (it is read as the number), the arity of a call, and `field."key"`.

### The oracle

`pq_lint.py`, pinned at `f2bad1ab5a88` and fetched at run time (never vendored, never in a wheel), is the reference checker. opentide's oracle job runs it with `--type events` over the conformance corpus, `crates/testdata/corpus/s1ql/`, and the external bodies, `crates/testdata/conformance/external/s1ql/`. For every file that parses, each `error` finding of `pq_lint.py` MUST be an error of the engine, and each error of the engine MUST be a finding of `pq_lint.py`, in the pairing of the table's last column; a difference is an `[[s1ql]]` entry in `crates/testdata/oracles/exceptions.toml` with its reason. A file with a pipe is compared on `E_EVENTS_PIPE` and `s1ql_pipe_in_rule` alone. `pq_lint.py` has no parser, so a file the engine does not parse is outside the comparison. A correlation sub-query is compared with `--type correlation`.

Where the engine and `pq_lint.py` differ on purpose:

| Case | `pq_lint.py` | Engine |
|------|--------------|--------|
| `field != null` | no finding | no finding: [Semantics](#semantics), and pitfalls say `field != null` matches the rows `field = *` does |
| A query starting with `*` that is not `* contains` or `* matches` | `E_BARE_STAR` | `s1ql_bare_star`, the same condition |
| A call to a function the catalogue does not list | `E_UNKNOWN_FUNCTION` only for a fixed list of mistaken names (`round`, `coalesce`, `substring`, …), and `count(distinct`, `sum(if(` | `s1ql_unknown_function` for any name outside the catalogue: a difference to review in an external body |
| `!field` inside parentheses | no finding (it checks depth 0) | `s1ql_unparenthesised_negation` |
| A `\|` inside parentheses, such as a membership subquery | `E_EVENTS_PIPE` | `s1ql_pipe_in_rule`, the same condition |
| A backtick around text that is not a dotted name (`` ` cl ` ``) | no finding: its `E_BACKTICK` pattern matches only word characters and dots between backticks | `s1ql_backtick`: any backtick outside a string or comment is refused (`backtick-400`) |
| A `$"…"` shorthand with single backslashes | `W_LITERAL_BACKSLASH` | no finding: the shorthand is single-escaped (syntax §5) |
| `E_COUNT_PRESENCE` (`count(field = *)`), `E_HEAD`, `E_SORT_DIRECTION`, `E_COLUMNS_STAR`, `E_UNION_POSITION`, `E_TRANSPOSE_POSITION`, `E_COMPARE_POSITION`, `E_LET_DUPLICATE`, `E_HYPHEN_ARITH`, `E_NAMED_SUBQUERY`, `E_FIRST_LAST_NO_SORT`, `E_NOLIMIT_SUBQUERY`, `E_DOT_QUOTE` | errors of PowerQuery pipelines and aggregates | not a rule-body concern: a pipe is `s1ql_pipe_in_rule`, and `count()` is an aggregate of a pipeline, not a filter function. In a rule body it is a call to a function the catalogue does not list, so `count(field = *)` parses and is `s1ql_unknown_function` (the engine does not special-case it: `E_COUNT_PRESENCE` is the oracle's word for the same mistake) |
| `W_DOT_QUOTE`, `W_EDR_FIELD`, `W_CASE_LITERAL`, `W_SEVERITY_FIELD`, `W_WRITE_COMMAND`, `I_PLACEHOLDER`, and the `PERF_*` and `SUM_*` rules | warnings, hints, and performance advice about data or hunts | not reported: they are unverified for a rule body or concern a hunt |

No SentinelOne tenant exists for opentide: the differential is the proof, and a behaviour that `pq_lint.py` has not measured is not a diagnostic.

## Relationships

- [sentinel-one-1.0 platform](../platforms/sentinel-one-1.0.md): a block's `condition.single_event.query` and `condition.correlation.sub_queries[].query` use the `rule` profile; STAR rule creation is the authority, the `--live` PowerQuery run an approximation
- [rule-1.0](../objects/rule-1.0.md) and [rule-1.1](../objects/rule-1.1.md): `searches[]` with `system: sentinel_one` is PowerQuery, not this language
- [validation](../validation.md#language-diagnostics): how language errors and warnings are reported, and the offline `sentinel_one` check
- [datadog-1.0 language](datadog-1.0.md): the precedent for the shape of this spec
- [RFC 0035](../../rfcs/0035-sentinelone-s1ql-language.md): research, sources, the answers to specifications#67, and the alternatives rejected
- [opentidehq/specifications#67](https://github.com/opentidehq/specifications/issues/67) and [opentidehq/opentide#1562](https://github.com/opentidehq/opentide/issues/1562): the question this answers and the engine that implements it

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| Profile of a `.s1ql` file | `rule` | none |
| Profile of a block's query | `rule` | none |
| A profile other than `rule` | `rule` | none |
| Keywords | case-insensitive | none |
| `contains`, `matches`, `starts_with`, `ends_with` | case-insensitive | `:matchcase` |
| `in`, `=`, `==` | case-sensitive | `in:anycase` |
| A field no catalogue lists | no finding; a hint (`s1ql_field_near_miss`) when it is a near miss of a catalogued one, or (`s1ql_ocsf_field`) of an OCSF path | none |
| A literal no enum of its OCSF id attribute holds | a hint (`s1ql_ocsf_value`); none for a uid of an extension the catalogue does not hold | none |
| `queryLang` of a deployed rule | `"2.0"` | none |
| Empty query | parses with no finding; the block's model refuses an empty `query`, and `validate query` refuses an empty file | none |

## Examples

A single-event body (profile `rule`):

```text
event.type = 'Process Creation'
AND src.process.name in:anycase ('powershell.exe', 'pwsh.exe')
AND src.process.cmdline matches:matchcase '\\s-(enc|encodedcommand)\\b'
```

A correlation sub-query, with a comment and a negated group:

```text
event.type = 'IP Connect' AND dst.port.number = 445 // SMB
AND !(dst.ip.address in ('127.0.0.1', '::1'))
```

Presence, a field set, and a regex shorthand:

```text
dataSource.name = * AND any(src.process.name, tgt.process.name) in ('svchost.exe')
$"powershell\s+-enc"
```

| What | Diagnostic |
|------|------------|
| `event.type = 'Process Creation' AND tgt.process.name contains 'cmd.exe'` | none: the S1QL 2.0 form of the example S1QL 1.0 wrote as `EventType = "Process Creation" AND TgtProcName Contains "cmd.exe"` |
| `EventType = "Process Creation" AND TgtProcName Contains "cmd.exe"` | none: valid 2.0 syntax over fields no catalogue lists. It matches nothing, which only a tenant shows |
| `event.type = 'Process Creation' AND tgt.process.name ContainsCIS 'cmd.exe'` | `s1ql_legacy_operator` (error): write `contains:anycase` |
| `src.process.name != *` | `s1ql_not_star`: write `!(src.process.name = *)` |
| `src.process.name = null` | `s1ql_null_comparison`: write `!(src.process.name = *)` for absent, `src.process.name = *` for present |
| `!src.process.name contains 'svchost.exe'` | `s1ql_unparenthesised_negation`: write `!(src.process.name contains 'svchost.exe')` |
| `src.process.cmdline matches '\d+'` | `s1ql_regex_backslash` (error): write `'\\d+'` |
| `#hash = '44d88612fea8a8f36de82e1278abb02f'` | `s1ql_shortcut_field`: name the hash fields |
| `event.type = 'Process Creation' \| limit 1` | `s1ql_pipe_in_rule`: a scheduled rule takes a pipeline |
| `event.type = 'process creation'` | `s1ql_event_type_case` (warning): `event.type` is matched exactly |
| `x = 'a' AND x = 'b'` | `s1ql_contradiction`: write `x in ('a', 'b')` |
| `src.process.nmae = 'cmd.exe'` | `s1ql_field_near_miss` (hint): did you mean `src.process.name`? |
| `vendor.custom.field = 'x'` | none: a third-party field, far from every catalogued name |
| `actor.usr.name = 'alice'` | `s1ql_ocsf_field` (hint): did you mean `actor.user.name`? |
| `src_endpiont.ip = '10.0.0.1'` | `s1ql_ocsf_field` (hint): did you mean `src_endpoint.ip`? |
| `actor.user.name = 'alice' AND severity_id >= 4` | none: both are OCSF paths |
| `severity_id = 7` | `s1ql_ocsf_value` (hint): `severity_id` takes 0 to 6 and 99 |
| `class_uid in (3002, 9999)` | `s1ql_ocsf_value` (hint) at `9999`: no event class has it |
| `severity_id = 'High'` | `s1ql_ocsf_value` (hint): the caption of 4; did you mean `4`? |
| `severity_id = '4'` | none: a quoted number is the number |
| `class_uid = 99602001` | none: a class of an extension the OCSF catalogue does not hold |
| `class_name = 'Anything'` | none: a name attribute is not checked |
| `unmapped.UserKey = 'x'` | none: free-form under `unmapped` |
| `ACTOR.user.name = 'alice'` | none: five edits from `actor`, counted as written (case matters) |
| `osSrc.process.pid = 4` | none: `osSrc` is a catalogued first segment, and no `osSrc.*` name is near; `src.process.pid` is not compared |

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.3 | 2026-12-23 | A hint for a literal an OCSF enum attribute cannot hold: `s1ql_ocsf_value` (27 stable `s1ql_*` diagnostics), for a number, quoted or not, that no event class gives the attribute (`severity_id = 7`), and for a string that is no number, with the number suggested when the string is the caption of one (`severity_id = 'High'`). The OCSF catalogue holds the enums. The uids of an extension it does not hold and the name attributes are not checked ([opentide#4191](https://github.com/opentidehq/opentide/issues/4191), part of [opentide#4128](https://github.com/opentidehq/opentide/issues/4128)). |
| 1.2 | 2026-12-21 | A hint for a near-miss OCSF path: `s1ql_ocsf_field` (26 stable `s1ql_*` diagnostics), for a path of two or more segments whose first segment begins no catalogued name, that OCSF does not resolve, and that one edit to one segment turns into a path OCSF resolves (`actor.usr.name`, `src_endpiont.ip`), with the OCSF 1.10 schema (core and platform extensions) as a new catalogue; a path OCSF resolves is never `s1ql_field_near_miss` ([opentide#4141](https://github.com/opentidehq/opentide/issues/4141), part of [opentide#4128](https://github.com/opentidehq/opentide/issues/4128)). Any other unknown field still gets no finding. |
| 1.1 | 2026-12-20 | A hint for a near-miss field: `s1ql_field_near_miss` (25 stable `s1ql_*` diagnostics), for a field that is not catalogued and is one edit (two for names of 16 characters or longer) from a catalogued field, so a typo such as `src.process.nmae` no longer matches nothing in silence; a name whose first segment begins a catalogued name is compared only with the names under it ([opentide#4133](https://github.com/opentidehq/opentide/issues/4133), part of [opentide#4128](https://github.com/opentidehq/opentide/issues/4128)). An unknown field that is not a near miss still gets no finding. |
| 1.0 | 2026-12-19 | Initial normative spec ([RFC 0035](../../rfcs/0035-sentinelone-s1ql-language.md), answering [specifications#67](https://github.com/opentidehq/specifications/issues/67)), recording what opentide 1.5.0 implements ([opentide#1562](https://github.com/opentidehq/opentide/issues/1562)): language id `s1ql`, queryLang 2.0 as the language of a STAR rule body, the one `rule` profile, the grammar, 24 stable `s1ql_*` diagnostics, highlighting on the existing HighlightSpec, the catalogues, and `pq_lint.py` at SentinelOne's commit `f2bad1ab5a88` as the oracle. |
