---
spec: language-datadog
version: "1.1"
schema_id: null
status: normative
supersedes: null
---

# Datadog search syntax

## Summary

The Datadog search syntax is Datadog's log search syntax: the language of a Datadog Cloud SIEM detection rule's queries (the API's `event_query`), of the Log Explorer, and of `opentide query --platform datadog`. The opentide language id is **`datadog`**, a query file ends in **`.datadog`**, and every diagnostic code starts with `datadog_`.

The syntax looks like Lucene's, but it is not a Lucene dialect: AND, written or implied, binds tighter than OR, which changes the tree (`a OR b c` is `a OR (b AND c)`); a field has three forms (`@attribute.path`, a bare tag or reserved attribute, and a `#calculated` field); `CIDR()` is a call; `/` is an ordinary character; and there is no regular expression, fuzzy, or boost operator. opentide parses it with its own grammar, not with the Lucene engine that serves [elastic-1.0](../platforms/elastic-1.0.md), Carbon Black, and [graylog-1.0](../platforms/graylog-1.0.md).

This spec states what opentide implements, as of 1.1 (RFC 0027): the grammar, the two [profiles](#profiles), the [diagnostics](#diagnostics), the [highlighting](#highlighting), and the [catalogues](#catalogues). It is the contract for the analysis engine, which reports the diagnostics in `opentide validate`, `opentide lint`, the MCP server, and editors.

Datadog publishes no grammar and no reference parser. The contract is Datadog's [Log Search Syntax](https://docs.datadoghq.com/logs/explorer/search_syntax/) page as fetched on 2026-11-26, held to two references: the 3,229 log-search queries Datadog itself publishes (2,895 of them vendored in opentide, under their BSD-3-Clause and Apache-2.0 licences), and the grammar of VRL, the open-source library behind Datadog's Observability Pipelines, at commit `1e3e2e8a`. Where the documentation and VRL differ, the documentation wins and the difference is a diagnostic, never a silent choice; a live organisation has since [settled](#behaviour-recorded-on-a-tenant) what neither did. Research and evidence are in [RFC 0022](../../rfcs/0022-datadog-cloud-siem-platform.md).

1.0 left some facts open, the operator precedence first among them. The tenant probes of [opentidehq/opentide#1918](https://github.com/opentidehq/opentide/issues/1918) settled them on a live organisation in December 2026 ([RFC 0027](../../rfcs/0027-datadog-live-tenant-corrections.md)); [Behaviour recorded on a tenant](#behaviour-recorded-on-a-tenant) lists the answers, and opentide keeps them as recorded probes (`crates/testdata/oracles/datadog/`).

## Requirements

- A query MUST be checked under exactly one [profile](#profiles): `rule` for a detection rule's `configurations.datadog.queries[].query`; `search` for a hunt search with `system: datadog`, a `.datadog` file, and `opentide query --platform datadog`. A host that names no profile MUST use `search`.
- A query that does not parse MUST get exactly one diagnostic, its first syntax error: `datadog_range` when the fault is inside a range, `datadog_parse_error` otherwise. No other check runs on it: advice on a tree that error recovery rebuilt is noise.
- Static validation MUST report every [error](#diagnostics) as a failure ([validation](../validation.md#language-diagnostics)). A warning or a hint MUST NOT fail validation. opentide 1.2.0 reports the errors in `opentide validate` (its `queries` check) and `opentide validate query`, and the warnings and hints in `opentide lint` (its `queries` check), the MCP `validate_query` tool, and the language server.
- A profile MUST follow the Datadog API it stands for: `rule` the rule API (`POST /api/v2/security_monitoring/rules/validation`), `search` Logs Search (`POST /api/v2/logs/events/search`). A form that API refuses MUST be an error under that profile. A form it accepts that never matches what it seems to MUST be a warning, except `datadog_comparison_without_colon` and a `!` inside a term (`datadog_unescaped_special`), which are errors on purpose: no reading of them is the one the author meant.
- An implementation MUST NOT report an attribute, a tag, or a `source:` value as unknown because no [catalogue](#catalogues) lists it: a team's pipelines remap attributes, and a JSON log carries its own keys. `datadog_unknown_attribute` is about the form of a key (a dotted bare key), never about a catalogue.
- Deploy MUST send a query as written: the engine never rewrites one. It MAY trim leading and trailing whitespace, and opentide 1.2.0 does.
- The engine MUST NOT claim that a query matches events. That is the tenant check, Datadog's `POST /api/v2/security_monitoring/rules/validation` ([datadog-1.0](../platforms/datadog-1.0.md#query-validation)).

## Definition

### Profiles

| Profile | Used for | Difference |
|---------|----------|------------|
| `rule` | `configurations.datadog.queries[].query` | Full-text `*:term` is the error `datadog_full_text_in_rule`: the rule API answers `The syntax *: is not supported here`. A calculated field (`#name`) is the warning `datadog_calculated_field_in_rule`: a rule accepts it and never matches it. A duration unit in a comparison or a range (`datadog_duration_in_rule`) and a CIDR block as a value (`datadog_cidr_as_value`) are warnings: a rule accepts them and never matches them. An open range bound (`[443 TO *]`) is accepted. |
| `search` | `response.procedure.searches[].query` with `system: datadog`; `.datadog` files; `opentide query --platform datadog` | `*:term`, calculated fields, duration units, and CIDR values are accepted. An open range bound is the error `datadog_range`: Logs Search answers `incomplete range query`. |

The profiles share one grammar and every other check. `opentide validate query --platform datadog --file <path>` checks a file under `search`, or under `rule` with `--position rule`.

### Lexical structure

| Element | Rule |
|---------|------|
| Whitespace | Space, tab, carriage return, and line feed separate clauses. A query may span lines. A byte-order mark at the start of the text is whitespace; anywhere else it is a term's character. |
| Comments | None. The language has no comment syntax: `//` and `#` are text (a `#` that starts a field is a [calculated field](#fields)). |
| Phrase | Straight double quotes, `"…"`. A backslash escapes the character after it, so `"a \" b"` is one phrase. A phrase with no closing quote runs to the end of the text and is `datadog_parse_error`. Curly quotes (`“…”`) are not quotes: they are a term's characters, and `datadog_curly_quote`. `""` is a phrase. |
| Escape | A backslash and the one character after it, whatever it is: a space (`waiting\ un*`), a line break, a quote, a `:`. A backslash at the end of the text is `datadog_parse_error`. Datadog's list of characters to escape is ``- ! && \|\| > >= < <= ( ) { } [ ] " * ? : \ #`` and space; `/` is not special. |
| Term | The pieces that touch, with no whitespace between them: words, escapes, wildcards, and, after a term's first character, `-`, `+`, `=`, `,`, `/`, `$`, a `:` (the error `datadog_unescaped_colon` in a value: both APIs refuse it), and a phrase glued to them (`tags:service\:"web-store"`). A word is a run of characters other than whitespace and ``( ) [ ] { } " : \ ! ~ ^ * ? ,``, and does not start with `-`, `+`, or `=`. `<`, `<=`, `>`, and `>=` inside a term are its characters, matched literally (`@a:a<b`, `@q:*<script*`). An unescaped `!` inside a term is `datadog_unescaped_special`: Datadog reads it as NOT, so the term never matches its own text. An unescaped `~` or `^` is `datadog_regex`. |
| Wildcard | `*` and `?` in a term: `*` matches any run of characters within a word, `?` exactly one character, `**` across words, and an escaped space joins two words (`waiting\ un*`). Inside quotes they are punctuation, not wildcards (`datadog_wildcard_in_phrase`). |
| Number | VRL's `\d+(\.\d+)?(E-?\d+(\.\d+)?)?`, optionally followed by a duration unit: `ns`, `us`, `µs`, `ms`, `s`, `m`, `min`, `h`, `d`, `day`, `days`, or `w` (`100ms`, `5m`, `2days`). The exponent's `E` is upper case: `1e5` is a word. A word is read as a number only where it is a whole value (a term alone, the operand of a comparison, or a range bound); the sign of `>-1` is its own token. `10.0.0.0/8` and `web-1` are not numbers. |
| Operators | `AND`, `OR`, `NOT`, and `TO` are operators in upper case only, and so are `&&`, `\|\|`, and `!` (below). A lower-case `and`, `or`, or `not` is a word: free text between free-text words, and `datadog_lowercase_operator` between field clauses or in a value group. A lower-case `to` (in any spelling but `TO`) inside a range is read as `TO` and is `datadog_range`. `NOT(` needs no space. |
| Symbol operators | `&&` and `\|\|` standing alone between clauses are `AND` and `OR`, and `!` touching a clause, a group, or a value-group member is `NOT`: both APIs read them so. Each is the warning `datadog_symbol_operator`, which suggests the word. A space after `!` is `datadog_parse_error` (Datadog refuses it). Touching other characters, both APIs accept them, but not as the operator they look like everywhere: `alpha&&beta` between two free-text words is `alpha AND beta`, while `\|\|` glued to a term is part of it (`alpha\|\|beta` matches only that text) and so is `&&` glued to a value (`@a:y&&x` matches the value `y&&x`): also `datadog_symbol_operator`. `@a:x&&@b:y` leaves a second `:` in the value and is `datadog_unescaped_colon`. |
| `CIDR` | `CIDR` in upper case, touching a `(`, starts a call. In any other spelling, or with a space before the `(`, it is a word (`cidr(…)` is free text and a group). |
| Comma | A comma separates the arguments of `CIDR(…)` and is an ordinary character everywhere else. |
| Punctuation | `( ) [ ] { }`, the field separator `:`, the comparison operators `>`, `>=`, `<`, `<=`, and the modifiers `-` and `+`. |

### Fields

A field is everything before the first unescaped `:` of a term, every piece of it touching the next and the colon. Its first character says which kind it is:

| Form | Example | Kind |
|------|---------|------|
| `@` and a path | `@evt.outcome`, `@user.first\ name` | An attribute. Dots separate path segments; a dot or a space inside a segment is escaped. |
| `#` and a path | `#duration_ms` | A calculated field, defined in the Log Explorer. `datadog_calculated_field_in_rule` under `rule`. |
| A bare path | `source`, `service`, `env`, `tags` | A tag or a reserved attribute (`host`, `device`, `source`, `status`, `service`, `trace_id`, `message`, `env`, `version`). A dotted bare key (`evt.name`) is searched as a tag, and is the hint `datadog_unknown_attribute`. `_exists_` and `_missing_` are Observability Pipelines syntax (`datadog_pipelines_only`). |
| `*` | `*:mimikatz` | Every attribute (full-text search across attributes). `datadog_full_text_in_rule` under `rule`. |
| A phrase | `"service.status":disabled` | A quoted field name: Observability Pipelines syntax, `datadog_pipelines_only`. |

A space may follow a field's colon (`env: prod`), unless what follows is the next clause (`@a: OR b`, `@a: NOT b`, `@a: @b:c`), which leaves the field with no value (`datadog_parse_error`). A space before the colon makes the field free text and leaves the `:` where no clause starts (`@session.view.count :> 3` is `datadog_parse_error`).

### Grammar

```ebnf
query        = [ or_expr ] ;
or_expr      = and_expr , { or_op , and_expr } ;
and_expr     = unary , { [ and_op ] , unary } ;            (* juxtaposition is AND *)
unary        = [ modifier ] , primary ;                    (* one modifier, never two *)
modifier     = "-" | "+" | "NOT" | "!" ;                   (* "!" touches what it negates *)
primary      = "(" , or_expr , ")"
             | "*:*"                                       (* every event *)
             | cidr_call
             | field , ":" , field_value
             | value ;                                     (* free text *)

field_value  = "(" , value_or , ")" | value ;              (* a value group, or one value *)
value_or     = value_and , { or_op , value_and } ;
value_and    = value_unary , { [ and_op ] , value_unary } ;
value_unary  = [ "-" | "NOT" | "!" ] , ( "(" , value_or , ")" | value ) ;   (* a leading "+" is part of the value *)
value        = phrase | comparison | range | term ;
comparison   = ( ">" | ">=" | "<" | "<=" ) , term ;         (* the operand touches the operator *)
range        = ( "[" | "{" ) , bound , "TO" , bound , ( "]" | "}" ) ;
bound        = ? a run of characters without whitespace, "]" or "}" ? ;   (* "*" is an open end *)

cidr_call    = "CIDR" , "(" , field_key , { "," , cidr_block } , ")" ;   (* "CIDR" touches "(" *)
cidr_block   = ? the pieces up to "," or ")": an IPv4 or IPv6 address, optionally "/" and a prefix length ? ;

field        = "@" , path | "#" , path | path | "*" | phrase ;
field_key    = "@" , path | path ;                         (* a bare path is datadog_cidr *)
path         = ? the pieces before the field's ":", touching one another ? ;
and_op       = "AND" | "&&" ;                              (* "&&" is datadog_symbol_operator *)
or_op        = "OR" | "||" ;                               (* "||" is datadog_symbol_operator *)
phrase       = '"' , { ? any character but " and \ ? | "\" , ? any character ? } , '"' ;
term         = ? the pieces that touch: words, escapes, wildcards, and the characters the lexical rules allow ? ;
```

Modifiers do not stack: `--a`, `NOT NOT a`, `-NOT a`, and `!!a` are `datadog_parse_error` (VRL refuses the first and accepts the next two). A group nests at most 1,000 levels; one more is `datadog_parse_error`. A run of ANDs or of ORs is one level, whatever its length.

A modifier binds tightest, then AND (written or implied), then OR, and the same inside a value group: `a OR b c` is `a OR (b AND c)`, and `NOT a OR b` is `(NOT a) OR b`. Both APIs read it so ([recorded](#behaviour-recorded-on-a-tenant)). An OR beside an AND at one level without parentheses is still the warning `datadog_mixed_boolean`, which names that reading: the query means it, but its author rarely does.

### Semantics

| Construct | Example | Meaning |
|-----------|---------|---------|
| Free text | `authentication`, `"hello world"` | Searches `message`, `@title`, `@error.message`, and `@error.stack`, without regard to case. It splits on Unicode word boundaries: `version.2` is two words, `my.friend` one. |
| Attribute, tag | `@evt.outcome:FAILURE`, `source:okta` | The attribute's or tag's value. Attribute values are case-sensitive. |
| Full text across attributes | `*:mimikatz` | Every attribute. `*:*` matches every event and is never reported. |
| Exclusion | `-@level:Error`, `-(a OR b)`, `-"x y"`, `NOT (status:debug)` | The negation of what follows. `-` touches what it excludes; a space after it is `datadog_detached_operator`. |
| `+` prefix | `+@a:1` | Parsed as a modifier at the top level; Datadog documents no meaning for it and publishes no query with it. In a value it is part of the value (`@process.args:+x`, `@data.message:+*`). |
| Value group | `env:(prod OR test)`, `@user_perms:(4 6)` | Values of one field. Juxtaposition is AND: `@user_perms:(4 6)` matches an array holding both. |
| Comparison | `@http.status_code:>=400`, `@x:>-1` | Numeric. Also inside a value group: `@http.status_code:(>=400 <500)`. The operator follows the field's `:`: `@port>400` is accepted and never matches (`datadog_comparison_without_colon`). A duration unit (`@duration:>=100ms`) parses, and never matches in a rule (`datadog_duration_in_rule`). |
| Range | `@http.status_code:[400 TO 499]`, `{200 TO 299}`, `[* TO 5]` | `[ ]` inclusive, `{ }` exclusive, `*` an open end, which Logs Search refuses. A bound is any run without whitespace or a closing bracket (`2024-01-01T00:00:00`, `now`); the engine does not check the bounds' kinds or order. |
| Existence | `@attr:*`, `-@attr:*` | The attribute is present, absent. `_exists_:` and `_missing_:` are Observability Pipelines syntax (`datadog_pipelines_only`). |
| CIDR | `CIDR(@network.client.ip, 10.0.0.0/8, fc00::/7)` | The attribute's address is in one of the blocks, IPv4 or IPv6. The engine also accepts an address without a prefix length (`10.0.0.1`). A block written as a value (`@ip:10.0.0.0/8`) is text, and never matches an address in a rule (`datadog_cidr_as_value`). |
| OR and free text | `@a:x OR y` | `y` is free text, not a value of `@a`: write `@a:(x OR y)` (`datadog_or_free_text`). |
| Slashes | `@url:/admin.*/` | Text, not a regular expression (`datadog_slash_regex` when it looks like one). |
| Escaped value | `@my_attribute:hello\:world`, `@x:\-1` | The escaped character as written. A value that starts with `-` escapes it, since `-` there means exclusion (`datadog_unescaped_special`). |

Word operators are case-sensitive. Regular expressions, fuzzy matching, and boosts do not exist: `/` is an ordinary character, and an unescaped `~` or `^` is an error.

### Behaviour recorded on a tenant

1.0 listed these as unverified. The tenant probes of [opentidehq/opentide#1918](https://github.com/opentidehq/opentide/issues/1918) (RFC 0022, open questions 2, 5, and 6) answered them on a live organisation through the rule test API and Logs Search; [RFC 0027](../../rfcs/0027-datadog-live-tenant-corrections.md) has the evidence.

| Question | Answer, and what the engine does |
|----------|----------------------------------|
| Does Cloud SIEM bind AND tighter than OR? (open question 2) | Yes, in rules and in Logs Search, written or implied. `datadog_mixed_boolean` stays a warning, worded as a fact. |
| Are `&&`, `\|\|`, and `!` operators? (open question 2) | Yes, standing alone (`!` touching its operand). Lower-case `and`, `or`, and `not` are words. `datadog_symbol_operator` suggests the word form. |
| `*:term` in a rule (open question 6) | The rule API refuses it; Logs Search takes it. An error under `rule`. |
| An unescaped `:` in a value (open question 6) | Both APIs refuse it; `\:` escapes it. An error in both profiles, except in a value group of `tags` (`tags:(env:prod)`), which both take. |
| Open and mixed range bounds (open question 6) | Rules take an open bound; Logs Search refuses it (an error under `search`). Mixed brackets stay a warning. |
| `_exists_:`, a space after `:` (open question 6) | Unchanged: `_exists_:` and `_missing_:` are warnings, a space after `:` is accepted. |
| Duration units in a comparison (open question 6) | Accepted, never match in a rule (`datadog_duration_in_rule`). |
| Is there a maximum query length? (open question 5) | None was hit; none is checked. |

### Catalogues

Three catalogues, generated from Datadog's published sources (facts only; no documentation text is copied), serve hover and completion. None makes a finding ([Requirements](#requirements)).

| Catalogue | Source | Holds |
|-----------|--------|-------|
| Attributes | The "Default Standard Attributes" table of DataDog/documentation (BSD-3-Clause) | The 9 reserved attributes, searched by their bare name, and 199 standard attributes, searched as `@name`, each with its type, group, and products |
| Sources | The 204 integration log pipelines of DataDog/integrations-core (`*/assets/logs/*.yaml`, BSD-3-Clause) | The 219 `source:` values the pipelines select, and the attribute paths each sets |
| Template variables | Datadog's security notification variables page | The variables, conditionals, and helpers of a rule's `message`. Used by the [datadog-1.0](../platforms/datadog-1.0.md) block, not by this language |

### Highlighting

Captures are from opentide's frozen HighlightSpec ([`highlights/spec.toml`](https://github.com/opentidehq/opentide/blob/development/highlights/spec.toml), legend 0.3.3). This language adds no capture. A capture comes from a token's kind and the node that holds it.

| Token | Example | Capture |
|-------|---------|---------|
| An attribute path, a tag key, a reserved attribute, a quoted field name | `@evt.outcome`, `source`, `"service.status"` | `property` |
| A calculated field | `#duration_ms` | `variable` |
| The field separator, also in `*:*` | `:` | `operator` |
| A wildcard, and the `*` of `*:term` | `*`, `?` | `operator` |
| A modifier | `-`, `+` | `operator` |
| A comparison operator | `>`, `>=`, `<`, `<=` | `operator` |
| A Boolean operator, the range keyword, and the symbol operators | `AND`, `OR`, `NOT`, `TO`, `&&`, `\|\|` | `keyword` |
| `CIDR` | `CIDR(` | `function.builtin` |
| A CIDR block, an escape | `10.0.0.0/8`, `\:` | `constant` |
| A phrase, closed or not | `"hello world"` | `string` |
| A term's text, and a range bound that is not a number | `FAILURE`, `web-api`, `now` | `string` |
| A number, with or without a unit | `400`, `100ms` | `number` |
| A bracket | `( ) [ ] { }` | `punctuation.bracket` |
| The comma of `CIDR(…)` | `,` | `punctuation.delimiter` |
| A token in an error node, a trailing backslash | | `error` |

An unescaped `!`, `~`, `^`, `<`, or `>` inside a term has no capture. The TextMate grammar scopes `AND`, `OR`, and `NOT` as logical operators in upper case only, as it does for Lucene.

Tide YAML injects the language at `configurations.datadog.queries[].query` (profile `rule`) and at `response.procedure.searches[].query` when `system` is `datadog` (profile `search`). A case's `condition` and the block's `message` are not this language ([datadog-1.0](../platforms/datadog-1.0.md)).

### Diagnostics

Codes are stable. The engine reports each with a range; the messages are not normative. Every code has a conformance query that triggers it, `fixtures/languages/datadog/invalid/<code>.<profile>.datadog`, and reports nothing else. The language has no comment syntax, so a fixture names its code in its file name, as the Exabeam fixtures do.

| Code | Severity | Trigger | Example |
|------|----------|---------|---------|
| `datadog_parse_error` | error | A syntax error outside a range: an unbalanced bracket, a dangling operator (`a OR`, `AND a`), an empty group, a field with no value, two modifiers in a row, an unclosed phrase, a trailing backslash, `CIDR(` with no attribute or nothing after a `,`, a group nested past 1,000 levels | `service:(web OR api`; `@user:`; `--a` |
| `datadog_unescaped_special` | error | An unescaped `!` inside a term (once per term), which Datadog reads as NOT, or a field's value that starts with an unescaped `-` | `foo!bar`; `@x:-1` |
| `datadog_comparison_without_colon` | error | A word, then a comparison operator, then a number or an `@attribute`, with no `:` before the operator: accepted, never matches | `@port>400` |
| `datadog_regex` | error | An unescaped `~` or `^` inside a term (once per term) | `@msg:foo~2` |
| `datadog_cidr` | error | `CIDR` whose first argument is not an `@attribute`, with no block after the attribute, or with a block that is not an IPv4 or IPv6 address with an optional prefix length in range (0 to 32, 0 to 128) | `CIDR(network.client.ip, 10.0.0.0/8)`; `CIDR(@ip, 10.0.0.300)`; `CIDR(@ip)` |
| `datadog_range` | error; warning for mixed brackets | Error: a syntax error inside a range (a missing bound, a missing `TO`, a third bound, no closing bracket), a `to` spelled in any case but `TO`, or, under `search`, an open bound (`*`). Warning: an inclusive bracket with an exclusive one | `@x:[1 to 5]`; `@x:[1 5]`; `@x:[443 TO *]` under `search`; `@x:[1 TO 5}` (warning) |
| `datadog_mixed_boolean` | warning | An OR beside an AND, written or implied, at one level without parentheses, at the top or in a value group. The message says AND binds tighter | `service:x status:error OR warning`; `@SourceFileName:(*.exe OR *.rar *.7z)` |
| `datadog_lowercase_operator` | warning | A one-word term spelling `and`, `or`, or `not` in any case but upper, between two clauses neither of which is free text, or anywhere in a value group | `@a:1 and @b:2`; `@t:(k OR n or E)` |
| `datadog_curly_quote` | warning | A curly quote, `“` or `”`. A pair is reported once, on its opening quote | `@evt.name:“Console Login”` |
| `datadog_wildcard_in_phrase` | warning | A `*` or `?` next to a letter or a digit inside quotes (not in a quoted field name): it is a literal character, so the phrase never matches what it seems to. `"*"` and `"SELECT *"` are not reported | `"*mimikatz*"` |
| `datadog_unescaped_colon` | error | An unescaped `:` inside a term after the field's own colon (once per term), which both APIs refuse, also a `key:value` inside a value group. A value group of `tags` is the exception | `@usr.id:system:serviceaccount:x` |
| `datadog_symbol_operator` | warning | `&&` or `\|\|` standing alone between clauses, `!` as NOT, or `&&` and `\|\|` glued inside a term | `a && b`; `!@a:x`; `a&&b` |
| `datadog_detached_operator` | warning | The exclusion `-` followed by whitespace | `- @login_type:k` |
| `datadog_full_text_in_rule` | error | `*:term` under the `rule` profile, which the rule API refuses | `*:mimikatz` |
| `datadog_calculated_field_in_rule` | warning | A calculated field (`#name:`) under the `rule` profile: accepted, never matches | `#duration_ms:>500` |
| `datadog_duration_in_rule` | warning | A duration unit in a comparison or a range bound under the `rule` profile: accepted, never matches | `@duration:>1s` |
| `datadog_cidr_as_value` | warning | Under the `rule` profile, a value without a wildcard that is a CIDR block with a `/`: text, never an address range | `@network.client.ip:10.0.0.0/8` |
| `datadog_slash_regex` | warning | A value between slashes that looks like a regular expression (holds `+`, `\|`, `$`, `.*`, `.+`, `.?`, `\d`, `\w`, `\s`, `\b`, or `\.`) | `@http.url:/admin.*/` |
| `datadog_or_free_text` | warning | A bare word right after `OR` and a field clause: free text, not a value of that field. Once per OR | `@evt.outcome:FAILURE OR SKIPPED` |
| `datadog_pipelines_only` | warning | Observability Pipelines syntax: the field `_exists_` or `_missing_`, or a quoted field name | `_exists_:service`; `"service.status":disabled` |
| `datadog_unknown_attribute` | hint | A bare key with an unescaped `.`, searched as a tag where an `@attribute` was probably meant. Not the first argument of `CIDR` (that is `datadog_cidr`) | `evt.name:ConsoleLogin` |

A hint is reported as a note in `--json` output and never fails a run, `--strict` included. `opentide explain <code>` describes each code.

## Relationships

- [datadog-1.0 platform](../platforms/datadog-1.0.md): a block's `queries[].query` uses the `rule` profile; its live validation is the tenant check
- [rule-1.0](../objects/rule-1.0.md) and [rule-1.1](../objects/rule-1.1.md): `searches[]` with `system: datadog` use the `search` profile
- [validation](../validation.md#language-diagnostics): how language errors, warnings, and hints are reported
- [elastic-1.0](../platforms/elastic-1.0.md) and [graylog-1.0](../platforms/graylog-1.0.md): Lucene dialects, a different language with no precedence between AND and OR
- [RFC 0022](../../rfcs/0022-datadog-cloud-siem-platform.md): research, sources, the evidence from Datadog's published queries, and the open questions
- [opentidehq/opentide#1918](https://github.com/opentidehq/opentide/issues/1918): the tenant probes that settled [the open questions](#behaviour-recorded-on-a-tenant)

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| Profile of a `.datadog` file | `search` | `opentide validate query --position rule` |
| Profile of a block's query | `rule` | none |
| Profile of a `system: datadog` hunt | `search` | none |
| Operator precedence | AND before OR | none |
| An attribute no catalogue lists | no finding | none |
| Empty query | parses with no finding; the block's model refuses an empty `queries[].query`, and `validate query` refuses an empty file | none |

## Examples

A detection rule's query (profile `rule`):

```text
source:okta @evt.name:user.session.start @evt.outcome:SUCCESS
-CIDR(@network.client.ip, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7)
```

A value group, a range, a comparison, and an escaped value (profile `rule`):

```text
source:nginx service:(web-store OR checkout) @http.status_code:[500 TO 599]
@network.bytes_written:>=1000000 -@http.url_details.path:\/healthz*
```

A hunt (profile `search`), where `*:term` and a calculated field are allowed:

```text
(*:mimikatz OR "sekurlsa logonpasswords" OR invoke\ mimi*) #duration_ms:>500
```

| What | Diagnostic |
|------|------------|
| `service:azure-service-bus status:error OR warning` | `datadog_mixed_boolean`: read as `(service:azure-service-bus status:error) OR warning`; write `status:(error OR warning)` |
| `@SourceFileName:(*.exe OR *.rar *.7z OR *.zip)` | `datadog_mixed_boolean`: `*.rar *.7z` asks for a name ending in both |
| `- @login_type:(k OR n or E)` | `datadog_mixed_boolean`, `datadog_lowercase_operator`, `datadog_detached_operator` |
| `@http.status_code:[400 to 499]` | `datadog_range`: write `TO` |
| `CIDR(network.client.ip, 10.0.0.0/8)` | `datadog_cidr`: write `@network.client.ip` |
| `*:mimikatz` in a rule | `datadog_full_text_in_rule` (error) |
| `@port>400` | `datadog_comparison_without_colon`: write `@port:>400` |
| `@url:http://x:8080/y` | `datadog_unescaped_colon`: write `@url:http\://x\:8080/y` |

Fixtures: [fixtures/languages/datadog/valid/](../../fixtures/languages/datadog/valid/) (each clean under the profile its name gives, `<name>.<profile>.datadog`) and [invalid/](../../fixtures/languages/datadog/invalid/) (at least one per code, `<code>.<profile>.datadog`, each reporting its code and nothing else). Each was checked with opentide built with RFC 0027's changes (1.0's with opentide 1.2.0): `opentide validate query --platform datadog --file <path> --position <profile>` for the errors, and the MCP `validate_query` tool, which also returns warnings and hints, for every fixture.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.1 | 2026-12-10 | Settled by the tenant probes of [opentidehq/opentide#1918](https://github.com/opentidehq/opentide/issues/1918) ([RFC 0027](../../rfcs/0027-datadog-live-tenant-corrections.md)): AND before OR is a fact; `!` is NOT and `&&`, `\|\|`, `!` are operators; `<` and `>` inside a term are literal; `*:term` in a rule and a second `:` in a value are errors; an open range bound is an error under `search`; new codes `datadog_comparison_without_colon` (error), `datadog_duration_in_rule`, `datadog_cidr_as_value`, `datadog_slash_regex`, and `datadog_or_free_text` (warnings) for forms Datadog accepts and never matches. |
| 1.0 | 2026-12-04 | Initial normative spec ([RFC 0022](../../rfcs/0022-datadog-cloud-siem-platform.md)), recording what opentide 1.2.0 implements: language id `datadog`, the grammar with AND before OR (unverified on Cloud SIEM, [opentidehq/opentide#1918](https://github.com/opentidehq/opentide/issues/1918)), the `rule` and `search` profiles, 16 stable `datadog_*` diagnostics, highlighting on the existing HighlightSpec, and the attribute, source, and template-variable catalogues. Checked against the 2,895 vendored queries Datadog publishes: every error it reports there is a reasoned exception. |
