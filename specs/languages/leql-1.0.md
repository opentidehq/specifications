---
spec: language-leql
version: "1.0"
schema_id: null
status: normative
supersedes: null
---

# LEQL, the Log Entry Query Language

<Callout type="warn">
**Maturity: beta.** Accepted with [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md). The grammar is Rapid7's published reference (the pages *Components for Building a Query* and the *Custom Detection Rules FAQ*, read on 2026-12-25); no query has been compared with Rapid7's own parser. Where the reference says nothing, this spec states opentide's reading and marks it **(unverified)**; the levels of [Diagnostics](#diagnostics) follow from it: a rule Rapid7 documents is an error, a reading of opentide's is never more than a warning.
</Callout>

## Summary

LEQL is the query language of Rapid7 SIEM's Log Search and of its custom detection rules. It has the language id `leql` and the file extension `.leql`. A query is a `where(…)` clause of key-value conditions and keyword searches, then optional `groupby`, `calculate`, `having`, `sort`, `limit` and `timeslice`, with `select` first. A detection rule adds `from(event_type = …)` in front and keeps only `where`.

The keys of most event types, their types and their closed lists of values come from Rapid7's published JSON Schemas, one per event type ([Catalogues](#catalogues)).

## Requirements

- An implementation MUST parse every query of the three [profiles](#profiles) into a lossless tree, and MUST report each error with a code of [Diagnostics](#diagnostics), never by panicking or by dropping the query.
- In profile `rule`, a query MUST be `from(event_type = <type>)` then one `where(…)` with a condition on at least one key (`leql_rule_needs_from`, `leql_rule_needs_where`), and MUST NOT use any other clause (`leql_clause_in_rule`): "subqueries, groupby clauses, and calculate functions are not supported in custom detection rules".
- In profile `rule`, a query MUST NOT search by keyword (`leql_keyword_in_rule`), and conditions MUST be joined by an explicit `AND` or `OR` (`leql_implicit_and`). Both are the FAQ's rules for rule logic.
- `AND` MUST bind tighter than `OR`, as the reference states.
- A value outside a key's closed list MUST be an error (`leql_unknown_value`): a JSON Schema `enum` is closed. A value in the list only in another letter case is a warning (`leql_value_case`), since the case rule of `=` is not documented. A prefix or substring operator is an error only when it matches none of the list's values.
- An event type with no published schema, or a key its schema does not list, MUST NOT be an error: the schemas leave their properties open and Rapid7 has event types without one ([Catalogues](#catalogues)). They are warnings.
- `select` MUST be the first clause and MUST NOT be used with `groupby` or `calculate` (`leql_select`), and a `having` on a function with a key MUST name one its query calculates (`leql_having`), as the reference requires. `having(count > 15)` needs no `calculate`: it is the reference's own example.
- Every function this spec calls proved MUST be proved as [Verification](#verification) says.

## Definition

### Profiles

| Profile | Used for | Allowed |
|---------|----------|---------|
| `rule` | `configurations.rapid7.query` | `from(event_type = …)` then one `where(…)`; key-value conditions only, with explicit `AND` and `OR` |
| `search` | `.leql` files, hunts with `system: rapid7`, `opentide query` | every clause; no `from` |
| `exception` | the filter [exclusions](../exclusions.md) compile, and Rapid7's LEQL exceptions | one `where(…)`, key-value conditions only |

### Lexical structure

- **Words.** Operators, clause names, function names, `AND`, `OR`, `NOT`, `ALL`, `IP`, `NOCASE` and `loose` are case-insensitive (`not contains-any`, `calculate(COUNT)`, `all(a, b)`).
- **Operators with hyphens** are one token: `STARTS-WITH`, `ISTARTS-WITH`, `STARTS-WITH-ANY`, `ISTARTS-WITH-ANY`, `CONTAINS-ANY`, `ICONTAINS-ANY`, `CONTAINS-ALL`, `ICONTAINS-ALL`.
- **Comparison operators:** `=`, `!=`, `>`, `>=`, `<`, `<=`, `==` and `!==` (between two keys), and the negated forms `!>`, `!>=`, `!<`, `!<=`.
- **Strings** are in double, single or triple single quotes. Inside quotes a backslash is an ordinary character (`where(path="C:\Windows")`) and there is no escape for the closing quote: a value with `"` takes single quotes, one with both takes triple quotes. An unquoted value runs to white space, a comma or a bracket, and writes a backslash twice (`C:\\Windows`).
- **Numbers** are signed or unsigned integers and floating-point values, in plain or scientific notation (`-1e-03`, `6.0221409e+23`). Rapid7 treats a number outside Java's `long` or `double` as a string.
- **Regular expressions** are `/…/`, RE2, with the flag `i`, named groups `(?P<name>…)` and `\/` for a slash.
- **Addresses:** `IP(a.b.c.d/n)`, IPv4 with a prefix from `/1` to `/32`, only as the value of a key-value condition ("IP() on its own does not work").
- **Keys** are literal (`result`), quoted (`"geoip_country_name"`), dotted (`process.cmd_line`), with `*` for one level or array item (`key.*.field`) and digits for an array index (`key.0`); `#log` is the log a line came from, in `groupby`. `key/` tests that a key is present.
- **Variables:** `${name}` is an organisation's LEQL variable, as a value or a list (`asset in ${pci_assets}`).

### Grammar

```
query      = [ select ] [ from ] [ where ] { clause }            (profile rule: from and where, nothing else)
from       = "from" "(" "event_type" "=" ( word | string ) ")"
where      = "where" "(" expr [ "," "loose" ] ")"
expr       = and { "OR" and }
and        = unary { ( "AND" | implicit ) unary | "NOT" unary }
unary      = [ "NOT" ] atom
atom       = "(" expr ")" | condition | keyword
condition  = keys op value | key "/" | key ( "==" | "!==" ) key
keys       = key { "," key } | "ALL" "(" key { "," key } ")"
op         = "=" | "!=" | ">" | ">=" | "<" | "<=" | "!>" | "!>=" | "!<" | "!<="
           | [ "NOT" ] family
family     = "IN" | "IIN" | "CONTAINS" | "ICONTAINS" | "STARTS-WITH" | "ISTARTS-WITH"
           | "CONTAINS-ANY" | "ICONTAINS-ANY" | "CONTAINS-ALL" | "ICONTAINS-ALL"
           | "STARTS-WITH-ANY" | "ISTARTS-WITH-ANY"
value      = word | string | number | regex | "IP" "(" cidr ")" | "NOCASE" "(" value ")"
           | "[" value { "," value } "]" | variable
keyword    = word | string | regex
clause     = groupby | calculate | having | sort | limit | timeslice
groupby    = "groupby" "(" key { "," key } ")"                     (at most 5 keys)
calculate  = "calculate" "(" function ")"
function   = "count" | "bytes" | ( "sum" | "average" | "unique" | "min" | "max"
           | "sd" | "standarddeviation" | ( "percentile" | "pctl" ) "(" number ")" ) ":" key
having     = "having" "(" function op number ")"
sort       = "sort" "(" ( "asc" | "desc" ) ")"
limit      = "limit" "(" number { "," number } ")"
timeslice  = "timeslice" "(" ( number | duration ) ")"            (1 to 200, or s, m, h, d, in lower case as documented)
select     = "select" "(" key [ "as" word ] { "," key [ "as" word ] } ")"
```

- `implicit` is two terms side by side. The reference reads it as `AND` between keywords; a search keeps that reading, and profile `rule` refuses it.
- `a NOT b` is `a AND NOT b`, as the reference's table defines it. How `NOT` binds against `OR` is not documented **(unverified)**: `NOT` before an `OR` that no parentheses close is `leql_not_precedence` (warning).
- `!=` takes a list as well as a value (`key != ["aaa", "bbb"]`). `NOT` comes before an operator family; `!` before `=`, `>`, `>=`, `<`, `<=` and `==` (`leql_bad_negation` for the other pairings).
- Clause order: only `select` first is documented. The other clauses are read in any order; an order other than the reference's own (`where`, `groupby`, `calculate`, `having`, `sort`, `limit`, `timeslice`) is `leql_clause_order` (warning) **(unverified)**.
- `loose` makes a condition case-insensitive and partial. Whether a rule accepts it is not documented **(unverified)**: in profile `rule` it is `leql_loose_in_rule` (warning).

### Catalogues

Rapid7 publishes one JSON Schema (draft 2020-12) per event type at `log-entry-schema.idr.insight.rapid7.com/schemas/<type>/latest/<type>.schema.json`: 31 event types on 2026-12-24. Their keys are the paths of each schema's properties, through `$ref` and array items; some keys have a closed list (`enum`). For each event type the catalogue holds its keys with their type, format, description and aliases (`x-aliases`), and the closed lists.

- **Not bundled.** The schemas carry no licence. `opentide catalogs sync rapid7` fetches them on the user's machine and records the fetch date and a SHA-256 per schema. Without a synced catalogue the key and value checks report that they did not run; they never pass in silence.
- **Open by default.** No schema sets `additionalProperties`, so each leaves its properties open, and `source_json` and `custom_data` hold vendor fields by design. A key a schema does not list is `leql_unknown_key` at warning.
- **Not every event type.** Rapid7's own API examples count event types with no published schema (`anomalous_data_transfer`), and the Raw Logs and Unparsed Data log sets have none (FAQ). An event type outside the catalogue is `leql_unknown_event_type` at warning, naming the nearest; its keys are not checked.
- A tenant can add a live catalogue from Log Search's top keys (`GET /management/logs/{id}/topkeys`), which replaces the synced one for that tenant.

### Diagnostics

| Code | Level | Trigger | Source |
|------|-------|---------|--------|
| `leql_parse_error` | error | the query does not parse | grammar |
| `leql_rule_needs_from` | error | profile `rule` without `from(event_type = …)` | Terraform provider |
| `leql_rule_needs_where` | error | profile `rule` without a `where(…)` that tests a key | Terraform provider |
| `leql_clause_in_rule` | error | any clause but `from` and `where` in profile `rule` | DaC page |
| `leql_keyword_in_rule` | error | a keyword, string or bare regular expression term in profile `rule` or `exception` | FAQ |
| `leql_implicit_and` | error | two terms with no `AND` or `OR` between them, profile `rule` or `exception` | FAQ |
| `leql_bad_negation` | error | `!` before an operator family, or `NOT` before `=`, `>`, `>=`, `<`, `<=`, `==` | reference |
| `leql_bad_cidr` | error | `IP()` outside a key-value condition, not IPv4, or a prefix outside `/1` to `/32` | reference |
| `leql_bad_regex` | error | a regular expression RE2 refuses | reference |
| `leql_groupby_keys` | error | more than 5 `groupby` keys | reference |
| `leql_timeslice` | error | `timeslice` outside 1 to 200, or a unit other than s, m, h, d | reference |
| `leql_select` | error | `select` not first, or with `groupby` or `calculate` | reference |
| `leql_having` | error | `having` names a function with a key (`unique:k`) that the query does not calculate; `count` needs none | reference |
| `leql_unknown_value` | error | a value outside a closed list in any letter case, or a prefix or substring that matches none of it | the schema's `enum` |
| `leql_value_case` | warning | `=` or `IN` with a value that is in a closed list only in another letter case: whether `=` folds case is not documented **(unverified)** | the schema's `enum` |
| `leql_catalogue_not_synced` | info | no synced catalogue, so the key and value checks did not run | the catalogue |
| `leql_unknown_event_type` | warning | `from(event_type = …)` names no event type of the catalogue; the nearest is suggested | the catalogue |
| `leql_unknown_key` | warning | a key the event type's schema does not list, outside `source_json` and `custom_data` | the catalogue |
| `leql_type_mismatch` | warning | `>` or `<` on a text key, `IP()` on a key that is not an address | the catalogue |
| `leql_not_precedence` | warning | `NOT` before an unparenthesised `OR` | opentide |
| `leql_clause_order` | warning | clauses out of the reference's order | opentide |
| `leql_loose_in_rule` | warning | `loose` in profile `rule` | opentide |

A search has no event type, so `leql_unknown_key` there checks the union of the event types of its log sets.

### Verification

What can be proved is proved, with the shared kernels where they exist ([verus](https://github.com/opentidehq/opentide/blob/development/.agents/skills/verus/SKILL.md)); a new one joins that table.

| # | Function | What is proved |
|---|----------|----------------|
| L1 | Lexing | the tokens tile the source exactly (`opentide_parse::tile` or logos' tiling), so printing the tree gives back the input |
| L2 | Quoted strings | the scan of double, single and triple quotes through `opentide_parse::quote_end` with a LEQL `QuoteRule`: no escape, the end after the closing quote, an unclosed string reported at its start |
| L3 | Depth | nesting of parentheses and brackets past the depth contract is an error, never a stack overflow |
| L4 | `IP()` | four octets 0 to 255 and a prefix 1 to 32, read without overflow on any digits |
| L5 | Numbers | the reading of integers and floats saturates or refuses, never wraps |
| L6 | Durations | `timeslice` and a threshold's `within` through `opentide_core::duration`: the exact value whenever it fits, refused past the limit |
| L7 | Regular expressions | through `opentide_core::re2` with a LEQL dialect: no panic on any pattern, every literal kept |
| L8 | Token equality | the comparison deploy uses ([rapid7-1.0](../platforms/rapid7-1.0.md#reading-a-rule)) is an equivalence, and equal exactly when the token sequences are, the `from` value compared without its quotes |
| L9 | Value writer | a value written for an exclusion reads back to itself, and is refused exactly when no quote style fits |
| L10 | Prefix and substring against a closed list | `leql_unknown_value` exactly when no listed value starts with or contains the text, under the operator's case rule |

The grammar productions and the catalogue are held by the corpus, fixtures and fuzzing, not proved: they mirror the vendor.

## Relationships

- [Rapid7 SIEM](../platforms/rapid7-1.0.md): the platform whose `query` this is.
- [exclusions](../exclusions.md): the `exception` profile is what an exclusion compiles to.
- [The MIR](../mir.md): a `rule` query lowers to a scan of its event type and a filter; a threshold to a windowed aggregate. What the reference leaves open (the case rule of `=` on each key type, `NOT` on a missing key) lowers to an open value, never a guess.
- [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md): research and decisions.

## Defaults & overrides

| Setting | Default |
|---------|---------|
| Profile of `configurations.rapid7.query` | `rule` |
| Profile of a `.leql` file and a `system: rapid7` hunt | `search` |
| Catalogue | the synced one; a tenant's live catalogue replaces it for that tenant |

## Examples

A rule, profile `rule`:

```
from(event_type = ingress_auth)
where(result ISTARTS-WITH "FAILED" AND service = "VPN")
```

A search, profile `search`:

```
where(result ISTARTS-WITH "FAILED") groupby(source_ip) calculate(unique:account) having(unique:account > 20)
```

Refused in profile `rule`, with `leql_implicit_and`, the FAQ's own example:

```
from(event_type = ingress_auth)
where("result" = "FAILED_BAD_PASSWORD" "geoip_country_name" != "United States")
```

## History

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-25 | Normative, maturity beta, with [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md) accepted. Corrected against the reference at acceptance: `!==` and the `!>` family; quoted keys; no escapes inside quotes; `AND` before `OR`; binary `NOT`; `loose`; `timeslice` 1 to 200 (was 1,000) with units; `limit` with several counts; `pctl` and `standarddeviation`; `select` and `having` rules; keyword search refused in rules (`leql_keyword_in_rule`); only `select` first is a documented order; the catalogue is synced, not bundled; unknown event types and keys are warnings, since the schemas are open and do not cover every event type; Verification. |
| 0.1 | 2026-12-24 | Draft with [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md). |
