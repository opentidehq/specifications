---
spec: language-leql
version: "0.1"
schema_id: null
status: draft
supersedes: null
---

# LEQL, the Log Entry Query Language

<Callout type="warn">
Draft, proposed by [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md). Nothing here is normative until the RFC is accepted. The grammar follows Rapid7's published LEQL reference; no query has yet been compared with Rapid7's own parser.
</Callout>

## Summary

LEQL is the query language of Rapid7 SIEM's Log Search and of its custom detection rules. It has the language id `leql` and the file extension `.leql`. A query is a `where(…)` clause of key-value and keyword conditions, then optional `groupby`, `calculate`, `having`, `sort`, `limit` and `timeslice`, with `select` first. A detection rule adds `from(event_type = …)` in front and keeps only `where`.

The keys of each event type, their types and their closed lists of values come from Rapid7's published JSON Schemas, one per event type ([Catalogues](#catalogues)).

## Requirements

- An implementation MUST parse every query of the three [profiles](#profiles) into a lossless tree, and MUST report each error with a code of [Diagnostics](#diagnostics), never by panicking or by dropping the query.
- In profile `rule`, a query MUST be `from(event_type = <type>)` then one `where(…)` (`leql_rule_needs_from`, `leql_rule_needs_where`), and MUST NOT use any other clause (`leql_clause_in_rule`).
- Conditions MUST be joined by an explicit `AND` or `OR` in profile `rule` (`leql_implicit_and`): Rapid7 reads two conditions side by side as `AND` in a search, and the rule editor refuses them.
- A key the query's event type does not have, outside its open subtrees, MUST be an error (`leql_unknown_key`): Rapid7 saves such a rule, and it never fires.
- A value outside a key's closed list MUST be an error (`leql_unknown_value`). A prefix or substring operator is an error only when it matches none of the list's values.
- Clauses MUST come in Rapid7's order: `select`, `where`, `groupby`, `calculate`, `having`, `sort`, `limit`, `timeslice` (`leql_clause_order`).

## Definition

### Profiles

| Profile | Used for | Allowed |
|---------|----------|---------|
| `rule` | `configurations.rapid7.query` | `from(event_type = …)` then one `where(…)`, explicit `AND` and `OR` |
| `search` | `.leql` files, hunts with `system: rapid7`, `opentide query` | every clause, in Rapid7's order; no `from` |
| `exception` | the filter [exclusions](../exclusions.md) compile, and Rapid7's LEQL exceptions | one `where(…)` |

### Lexical structure

- Operators that contain hyphens are one token: `STARTS-WITH`, `ISTARTS-WITH`, `STARTS-WITH-ANY`, `ISTARTS-WITH-ANY`, `CONTAINS-ANY`, `ICONTAINS-ANY`, `CONTAINS-ALL`, `ICONTAINS-ALL`. Operators and clause names are case-insensitive.
- Strings are in double, single or triple quotes. An unquoted value runs to white space or a bracket; a backslash in it is written twice (`C:\\Windows`).
- A regular expression is `/…/`, RE2, with the flag `i` and named groups.
- `IP(a.b.c.d/n)` with `/1` to `/32`; `NOCASE(v)`; the `loose` modifier.
- Keys are dotted paths (`process.cmd_line`), with `*` for one level (`key.*.field`). `key/` tests that a key is present.
- `${name}` refers to an organisation's LEQL variable.

### Grammar

```
query      = [ "from" "(" "event_type" "=" value ")" ] where [ groupby ] [ calculate ] [ having ] [ sort ] [ limit ] [ timeslice ]
where      = "where" "(" expr ")"
expr       = term { ( "AND" | "OR" ) term }
term       = [ "NOT" ] ( "(" expr ")" | condition | keyword )
condition  = keys op value | keys "/" | key "==" key
keys       = key | key { "," key } | "ALL" "(" key { "," key } ")"
op         = "=" | "!=" | ">" | ">=" | "<" | "<=" | [ "NOT" ] family
family     = "IN" | "IIN" | "CONTAINS" | "ICONTAINS" | "STARTS-WITH" | "ISTARTS-WITH" | the -ANY and -ALL forms
```

`groupby` takes up to 5 keys; `calculate` one of `count`, `sum`, `average`, `unique`, `min`, `max`, `percentile(N)`, `sd`, `bytes`; `timeslice` 1 to 1,000 slices or a duration.

### Catalogues

The bundled catalogue holds, per event type, its keys with their type, format, description and aliases, and the closed lists of values. It is generated from Rapid7's event-type JSON Schemas (draft 2020-12, at `log-entry-schema.idr.insight.rapid7.com/schemas/<type>/latest/<type>.schema.json`): 31 event types and 1,007 keys on 2026-12-24, 47 of them with a closed list. Each sync records the fetch date and a SHA-256 per schema. The subtrees `source_json` and `custom_data` are open: any key below them passes. A tenant can add a live catalogue from Log Search's top keys.

### Diagnostics

| Code | Level | Trigger |
|------|-------|---------|
| `leql_parse_error` | error | the query does not parse |
| `leql_rule_needs_from` | error | profile `rule` without `from(event_type = …)` |
| `leql_rule_needs_where` | error | profile `rule` without `where(…)` |
| `leql_clause_in_rule` | error | `select`, `groupby`, `calculate`, `having`, `sort`, `limit` or `timeslice` in profile `rule` |
| `leql_implicit_and` | error | two conditions with no `AND` or `OR` between them, profile `rule` |
| `leql_clause_order` | error | clauses out of Rapid7's order |
| `leql_bad_negation` | error | `!` before an operator family, or `NOT` before `=` |
| `leql_bad_cidr` | error | `IP()` with a prefix outside `/1` to `/32` |
| `leql_bad_regex` | error | a regular expression RE2 refuses |
| `leql_groupby_keys` | error | more than 5 `groupby` keys |
| `leql_unknown_event_type` | error | `from(event_type = …)` names no published event type; the nearest is suggested |
| `leql_unknown_key` | error | a key the event type does not have, outside the open subtrees |
| `leql_unknown_value` | error | a value outside a closed list, or a prefix or substring that matches none of it |
| `leql_type_mismatch` | error | `>` or `<` on a text key, text on a number key, `IP()` on a key that is not an address |

A search has no event type, so `leql_unknown_key` there checks the union of the event types of its log sets, as a warning.

## Relationships

- [Rapid7 SIEM](../platforms/rapid7-1.0.md): the platform whose `query` this is.
- [exclusions](../exclusions.md): the `exception` profile is what an exclusion compiles to.
- [The MIR](../mir.md): a `rule` query lowers to a scan of its event type and a filter; a threshold to a windowed aggregate.
- [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md): research and decisions.

## Defaults & overrides

| Setting | Default |
|---------|---------|
| Profile of `configurations.rapid7.query` | `rule` |
| Profile of a `.leql` file and a `system: rapid7` hunt | `search` |
| Catalogue | bundled; a tenant's live catalogue replaces it for that tenant |

## Examples

A rule, profile `rule`:

```
from(event_type = ingress_auth)
where(result ISTARTS-WITH "FAILED" AND service = "VPN")
```

A search, profile `search`:

```
where(result ISTARTS-WITH "FAILED") groupby(source_ip) calculate(unique:account) having(unique > 20)
```

## History

| Version | Date | Change |
|---------|------|--------|
| 0.1 | 2026-12-24 | Draft with [RFC 0037](../../rfcs/0037-rapid7-siem-leql.md). |
