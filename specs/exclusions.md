---
spec: exclusions
version: "1.11"
schema_id: exclusions.policy::1.0
status: normative
supersedes: null
---

# Exclusions

## Summary

An exclusion removes matches of a rule that are expected on some tenants, for a stated reason, until a date. It is one small entry: a name, a reason, an owner, an expiry, and a `match`, a list of conditions over the platform's own fields. The entry lives in the rule's platform block (`configurations.<platform>.exclusions`; on [`rule::2.0`](objects/rule-2.0.md), `rule.detection.<platform>.exclusions`) or in one configuration file, `.opentide/configurations/exclusions.toml`. It is not an object family: there is no `objects/exclusions/` and no `exclusion::1.0`.

Deploy compiles the entries that apply to a tenant into the rule it sends there. An entry stops applying the day after `expires`. Because a deployed query does not change by itself, deploy records what it applied, and a nightly job redeploys every rule that still carries an expired exclusion.

This spec is the normative text of accepted [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md). The file's contract is `exclusions.policy::1.0`; the record's is `exclusions.state::1.0`. Each platform spec has an **Exclusions** section with its mode, where the filter lands, and its operators.

## Requirements

The entry:

- An implementation MUST read both homes with one model and compile them with one compiler, shared by `validate`, the language server, `deploy`, its dry run, `validate query --live`, `drift` and `backtest`.
- Every entry MUST have `name`, `reason` and `owner`. Every entry MUST have `expires`, except a rule exclusion with no `tenants`.
- String comparisons MUST ignore case. A platform that cannot compare an operator, or a value, without case MUST refuse it (`exclusion_operator_unsupported`) and MUST NOT compile a narrower or a wider filter.
- An entry that applies and cannot be compiled MUST fail `validate`, and MUST fail that rule on that tenant at deploy before any HTTP call. It MUST NOT be dropped.
- The form used before this spec (`query`, `tenant`) MUST be `exclusion_invalid`, with the rewrite in the message. Implementations MUST NOT read it, and MUST NOT deploy a rule that holds it.

Compiling:

- For a rule `R` with applicable entries `E1 … En`, the deployed rule MUST match exactly when `R and not (E1 or … or En)`: over the rows `R` returns where the filter lands after the query, and over the events `R` reads where it lands before the rule groups or orders them ([What an exclusion reaches](#what-an-exclusion-reaches)).
- An exclusion only removes alerts. An entry that could make a rule alert where it did not MUST be refused (`exclusion_adds_alerts`), and so MUST one that cannot be shown not to, with a message that says [what to do instead](#what-the-finding-says).
- A match whose field is missing or null MUST NOT be excluded by a condition on that field, and MUST NOT be lost because the comparison answered null. A platform spec states how, or marks it **(unverified)**.
- `field` and every value MUST be checked and escaped by the compiler. Text of an entry MUST NOT be able to change the structure of the query. `raw` is the one exception, and is checked as [Raw filters](#raw-filters) says.
- The compiled query MUST pass the platform's offline language check, as the base query does.

Dates:

- Deploy MUST read the date once, in UTC, at the start of the run, and use it for every rule and tenant of the run. An entry applies while that date is on or before `expires`.
- `validate` MUST NOT fail because a date passed.
- A deploy that persists state MUST record the exclusions it applied ([The record](#the-record)).
- The hygiene job MUST run on the default branch only and MUST NOT commit to it anything other than the deploy's state write-back.

## Definition

### Terms

| Term | Meaning |
|------|---------|
| **Rule exclusion** | An entry of `configurations.<platform>.exclusions`, the path `rule::1.x` has; on `rule::2.0` it is `rule.detection.<platform>.exclusions`, as [platforms](platforms/index.md#where-a-rule-revision-puts-each-field) reads every such path |
| **Workspace exclusion** | An `[[exclusions]]` entry of `exclusions.toml` |
| **Target** | A workspace exclusion targets a block when its `match` has the platform and its `rules`, `flags` and `status` conditions hold |
| **Applicable** | An entry applies to (rule, platform, tenant, date) when it is in the block or targets it, reaches the tenant, is `enabled`, and the date is on or before `expires` |
| **Mode** | How a platform realises an exclusion: `inline` (compiled into the query or the rule's own filters), `native` (the vendor's per-rule exception) or `unsupported` |

Suppression, which groups repeated alerts over time, is not an exclusion. Elastic's and Sysdig's block `exceptions` are what the author manages directly, with no tenant and no expiry; they are unchanged.

### The entry

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | `^[a-z0-9][a-z0-9-]{0,62}$`. Unique in its home, and across both homes for one rule and platform. No `_`: names become Falco and Sigma identifiers with `-` written `_`, and two names must not become one. |
| `reason` | string | yes | Why the matches are expected. Never sent to a vendor. |
| `owner` | string | yes | The team or person accountable. The hygiene job groups by it. |
| `expires` | date `YYYY-MM-DD` | yes, except a rule exclusion with no `tenants` | The last day it applies, inclusive, in UTC. A TOML date or a string. |
| `ticket` | string | optional | A URL or key of the decision. |
| `enabled` | boolean | optional, default `true` | `false` keeps the entry without applying it. |
| `match` | list of [conditions](#conditions); in the file, a table of them by platform | yes, or `raw` | All conditions hold. |
| `false_positive` | string | rule only, optional | The `name` of the entry of the rule's `fidelity.false_positives` that explains these matches. Required on a rule with a [contract](contracts.md#exclusions-and-the-proof). A name the rule does not have is `exclusion_invalid`, as the key is on `rule::1.x`, which has no such list. Never sent to a vendor. |
| `tenants` | list[string] | rule only, optional | Tenants of the block it applies to. Omitted: every tenant the block reaches. |
| `raw` | string | rule only, instead of `match` | A filter in the block's language ([Raw filters](#raw-filters)). |
| `let` | map[string, string \| number \| boolean] | rule only, KQL only, with `raw` | `let` bindings written before the query. |
| `conditions` | table | file only, yes | Which rules, tenants and statuses ([The file](#the-file)). |

A rule exclusion has exactly one of `match` and `raw`. Text fields are not blank and hold no control character. A rule exclusion without `tenants` is knowledge about the detection, true everywhere, and reviewed as the query is; that is why it may have no end.

### Conditions

A condition is a `field` and exactly one operator.

| Operator | Value | Holds when the field |
|----------|-------|----------------------|
| `is` | string, number or boolean, or a non-empty list of them | equals the value, or one of them |
| `contains` | string | contains the value |
| `starts_with` | string | starts with the value |
| `ends_with` | string | ends with the value |
| `cidr` | an IPv4 or IPv6 network, or a non-empty list of them | is an address in one of the networks |

- `field` is a field name of the platform's language (`DeviceName`, `src_ip`, `@usr.name`, `$e.principal.hostname`). Text that is not one is `exclusion_field`, and so is a column the query no longer returns where the language fails on it ([the compiled filter](#the-compiled-filter)).
- A string value is literal: `*`, `?` and `\` have no meaning. It is not empty and holds no control character. An empty string would match everything.
- A network has no host bits set (`10.20.0.0/24`, not `10.20.0.7/24`) and is never `/0`, which would match everything.

There is no regular expression, existence test, negated condition or lookup: each has a dialect per vendor. A need beyond the five operators is a rule exclusion with `raw`.

### Raw filters

`raw` is text of the block's language, in a rule only. Its first character says which of two forms it is, and each language has one:

| Form | Languages | `raw` says | Where it lands |
|------|-----------|------------|----------------|
| Stages, starting with `\|` | KQL, SPL, CQL, ES\|QL | which rows **stay** (`\| where DeviceName != "build-01"`) | appended after the compiled filter, in composition order |
| An expression | S1QL, Lucene (Carbon Black Cloud, Graylog), Exabeam, Datadog, YARA-L | which matches are **removed** (`src_ip IN "Scanners"`) | one more term of the negated group; on Exabeam, one that reads a context table is a [negated group of its own](platforms/exabeam-1.0.md#exclusions) |

The engine parses it in place and checks two things:

1. It is a filter, else `exclusion_not_a_filter`. Stages are only: KQL `where`, `filter`, `search` and `join kind=leftanti`; SPL `search`, `where` and `regex`; a CQL filter expression, a negatable filter function or `regex`; ES|QL `WHERE`. An expression is one boolean expression with no pipe.
2. The compiled query parses, else `exclusion_query`.

A `let` name that two applicable entries bind to different values, or that the query declares, is `exclusion_let`; so is a value that is not a string, a number or a boolean. HarfangLab, Sysdig, and Elastic outside `esql` rules take no `raw` (`exclusion_operator_unsupported`): their exclusions are structures, not text.

### The file

`.opentide/configurations/exclusions.toml` holds `[[exclusions]]` and an optional `[settings]`. It is configuration: it is never shared, and merges across the [configuration layers](configuration.md#merge-layers) as `backtest.toml` does, an entry replacing an earlier layer's entry of the same `name` whole, in place.

```toml
schema = "exclusions.policy::1.0"   # optional

[settings]
max_lifetime = "365d"   # the longest `expires` of an entry added or changed; the default
warn_before  = "14d"    # when to start listing an entry as expiring; the default

[[exclusions]]
name = "fabrikam-qualys-scanner"
reason = "The Qualys scanner probes every host weekly from 10.20.0.0/24."
owner = "fabrikam-soc"
ticket = "FAB-3121"
expires = 2027-03-31

[exclusions.conditions]
tenants = ["fabrikam"]
flags = ["network-scan"]

[[exclusions.match.sentinel]]
field = "SourceIP"
cidr = "10.20.0.0/24"

[[exclusions.match.splunk]]
field = "src_ip"
cidr = "10.20.0.0/24"
```

`match` is a table by platform id, because field names are not portable. The platforms an entry applies to are exactly its keys.

`conditions` is the guard of [modifiers](modifiers.md#guard-conditions), narrowed:

| Condition | Holds when |
|-----------|------------|
| `rules` | the rule's `metadata.uuid` is listed |
| `flags` | the block's `flags` share an item with the list |
| `tenants` | the tenant is listed. Each name MUST be a tenant of at least one platform of `match` (`exclusion_unknown_tenant`) |
| `status` | the block's `status` is listed |

There is no `schema` condition: an entry targets a block of every [platform block revision](versioning.md#platform-block-revisions).

Each is a non-empty list; all given conditions hold. `rules` or `flags` is required (`exclusion_targets`): an exclusion for every rule of a platform would name a field many of its queries do not have. An entry that targets no block is `exclusion_unused` (warning).

The two durations are a whole number of days, `<n>d`, from 1.

### Composition

For one (rule, platform, tenant) the applicable entries are the rule's, then the file's, each sorted by `name`. The order changes nothing in meaning; it fixes the compiled text. A name in both homes for one rule and platform is `exclusion_duplicate`.

An exclusion never widens where a rule deploys. A tenant in a rule exclusion that the platform does not have is `exclusion_unknown_tenant`, naming the configured ones. Exclusions compile after the tenant's [modifiers](modifiers.md), which cannot edit `exclusions`. A dry run with no tenant applies the entries that have no `tenants`.

### Modes per platform

| Platform | Mode | Where it lands |
|----------|------|----------------|
| [`sentinel`](platforms/sentinel-1.0.md#exclusions), [`microsoft_defender`](platforms/microsoft-defender-1.0.md#exclusions) | inline | KQL, after `query` |
| `splunk` ([1.0](platforms/splunk-1.0.md#exclusions), [2.0](platforms/splunk-2.0.md#exclusions)) | inline | SPL, after `query` |
| [`sentinel_one`](platforms/sentinel-one-1.0.md#exclusions) | inline | S1QL, every query of the rule |
| [`crowdstrike`](platforms/crowdstrike-1.0.md#exclusions) | inline | CQL, after the filter |
| [`carbon_black_cloud`](platforms/carbon-black-cloud-1.0.md#exclusions) | inline | Lucene, around `query` |
| [`harfanglab`](platforms/harfanglab-1.0.md#exclusions) | inline for `sigma`; unsupported for `yara` | selections and `condition` of the Sigma document |
| [`elastic`](platforms/elastic-1.0.md#exclusions) | inline; unsupported for `machine_learning` | one negated entry of the rule's `filters`; ES\|QL for `esql` |
| [`graylog`](platforms/graylog-1.0.md#exclusions) | inline | Graylog search syntax, around `query` |
| [`exabeam`](platforms/exabeam-1.0.md#exclusions) | inline | every `sequences[].query` |
| [`google_secops`](platforms/google-secops-1.0.md#exclusions) | inline | YARA-L, the end of `events` |
| [`datadog`](platforms/datadog-1.0.md#exclusions) | inline | every `queries[].query` |
| [`sysdig`](platforms/sysdig-1.1.md#exclusions) | native | Falco `exceptions` of the rule |
| [`bitdefender`](platforms/bitdefender-1.0.md#exclusions) | unsupported | `exclusion_unsupported` |

A platform has one mode, never a tenant's choice. Everything an exclusion adds is part of the rule's own body: no mode creates a separate vendor object, so there is nothing to own, orphan or retire. The [unchanged check](drift.md#the-unchanged-check) and the write check cover it as they cover the rest of the body.

### The compiled filter

`F` is the field, `v` the escaped value, `E1` and `E2` the compiled entries, each its conditions joined by the language's `and` in brackets. `<Q>` is the base query.

| Language | Negated filter |
|----------|----------------|
| KQL | `<Q>` then `\| where not((E1) or (E2))` |
| SPL | `<Q>` then `\| search NOT ((E1) OR (E2))` |
| S1QL | `(<Q>` newline `) AND !((E1) OR (E2))` |
| CQL | `<Q>` then `\| !((E1) or (E2))`; a `cidr` entry is its own stage |
| Lucene, Exabeam | `(<Q>) AND NOT ((E1) OR (E2))`; an Exabeam context table lookup, one more `AND NOT ((E))` |
| ES\|QL | `<Q>` then `\| WHERE NOT COALESCE((E1) OR (E2), false)` |
| YARA-L | one line `not (E1)` per entry at the end of `events` |
| Datadog | `(<Q>) -((E1) OR (E2))` |

| Language | `is` | `is`, a list | `contains`, `starts_with`, `ends_with` | `cidr` |
|----------|------|--------------|-----------------------------------------|--------|
| KQL | `F =~ "v"`; a number or boolean, `coalesce(F == v, false)` | `F in~ ("v", …)`; numbers and booleans, `coalesce(F in (v, …), false)` | `F contains "v"`, `F startswith "v"`, `F endswith "v"` | `coalesce(ipv4_is_in_any_range(F, "v", …), false)`; `ipv6_is_in_any_range` |
| SPL | `F="v"` | `F IN ("v", …)` | `F="*v*"`, `F="v*"`, `F="*v"` | `F="v"`, IPv4 |
| S1QL | `F = * AND F in:anycase ('v')` | `… in:anycase ('v', …)` | `F = * AND F contains 'v'`, `… starts_with 'v'`, `… ends_with 'v'` | `F = * AND net_ipsubnet(F, 'v')`, IPv4 |
| CQL | `F=/^v$/i` | `(F=/^v$/i or …)` | `F=/v/i`, `F=/^v/i`, `F=/v$/i` | `\| !cidr(F, subnet=["v", …])`, only as the entry's one condition |
| Lucene (Graylog) | `F:/[vV]/` | `(F:/…/ OR …)` | `F:/.*[vV].*/`, `F:/[vV].*/`, `F:/.*[vV]/` | unsupported |
| Lucene (Carbon Black Cloud) | numbers and booleans only | the same | unsupported | `F:v` on a netconn IPv4 field, `F:"v"` on a netconn IPv6 field |
| ES\|QL | `TO_LOWER(TO_STRING(F)) == "v"` | `… IN ("v", …)` | `LOCATE(TO_LOWER(TO_STRING(F)), "v") > 0`, `STARTS_WITH(…)`, `ENDS_WITH(…)` | `CIDR_MATCH(F, "v", …)` |
| Exabeam | `F:RGXi("^v$")` | `(F:RGXi("^v$") OR …)` | `F:RGXi("v")`, `F:RGXi("^v")`, `F:RGXi("v$")` | `F:[v]`, IPv4 |
| YARA-L | `F = "v" nocase` | `(F = "v" nocase or …)` | `strings.contains(strings.to_lower(F), "v")`, `strings.starts_with`, `strings.ends_with` | `net.ip_in_range_cidr(F, "v")` |
| Datadog | `F:"v"`, only when `v` has no letter | `(F:"v" OR …)`, the same | `F:*v*`, `F:v*`, `F:*v`, the same | `CIDR(F, v, …)`, on an `@` attribute |

Numbers and booleans compare with the language's equality (`==` in KQL and ES|QL, `=` or `:` elsewhere), never with `=~` or `in~`; a list of them is `F in (…)` in KQL. KQL wraps either in `coalesce(…, false)`, because `not(null)` is null there and `where` drops the row. Values are lowered by the compiler where the language compares lowered text.

Sysdig has no compiled text: each entry is a Falco exception. Text compares through `glob`, with every letter in both cases, numbers, booleans, addresses and networks through `=`. A `windows` rule takes only `contains` on text. The table is in [sysdig-1.1](platforms/sysdig-1.1.md#exclusions).

The platform spec gives the reason for each choice and its source. The exact text, per operator, list, conjunction, disjunction and escape, is the goldens under [fixtures/exclusions/compiled/](../fixtures/exclusions/compiled/): an implementation MUST reproduce them.

On a pipeline language (KQL, SPL, CQL, ES|QL) the filter acts on the rows the query returns: a field the query aggregated or projected away cannot be excluded on.

- **KQL and ES|QL** fail the whole query on a column it does not have, so the deployed rule would stop running. An entry on a column that an operator of the query removed (KQL `summarize`, `project`, `project-away`, `project-keep`, `project-rename`, `distinct`, `count`; ES|QL `STATS`, `KEEP`, `DROP`, `RENAME`) is `exclusion_field`, with or without a schema, and its message names the operator. So is a `raw` stage that reads one, where the implementation can tell. The check MUST NOT refuse a column the query still has: where the query may write the name again and the implementation cannot be sure (a `join`, a `union`, an `evaluate`, a later `extend`), it leaves the entry to the offline checks.
- **SPL and CQL** read a missing field as absent, so the entry excludes nothing. Where the query runs offline checks with a schema, that is `exclusion_query` or `exclusion_field_unknown`.

### What an exclusion reaches

One entry does not reach the same thing on every platform, because the filter lands in two places:

| Lands | Platforms | On a rule that counts, orders or groups events |
|-------|-----------|-----------------------------------------------|
| after the query | `sentinel`, `microsoft_defender`, `splunk`, `crowdstrike`, Elastic `esql` | removes a whole result row. A field that is no longer in the row cannot be excluded on, and one the row took from a single event (`arg_max`, `latest`) decides for all the events behind it |
| on each event, before the rule groups them | `elastic` (its other types), `sentinel_one`, `exabeam`, `datadog`, `google_secops`, `graylog` | takes the event away. The rule then counts, or orders, what is left |

On a rule about one event the two are the same. On any other, an entry whose field is a group key removes exactly the groups it names, in both. An entry on another field does more: with `user.name is svc_scan` on a rule that asks for 25 failed logons from one address, an address with 24 other failures no longer alerts. `opentide exclusions explain` says where the filter lands. Whether the rule still detects what it must is what a [contract](contracts.md#exclusions-and-the-proof) proves.

**An entry that would add alerts.** Where a rule alerts because something is missing, too few or never seen before, taking an event away can raise an alert. Elastic's *MFA Deactivation with no Re-Activation* alerts on a deactivation that no activation follows. Exclude the office network there, and a user who deactivates abroad and activates at the office raises an alert that the rule alone does not.

So an applicable entry is taken only where the form of the rule shows that it cannot do this. Anything else is `exclusion_adds_alerts` (error), a form this table does not name included. An implementation MUST NOT guess from the entry's values, and MUST NOT take a form because it could not read it.

| Platform | Taken | Refused, among others |
|----------|-------|-----------------------|
| `microsoft_defender`, `crowdstrike`, `sentinel_one`, `carbon_black_cloud`, `harfanglab`, `sysdig` | every rule that takes exclusions: each alerts on a row, on an event, or on at least so many | |
| `sentinel` | no `trigger`, an NRT rule, or `trigger.operator: GreaterThan` | `LessThan`, `Equal`, `NotEqual` |
| `splunk` | a trigger on every result, or on a number that is `greater than` | the other comparators (`drops by` and `rises by` compare with an earlier run, which the filter changes too); a `custom` condition, which is a search of its own |
| `elastic` | `query`, `threshold`, `threat_match` and `esql`; `eql` with no missing event (`![…]`), no `until` and no pipe; and [an entry on a key](#an-entry-on-a-key) | the other `eql` rules, and `new_terms`: Kibana takes the rule's filters and exceptions out of the history too, so a value seen only in excluded events is new |
| `google_secops` | `condition` neither negates the entry's event variable nor a group in parentheses, bounds a count only from below (`#e > 5`, `#e >= 5`), and reads an outcome variable of a rule with a `match` section only so, where it is one `count`, `count_distinct` or `max` | `!$e`, `#e = 0`, `#e < 3`, an outcome that is a sum, an average or a minimum |
| `exabeam` | every threshold is a `count`, `unique_count` or `max` that is `more_than`, or a `value` | `less_than`; `min`, `sum` and `average` |
| `datadog` | `threshold`, `sequence` and `third_party`, where every condition, of a case or a step, compares a query with a number by `>` or `>=`, and no query has a `sum` | `<`, `<=`, a query compared with a query; `new_value`, `anomaly` and `impossible_travel`, which compare with what they saw before |
| `graylog` | no `aggregation`, or a condition of `count`, `card` and `max` by `>` or `>=` | `<`, `<=`, `==`, `NOT`, and the other functions |

What is taken has one thing in common: the rule alerts because certain events, or enough of them, **exist**. Events that satisfy it after some were taken away were all there before, so it alerted on them before. An average or a minimum rises when a low value is taken away, and a sum when a negative one is. Taking an event away can make an engine pair the events that are left in another way; that is no added alert, since those events met the rule before too.

#### An entry on a key

On an Elastic `eql` sequence, a key is a field of the `by` right after `sequence`, which every step shares; on `new_terms`, a field of `new_terms.fields`. An entry of `match` conditions that are all on keys takes away everything about the values it names, the missing event and the history included, so it is taken, on a field that ECS defines with one value per event. A field that ECS does not define, or defines as an array, is refused: an event with two values would be taken from both.

#### What the finding says

Someone who meets `exclusion_adds_alerts` asked for fewer alerts and is told no, so the message has to teach. It MUST have these parts, in this order, and name real text of the rule, never only the code:

1. **The entry**, by name, and the rule. For an entry of the file, also the file.
2. **What in the rule makes it unsafe**, as the rule writes it: `![any where …]`, `trigger.operator: LessThan`, `avg(bytes)`.
3. **What would go wrong**, in one sentence.
4. **What to do instead**, from the table. For an entry of the file, also that the rule can be left out of its `rules` or `flags`.

| Row | Rule | What would go wrong | What to do instead |
|-----|------|---------------------|--------------------|
| `missing` | `eql` with `![…]` or `until` | an excluded event no longer counts as having happened, so the rule can alert because it is gone | write the exception in the query, on a step that has to happen, not on the missing event or `until`; or exclude on a key |
| `pipe` | `eql` with a pipe | the pipe picks other events in place of the excluded ones | remove the pipe |
| `new_terms` | `new_terms` | the history loses the excluded events too, so a value seen only in them looks new | exclude on a field of `new_terms.fields` |
| `missing` | `google_secops`, a negated or bounded event | as `![…]` | exclude on an event variable the condition needs (`$off`), not on the missing one |
| `trigger` | `sentinel`, `splunk` trigger | fewer results is what the rule alerts on | move the test into the query (`\| where Total < 3`) and alert on more than 0 results; the entry then removes result rows, on a column the query returns |
| `too_few` | a count from above, two counts compared, or `NOT`, elsewhere | fewer events is what the rule can alert on | take the source out of the rule's query, if the rule is not to watch it at all |
| `statistic` | `avg`, `min`, `sum` and the like | the statistic can rise when an event is taken away | alert on a count or a maximum; or write the condition in the query, if the rule is not to measure those events at all |
| `learned` | `anomaly`, `new_value`, `impossible_travel` | what is normal is learned without the excluded events, so normal events can look new | write the condition in the query, if the rule is not to learn from those events at all |
| `unjudged` | a form it cannot judge | opentide cannot show that the entry only removes alerts | use a form of the first table |

**When no field qualifies.** The advice of `missing` (on `eql` and on `google_secops`) and of `new_terms` names a field of the rule: a key, an event variable or a field of `new_terms.fields`. It MUST name one only when an entry on it would be taken. Where the rule has none (each step has its own key, the key is not a field of the platform's schema, every field of `new_terms.fields` takes lists, or every event variable of the condition is negated or bounded), the finding gives the rest of the row's advice and says that no field of the rule qualifies:

| Row | What to do instead, when no field qualifies |
|-----|---------------------------------------------|
| `missing`, `eql` | write the exception in the query, on a step that has to happen, not on the missing event or `until` |
| `missing`, `google_secops` | take the source out of the rule's query, if the rule is not to watch it at all |
| `new_terms` | write the condition in the query, if the rule is not to learn from those events at all |

"Write it in the query" is not a way around the check. It changes what the rule detects, for every tenant, and is reviewed as that. The message MUST NOT suggest `raw` or turning the check off: both leave the rule as unsafe as before.

The same finding is shown wherever the entry is met:

- **`opentide validate`, `deploy` and its dry run** print the message under the entry's place in the file, and `--json` carries it as `message`, with the code and the path of the entry. Deploy fails the rule on that tenant before it sends anything.
- **`opentide explain exclusion_adds_alerts`** gives the first table, and for each refused form an example with the rule before and after.
- **`opentide exclusions explain <rule>`** says, before anyone writes an entry, whether the filter lands on rows or on events, and whether the rule takes any entry, only one on its keys, or none, and why.
- **The language server** puts it on the entry while it is typed, as [The language server](#the-language-server) says.

Every other `exclusion_*` error MUST also name the entry, the text at fault and what to write instead.

### Applying at deploy

- The plan, the dry run and `--json` give, per (rule, tenant), `exclusions: [{name, source, mode, status, expires, reason, owner}]`, sorted as composed. `source` is `rule` or `workspace`; `status` is `applied`, `expired` or `disabled`. A dry run shows the compiled query, or the body part, of each tenant where it differs from the base.
- **Change selection.** A run that deploys the rules its change touched MUST also select every rule whose applicable entries, for a tenant of the run, differ between the two ends of the change because `exclusions.toml` changed, on those tenants. Without this, an edit to the file reaches no tenant. `max_changed_rules` counts them. A change of a Sysdig tenant's snapshot that gives a tuned rule another source [selects its tuning](platforms/sysdig-1.1.md#exclusions) the same way.
- **Trust.** `deploy` reads `exclusions.toml` from the checkout it deploys, as it reads every configuration file: a pull request's own entry is therefore tried on staging. `backtest` and `validate query --live` in CI read the trusted configuration, and say `config_changed` ([backtest](backtest.md#layers-and-trust)).
- `DISABLEMENT` compiles exclusions as any update does. `DELETION` compiles nothing.

### Expiry

`expires` is the last day, inclusive, in UTC. Deploy is the only place where the date decides anything.

`validate` helps, and never blocks on the calendar: `exclusion_expiring` (warning) from `warn_before` days before `expires`, `exclusion_expired` (warning) after it. `max_lifetime` bounds an `expires` that is added or changed: it is compared with the date of the head commit, so that a commit's result does not change with time, and is `exclusion_lifetime` (error) beyond it. The base is the merge base with the default branch. On the default branch itself, where that is the head, a push run takes the commit before the push as the base, so that entries a direct push adds are checked. With no base to compare, every entry is held to it by the run's date and the finding is a warning. An entry is changed when any of it differs from the base's entry of that name, `match` included; layout and position do not count, and a renamed entry is a new one. An unchanged entry is not checked again.

Renewing is a pull request that edits `expires`. Ending early is one that deletes the entry.

### The record

`.opentide/states/exclusions/<metadata.uuid>.json` (`exclusions.state::1.0`, [schema](../schemas/exclusions.state.1.0.schema.json)) holds what the last recorded deploy of a rule applied:

```json
{
  "object_uuid": "00000000-0000-4000-8003-000000000010",
  "platforms": {
    "sentinel": {
      "fabrikam": [
        {
          "digest": "sha256:55866cf58c783bcf9d802ff86137e9d6a626491bd51ffd6360f26a4600140533",
          "expires": "2027-06-30",
          "name": "build-agents",
          "source": "rule"
        }
      ]
    }
  },
  "schema": "exclusions.state::1.0"
}
```

- `expires` is `null` for a rule exclusion without one. `digest` is `sha256:` and the SHA-256, in lower-case hexadecimal, of the UTF-8 JSON of the entry's `match` for that platform, or its `raw` and `let`, with sorted keys, no spaces and no escaping of non-ASCII text. A digest covers what is compiled; a new `reason` or `owner` redeploys nothing.
- A run that persists state writes a tenant's list after the rule's write there succeeded, or was found unchanged. A tenant with none applied has no list; an empty platform, then an empty file, is removed. A `DELETION`, a retire or a prune removes the tenant's list. A failed write leaves the list as it was.
- The file is in the shards' [canonical form](deployment-state.md#canonical-form), is committed, and goes through the production job's overlay, write-back, replay and recovery ([deployment-state](deployment-state.md#applied-exclusions-state)).
- It is a file of its own, not a key of the [deployment-state shard](deployment-state.md#shard-format): shards exist only for platforms whose vendor assigns the rule id, and a shard means "this rule is on that tenant" to prune. It holds no `reason`, `owner` or value.
- A run that cannot persist state records nothing. On a tenant that accepts only `PREVIEW`, an expired exclusion therefore stays until the next deploy of that rule there. This is a stated limitation.

### The hygiene job

`opentide setup ci --exclusions` adds the scheduled job `opentide-exclusions` ([workspace](workspace.md#exclusions-hygiene-job), options in [configuration](configuration.md#exclusions-options)). It runs once a day, by default at `30 0 * * *` UTC, and does four things in this order:

1. **Re-arm** (`opentide exclusions hygiene --rearm`). A (rule, platform, tenant) is **stale** when the record differs from the entries that apply today: a recorded name that no longer applies, an applicable name not recorded, or another digest. Every stale target is deployed from the default branch's tip, by a [narrowed deploy](deployment.md#narrowed-deploys) in the `RELEASE` strategy. It is the deploy the next merge would make. It never creates, deletes or promotes a rule, and never touches a rule whose status is not deployed by `RELEASE`.
2. **Warn.** One issue, labelled `opentide-exclusions`, lists by `owner` the entries inside `warn_before`, the entries further away than `max_lifetime` allows today, and the targets that could not be re-armed, with the deploy error, and with `--unused` the exclusions that removed nothing. It is updated by each run and closed when nothing is left.
3. **Clean up** (`--remove-expired`). One pull request, on the branch `opentide/exclusions-expired`, deletes the expired entries from the file and the rules. A person merges it, or renews an entry instead.
4. **Report.** A Markdown report and `--json`.

Without `--rearm` and `--remove-expired` the command only reports.

`--unused <window>` (`1d` to `90d`) adds the candidates for deletion. It [backtests](backtest.md#what-each-exclusion-removes) every rule as deployed over the window and lists, by `owner`, the exclusions that removed nothing. It runs after the re-arm.

- An entry MUST be listed only when every rule and tenant it applies to was measured and is `removes_nothing`. One that is `removes` or `overlaps` anywhere is left out. One that is `unknown` anywhere is counted as not judged.
- The job never deletes a candidate: an exclusion for a yearly task removes nothing in most months.
- A candidate keeps the issue open. It changes neither the status nor the exit code, and a backtest that cannot run is a warning.

| Exit | Status | When |
|------|--------|------|
| 0 | `passed` | No target is stale, or every one was re-armed |
| 1 | `stale` | Without `--rearm`: at least one target is stale |
| 1 | `rearm_failed` | At least one re-arm failed. The report is written |
| 2 | `error` | Usage, configuration, or an unreadable record. No re-arm is made |

What this guarantees: on a tenant that accepts `RELEASE`, an expired exclusion stops applying within one run of the job after its last day, or the job fails and names the rule, the tenant and the error. It relies on the record. [Drift](drift.md) is the second net: it compiles the tip on its own date, so an expired exclusion still on a tenant is `drifted`, noted `exclusion_expired`.

A target is `left` when the record holds an expired entry that no `RELEASE` deploy reaches: its rule is now deployed by another strategy, is deleted from the repository, or no longer names the tenant. The job cannot change that tenant, so it reports the target in every run. Once a person has removed the exclusion on the tenant, `opentide exclusions hygiene --forget <platform>/<tenant>/<rule uuid>` drops that target's expired entries from the [record](#the-record), and the file when nothing is left. It changes the record only, never a tenant, and is committed as any change. `--forget` on a target a deploy reaches, or one that holds no expired entry, is a usage error (exit 2): `--rearm` brings it up to date.

A rule deployed before this spec has no record, so its exclusions are stale until its next deploy: the first run re-arms them all, bounded by `max_changed_rules` (`deploy_bulk_refused`). `opentide exclusions hygiene --rearm --allow-bulk` is run by hand once.

### Commands

| Command | Does |
|---------|------|
| `opentide exclusions list` | Every entry: source, owner, tenants, expiry, what it targets, whether it is recorded as applied. `--expiring <n>d`, `--expired`, `--tenant`, `--rule`, `--owner` |
| `opentide exclusions explain <rule> --tenant <t>` | The base query, each applicable entry, the compiled result |
| `opentide exclusions hygiene` | [The hygiene job](#the-hygiene-job)'s command |
| `opentide migrate --exclusions-owner <team> --exclusions-expire-in <n>d` | Rewrites the form used before 1.0 ([Upgrade](#upgrade)) |

All take `--json`. The MCP tools `list_exclusions` and `explain_exclusions` answer the same. A [backtest](backtest.md) measures the query with the tenant's exclusions compiled in, and with `--exclusions` reports [the alerts each one removed](backtest.md#what-each-exclusion-removes).

### Sharing and generated docs

- A shared rule carries only its exclusions without `tenants` ([sharing](sharing.md#exclusions-in-a-shared-rule)).
- A generated rule page MUST show each rule exclusion without `tenants` in full, and MUST NOT show an entry with `tenants` or an entry of the file.
- For those, the page gives a count per tenant the block reaches: the rule's entries that name the tenant and the file's that target the block there. A tenant whose entries cannot be read is shown as unknown, not as none.
- An entry with `enabled: false` is not counted. An expired one is, until it is removed: a page changes when a file changes, not when a date passes.

### The language server

The editor checks what deploy will send, not only what the author wrote.

- **One compiler, one configuration.** The server compiles with the compiler of `deploy`, over the merged configuration, open buffers first. It MUST NOT have a compiler of its own.
- **Variants.** For each enabled block the server groups the tenants by their set of applicable entries and compiles one variant per distinct set, and on Sysdig per distinct source of the rule a block tunes ([sysdig-1.1](platforms/sysdig-1.1.md#exclusions)). Each variant passes the offline check of the platform's language; for Elastic's filters, HarfangLab's Sigma document and Sysdig's exceptions, the check of that document.
- **Findings land on the exclusion.** A fault that only a variant has is `exclusion_query`, on the entry that causes it, naming the variant's tenants: in a rule, on `match` or `raw`; for a workspace exclusion, on the block's query with related information at the entry. With several entries in the variant, the server tries them one by one to name the cause. A refused operator or field is reported on its condition.
- **An entry that would add alerts.** `exclusion_adds_alerts` is on the entry's `match` or `raw`, with related information on the text of the rule that makes it unsafe, and a link to the code's page. For an `eql` rule the server SHOULD offer a quick fix on a rule entry without `tenants`: it writes `and not (…)`, compiled as deploy compiles it, into the first step that has to happen, and removes the entry. It offers no fix that it has not compiled and checked, and none that turns the finding off.
- **Help before the error.** Where a new entry starts, completion for `field` MUST offer only fields the rule takes: the keys, on a rule that takes only those; the columns of the result where the filter lands after the query and they are known. On a rule that takes no entry, the hover of `exclusions` says so, and why.
- **The file is checked against what it reaches.** In `exclusions.toml` the server reports each entry's codes, then compiles the variants of the blocks it targets and reports a failure on the entry, with related information naming the rule and tenant. Past 200 targeted rules it does so in the background.
- **Invalidation.** A change to `exclusions.toml`, to a platform file's tenants, to a Sysdig tenant's [snapshot](platforms/sysdig-1.1.md#tenant-snapshot), or to a rule's `flags`, `status`, `tenants` or uuid checks again the open rules and the open `exclusions.toml`.
- **Dates.** Applicability uses the current UTC date. An expired entry is in no variant and is reported `exclusion_expired` with the unnecessary tag.
- **Seeing it.** The request `opentide/compiledExclusions` (`{uri, platform, tenant?}`) answers `{variants: [{tenants, exclusions: [{name, source, status, expires}], compiled}]}`.
- **Parity.** The server and `opentide validate` MUST report the same codes on the same entries over [fixtures/exclusions/](../fixtures/exclusions/).

### Codes

The seventeen `exclusion_*` codes, their level and trigger are in [validation](validation.md#exclusions). At deploy, an `error` code fails the rule on that tenant.

### Upgrade

Only Sentinel and Defender blocks had `exclusions`. **This is a breaking change for them**: an entry written `{query, reason, tenant?, let?}` is `exclusion_invalid` until it is rewritten.

| Before | After |
|--------|-------|
| `query` | `raw`, the same text |
| `tenant: a` | `tenants: [a]`; a name that is not a tenant was a silent no-op and is now `exclusion_unknown_tenant` |
| `let` | `let`; a list or a map was dropped without a word and is now `exclusion_let` |
| no name | `name: legacy-<n>`, by position |
| no owner | `owner`, from `--exclusions-owner` |
| no expiry | with a tenant, `expires`, from `--exclusions-expire-in` |

`opentide migrate` rewrites every rule and refuses without the two options when an entry needs them: it never invents an owner or an end. A migrated entry compiles to the text it compiled to before. A fragment that is more than a filter (`exclusion_not_a_filter`) is detection logic: move it into `query`.

### Fixtures

| Path | Content |
|------|---------|
| [fixtures/exclusions/compiled/](../fixtures/exclusions/compiled/)`<platform>.yaml` | For each platform, cases of a base, entries, and the compiled query or body part, or the code that refuses it |
| [fixtures/exclusions/requests/](../fixtures/exclusions/requests/) | The whole request of a native platform: Sysdig's create |
| [fixtures/exclusions/cases/](../fixtures/exclusions/cases/) | `valid/`, `invalid/` and `warning/` workspaces and the codes they raise; each code has a file of its name |
| [fixtures/exclusions/forms.yaml](../fixtures/exclusions/forms.yaml) | Rule forms with an entry each: taken, or refused with the text of the rule its message has to name and the row that says what to do instead |
| [fixtures/exclusions/state/](../fixtures/exclusions/state/) | Records, valid and invalid |

`scripts/exclusion_fixtures.py` checks them all in CI with a reference compiler.

## Relationships

- [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md), the accepted proposal
- [configuration.md](configuration.md), the file's layers and the job's options
- [workspace.md](workspace.md), the job and the record's place
- [contracts.md](contracts.md#exclusions-and-the-proof), the proof that an exclusion leaves the rule doing its job
- [modifiers.md](modifiers.md), the guard, and why a modifier cannot edit `exclusions`
- [deployment.md](deployment.md), change selection and narrowed deploys
- [deployment-state.md](deployment-state.md), the canonical form and the write-back
- [drift.md](drift.md), the note `exclusion_expired`
- [sharing.md](sharing.md), what is left out of a shared rule
- [validation.md](validation.md), the codes
- [platforms/index.md](platforms/index.md), the shared block and the capability matrix

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| `enabled` | `true` | the entry |
| `max_lifetime` | `365d` | `[settings]` |
| `warn_before` | `14d` | `[settings]` |
| The hygiene job | off | `opentide setup ci --exclusions` |
| Re-arm, issue, clean-up pull request | on, with the job | `--no-exclusions-rearm`, `--no-exclusions-issue`, `--no-exclusions-pr` |

The bundled configuration ships no `[[exclusions]]`.

## Examples

A rule exclusion:

```yaml
configurations:
  sentinel:
    query: |
      DeviceProcessEvents
      | where ProcessCommandLine has "-EncodedCommand"
    exclusions:
      - name: build-agents
        reason: The build agents run encoded PowerShell on purpose.
        owner: detection-engineering
        expires: 2027-06-30
        tenants: [fabrikam]
        match:
          - field: DeviceName
            is: [build-agent-01, build-agent-02]
          - field: InitiatingProcessAccountName
            is: svc_build
```

Deployed to `fabrikam` up to 2027-06-30:

```kql
DeviceProcessEvents
| where ProcessCommandLine has "-EncodedCommand"
| where not((DeviceName in~ ("build-agent-01", "build-agent-02") and InitiatingProcessAccountName =~ "svc_build"))
```

A rule and the file together: [fixtures/exclusions/cases/valid/rule-and-file.yaml](../fixtures/exclusions/cases/valid/rule-and-file.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.11 | 2026-12-25 | Correction: the advice of `missing` and `new_terms` names a field of the rule only where an entry on it would be taken, and says so where none qualifies ([what the finding says](#what-the-finding-says)); [the hygiene job](#the-hygiene-job) names `--forget` for a `left` target no deploy reaches. Both as opentide does ([specifications#413](https://github.com/opentidehq/specifications/issues/413)). |
| 1.10 | 2026-12-25 | Correction: [`exclusion_lifetime`](#expiry) counts an entry as changed when any of it differs, `match` included, and a push to the default branch takes the commit before the push as its base; before, the text was silent on both ([opentidehq/opentide#5015](https://github.com/opentidehq/opentide/issues/5015)). |
| 1.9 | 2026-12-25 | [The language server](#the-language-server): on Sysdig, tenants whose snapshots give a tuned rule different sources are different variants, with [sysdig 1.41](platforms/sysdig-1.1.md#exclusions). |
| 1.8 | 2026-12-25 | Correction: on KQL and ES|QL, an entry on a column the query removed is `exclusion_field`, also without a schema, because the platform fails the whole query on it; before, the text said the entry excluded nothing ([the compiled filter](#the-compiled-filter), [opentidehq/opentide#5016](https://github.com/opentidehq/opentide/issues/5016)). |
| 1.7 | 2026-12-25 | On Exabeam, a `raw` that reads a context table is a negated group of its own, since a lookup takes no `OR` beside it ([opentidehq/opentide#4463](https://github.com/opentidehq/opentide/issues/4463)). |
| 1.6 | 2026-12-25 | Sysdig compiles text and IP addresses ([opentidehq/opentide#4464](https://github.com/opentidehq/opentide/issues/4464)), with [sysdig 1.40](platforms/sysdig-1.1.md#exclusions); before, its text operators were unsupported. |
| 1.5 | 2026-12-25 | [The hygiene job](#the-hygiene-job) lists the exclusions that removed nothing (`--unused`), as [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md) asked for ([opentide#4467](https://github.com/opentidehq/opentide/issues/4467)). Off unless asked for. |
| 1.4 | 2026-12-25 | [Sharing and generated docs](#sharing-and-generated-docs): what a rule page shows and what it only counts, from [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md) section 6, with the date left out of the count ([opentide#4466](https://github.com/opentidehq/opentide/issues/4466)). |
| 1.3 | 2026-12-24 | Carbon Black Cloud compiles `cidr` on its netconn address fields, in the form Carbon Black documents (`netconn_ipv4:192.168.0.0/24`, `netconn_ipv6:"2001:db8::/127"`), instead of refusing it; the goldens had compiled an escaped `\/` form that no source documents. `cidr` on another field stays `exclusion_operator_unsupported`. Goldens list entries in name order, the order they compose in, and the checker says so (the Datadog `letterless` golden is reordered). |
| 1.2 | 2026-12-24 | [What an exclusion reaches](#what-an-exclusion-reaches): rows or events, by platform. `exclusion_adds_alerts` refuses an entry unless the form of the rule shows that it can only remove alerts, and [what the finding says](#what-the-finding-says), in the command line and the editor, is part of the contract. The optional key `false_positive`, which [RFC 0040](../rfcs/0040-query-contracts.md) section 14 asked for. No release reads 1.0 yet. |
| 1.0 | 2026-12-23 | Initial spec ([RFC 0025](../rfcs/0025-exclusions-on-every-platform.md), [specifications#120](https://github.com/opentidehq/specifications/issues/120)). Replaces the Sentinel and Defender `exclusions` form (`query`, `tenant`), which is no longer read. |
