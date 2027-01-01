# Changelog

Per-spec change history. A breaking change is marked **Breaking**, with what a user has to do. [Governance](GOVERNANCE.md#when-a-change-needs-an-rfc) says which changes also need an RFC.

## platform-elastic 1.14, deployment 1.31, deployment-state 1.61

- **Breaking** for an Elastic rule that already fails on its tenant: deploy and `validate query --live` refuse a rule whose [exclusion filter](specs/platforms/elastic-1.0.md#elasticsearch-checks) Elasticsearch cannot run on one of the rule's indices, such as `contains` on a field mapped as a date. Kibana created such a rule, and every search failed on that index ([opentidehq/opentide#5725](https://github.com/opentidehq/opentide/issues/5725)). Write a value of the field's type, or use a keyword field.
- An `is` string with no letters, on a field ECS does not define, is compiled to a plain `term`, so an address, a number or a date matches where the index maps the field so ([specs/platforms/elastic-1.0.md](specs/platforms/elastic-1.0.md#exclusions)). Nobody has to act: the next deploy updates the rule.
- Errata, for a repository with several workspaces that deploy to one tenant. `--prune` does not retire a rule that [another workspace](specs/deployment.md#a-rule-another-workspace-of-the-repository-holds) deploys to the same backend ([opentidehq/opentide#5410](https://github.com/opentidehq/opentide/issues/5410)). Neither `--prune` in a pull request nor [`retire-staging`](specs/deployment-state.md#the-ownership-check) deletes a rule that another workspace has there, which a pull request that moved or copied the rule had adopted ([opentidehq/opentide#6097](https://github.com/opentidehq/opentide/issues/6097)). Whoever moved a rule between workspaces should look whether it is still on the tenant; its next deploy creates it again.
- Errata, for the same repositories: a Falco definition or Splunk search macro that another workspace's state file names on the same backend is [not deleted](specs/deployment.md#a-rule-another-workspace-of-the-repository-holds), and a pull request's record alone [does not overwrite](specs/deployment-state.md#name-keyed-state-in-pull-requests) such a macro ([opentidehq/opentide#6106](https://github.com/opentidehq/opentide/issues/6106)). Whoever keeps one object in the state files of two workspaces should leave it in one.

## platform-harfanglab 1.49

- Erratum. Deploy looks for [a rule of the other kind left on the tenant](specs/platforms/harfanglab-1.0.md#a-rule-of-the-other-kind-left-on-the-tenant) after a `DISABLEMENT` that found no YARA file too, as it does after a retirement ([opentidehq/opentide#5506](https://github.com/opentidehq/opentide/issues/5506)). Whoever turned a rule from `sigma` to `yara` and disabled it in one merge should look for its Sigma rule on the tenant: it is still on.

## mir 1.0

- **Breaking** for a module written by hand, where the text was silent: refused are a [`sequence`](specs/mir.md#sequences) of forbidden steps alone, or one whose keys, that of `until` included, differ in length; `pending` among the candidates of an open `pick` where `in_order` may be false or `reuse` true; a `suppression` by terms without `missing_key`; and `all` of the named groups in `oniguruma`, which is a pattern that is not read. Add a step that is not forbidden, give the keys one length, set `in_order` true and `reuse` false, write the `missing_key`, or put a box for the pattern. The text also says the bounds of `p`, `offset` and `width`, which options take no [open value](specs/mir.md#open-values), what [each option left out](specs/mir.md#defaults--overrides) means, and that half of a surrogate pair is no JSON ([#478](https://github.com/opentidehq/specifications/issues/478)). opentide writes no such module, so nobody who writes queries has to act.
- Errata, where the text was silent: the `order` of an [aggregate](specs/mir.md#aggregates) is evaluated for each value that `of` gives, `missing` included, so a part that fails there fails the run; and a row that a box in `order` drops is one that the aggregate does not read ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)). opentide does this already, so nobody has to act.
- Erratum of [`sequence`](specs/mir.md#sequences), where the text was wrong or silent and the reference evaluator differed: a forbidden first or last step goes by the first or the last row in `order`; `ties: pick` breaks ties only, so rows of one event keep their own places; `pending` reads the copy the engine picked at its place and holds `within` between any two rows; and tied rows fill steps alike once. The text also says what was open about `in_order: false`, `reuse` with `times`, a row without a time, `settled` and a forbidden row of the occurrence itself, and M9 speaks of the trace ([#479](https://github.com/opentidehq/specifications/issues/479)). No lowering writes a module whose meaning this changes, and opentide does all of it already, so nobody has to act.
- **Breaking** for a module written by hand: the [`empty`](specs/mir.md#nothing-to-read) of an aggregate is a number, a text or a boolean on `sum`, `avg`, `min` and `max`, `"list"` or `"missing"` on `list` and `set`, and refused on every other aggregate. An open value there was read as a constant object, and a sum of nothing gave that object. A `map` above the node says it, and the text says how ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)). opentide writes no such module, so nobody who writes queries has to act.
- Erratum: the box that stands for a [regular expression that is not read](specs/mir.md#regular-expressions) is named for its part (`regex`, `capture` or `replace`) and has the part's options as named arguments, so that parts which differ in one are different boxes ([opentidehq/opentide#5372](https://github.com/opentidehq/opentide/issues/5372)). Nobody has to act.
- Erratum, where the text was silent: `from` and `to` of an alert level's `active` are times of day, `HH:MM` from `00:00` to `23:59`, and the schema refuses any other text ([opentidehq/opentide#5066](https://github.com/opentidehq/opentide/issues/5066)). No lowering writes another one, so nobody has to act.
- Erratum of the reference: in `oniguruma`, a group without a name beside one with a name captures nothing, and no rule about groups refuses a [regular expression](specs/mir.md#regular-expressions) for it, as `b(1*?\z)+(?<nm>)` was. The text is unchanged ([#465](https://github.com/opentidehq/specifications/issues/465)). Nobody has to act.
- **Breaking** for a module written by hand: a forbidden last step of a [`sequence`](specs/mir.md#plans) says `settled`; `lag`, `lead`, `rank` and `row_number` take no `where` and no `skip_missing`; two pairs of one `set`, `keys` or `state`, two aggregates or two steps with one name are refused, and so are a step's `where` that names a forbidden step or itself, or, unless the step is forbidden, a later one, a length of 0 where it must be above 0, a negative one anywhere, an `any` for a `list_key`, a `width` beside a `separator`, a complement in base 10, and a number or a time past its type. Write the key, or put a `filter` below the `window`. opentide wrote two such modules, `skip_missing` for KQL's `prev` and `next` and a `where` for EQL with two missing events in a row, and stops doing so with this version of the spec. Nobody who writes queries has to act ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)).
- Errata of the same review, where the text was silent: which row a box that fails with `drop` drops, that a node has one order of tied rows, what a `named` capture gives, how a group shows a whole number, and the edges of several functions ([History](specs/mir.md#history)). Nobody has to act.
- Erratum, where the text was silent: `sqrt`, `log`, `exp`, `pow`, `stdev` and the functions of angles give the double [nearest to the exact value](specs/mir.md#roots-logarithms-and-angles), and the text says where each is `missing`; the schema refuses a `base` of `log` that is not above 0, or is 1. An engine's own library may differ in the last digit, and no lowering owes a box for that ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)). Nobody has to act.
- Erratum: guarantee M9 says what is proved of the [thing that `evaluate` lacks](specs/mir.md#what-evaluate-lacks) when it gives no answer, and no longer that it answers when everything is given: the evaluator has limits that no environment lifts ([opentidehq/opentide#5066](https://github.com/opentidehq/opentide/issues/5066)). Nobody has to act.
- Erratum, where the text was silent: the box that stands for a [regular expression that is not read](specs/mir.md#regular-expressions) says `"reads": "args"`, `"same_answer": "always"` and `"on_failure": "missing"`, so a call that fails no longer stops a row that another part of the query finds ([opentidehq/opentide#5457](https://github.com/opentidehq/opentide/issues/5457)). Nobody has to act.
- Erratum: an [`expand`](specs/mir.md#plans) takes a column's list as it stands, so with `maps: entries` a list of one map gives one row, as Kusto's `mv-expand` does, and not one per key ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)). opentide's evaluator does this already, so nobody has to act.
- Errata, where the text was silent: which of two equal numbers, `0` and `0.0`, a [`percentile`](specs/mir.md#aggregates) by `nearest` gives is the engine's pick, as for `min` and `max`; and [`format_number`](specs/mir.md#functions) writes a number of any size in all its digits, without an exponent; and `"elements": "each"` of an aggregate reads a list that a function made as it is, so the one element of `list(list(1, 2))` is `[1, 2]` ([opentidehq/opentide#4928](https://github.com/opentidehq/opentide/issues/4928)). Nobody has to act.
- Erratum: [the formal definition](specs/mir.md#the-formal-definition) no longer says that a [root, a logarithm or an angle](specs/mir.md#roots-logarithms-and-angles) is defined by its series: it compares powers. No result changes, and nobody has to act ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)).
- **Breaking** for a module written by hand, an erratum of [Lucene's syntax](specs/mir.md#lucenes-syntax): a pattern with an escaped character before a `-` in a class, as `[\.-9]`, is not read. It was read as a range, as Lucene 9 does, and Lucene 10 (Elasticsearch 9) reads three characters. Write the range without the `\`, or put the `-` first ([opentidehq/opentide#5914](https://github.com/opentidehq/opentide/issues/5914)). A lowering leaves a box there.
- Erratum: a [regular expression](specs/mir.md#regular-expressions) has the dialect `kusto`, for KQL's patterns: `\d`, `\w` and `\s` are Unicode's, `\b` is ASCII's, and the rest is as in `re2` but for what the text says ([opentidehq/opentide#5980](https://github.com/opentidehq/opentide/issues/5980)). A module of a KQL query that says `re2` is still valid. Whoever evaluates modules with a tool of their own should add the dialect.
- Erratum, where the text was silent: for `same_answer`, a [box](specs/mir.md#boxes) that is a plan and one that is a term or a predicate are never equal inputs ([opentidehq/opentide#6074](https://github.com/opentidehq/opentide/issues/6074)). The one answers rows, the other a value. Nobody has to act.
- A term for [each column of the row](specs/mir.md#terms), `{"row": "columns"}`: a list with the value of every column as the row has it, which a KQL search needs where nobody gives the table's columns ([opentidehq/opentide#6091](https://github.com/opentidehq/opentide/issues/6091)). A module without it means what it did. Whoever evaluates modules with a tool of their own should add the term.
- A term for a [column as it stands](specs/mir.md#terms), `{"held": "x"}`: the column's value as the row has it, where a `field` reads a list of one as its value. KQL's `array_length`, an index, `isnotnull` and `coalesce` need it of a `dynamic` column ([opentidehq/opentide#6021](https://github.com/opentidehq/opentide/issues/6021)). A module without it means what it did. Whoever evaluates modules with a tool of their own should add the term.
- **Breaking** for a module written by hand, an erratum of [`expand`](specs/mir.md#plans): where one of several columns is missing and the others hold empty lists, `missing` says whether the row stays, and no longer `empty`. Kusto's `mv-expand` keeps that row and drops one where each list is empty ([opentidehq/opentide#6022](https://github.com/opentidehq/opentide/issues/6022)). Only an `expand` of two columns or more whose `missing` and `empty` differ reads otherwise: check what it should do with such a row. opentide writes that for KQL alone, where it was wrong, so nobody who writes queries has to act.

## platform-rapid7 1.0, language-leql 1.0

- [RFC 0037](rfcs/0037-rapid7-siem-leql.md) is accepted, and both specs are normative at maturity **beta**: opentide 1.7.0 implements them from Rapid7's published documentation, without a tenant ([opentidehq/opentide#5155](https://github.com/opentidehq/opentide/issues/5155)). No released opentide has the platform, so nobody has to act.
- Corrected against the sources before acceptance ([revisions](rfcs/0037-rapid7-siem-leql.md#revisions-before-acceptance)): a read is a `RuleResource` compared by LEQL tokens; the quota comes from the listing's `metadata.cdr`; a derived `INFO` on an investigation is `rapid7_priority`; exclusions pick a quote style and use `IIN`; the tenant check scopes Log Search by event type; LEQL gains the reference's missing operators and rules, `leql_keyword_in_rule`, `leql_timeslice`, `leql_select` and `leql_having`, and its unknown event types and keys are warnings.
- Each spec lists what no tenant has confirmed (*Not verified on a tenant*) and what is proved (*Verification*).

## platform-graylog 1.12

- Erratum: the example of a `raw` exclusion, `source_ip:[10.20.0.0 TO 10.20.0.255]`, compares text on Graylog's default mapping: it matches `10.20.0.200` and not `10.20.0.5`. It is now a regular expression. Whoever copied it should write `source_ip:/10\.20\.0\.[0-9]+/`, or `source_ip:"10.20.0.0/24"` where the index set maps the field as `ip`.
- What was marked unverified is measured on Graylog 6.3.5, 7.0.16, 7.1.13 and 7.2.2: networks, the lookup by marker, the listing's page size and filters, and the `404` text ([specs/platforms/graylog-1.0.md](specs/platforms/graylog-1.0.md)). No requirement changes.

## platform-datadog 1.13, deployment-state 1.60

- Correction. A listing settles a create that was not confirmed only when it began after the create failed, not only after it was sent ([datadog](specs/platforms/datadog-1.0.md#deploy), [deployment state](specs/deployment-state.md#pull-request-staging)). Rules deploy at once and share a listing: one begun for another rule while the create was on its way can lack its rule, and opentide created the rule twice ([opentide#5354](https://github.com/opentidehq/opentide/issues/5354)). Nobody has to act.

## visibility 1.4

- Correction. Under `sentinel`, a name that is a near miss of a table (`kql_table_misspelt`) is a warning while the workspace declares no `sentinel` log source, and an error only once it declares one. A function saved in the workspace, such as `ADOAuditLogs`, can be that close to a table, and without declarations nothing tells it from a typo. To keep the error, declare the workspace's tables and functions in `visibility.toml`. A table's name in another case stays an error. A function's scalar parameter in a set (`X in (names)`) is not looked up as a table ([opentide#5200](https://github.com/opentidehq/opentide/issues/5200)).

## mir 1.0

- Errata: what a [regular expression](specs/mir.md#regular-expressions) of each of the six dialects matches. The text named the dialects without defining them, and the reference evaluator read every one with Python's `re`. A pattern on which engines or their versions disagree is not read: a lowering makes a box of it, and `evaluate` refuses it by name ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)). About 1,160 cases hold the answers of the real engines. Nobody has to act.
- Errata: which of Unicode's functions the letter case of a test, `lower`, `upper`, `trim` and the word tokenizers use, from version 17.0.0 of its tables. The text named them without saying so ([specs/mir.md](specs/mir.md#predicates), [opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)). Nobody has to act.
- **Breaking** for a module written by hand: a date's `format` takes the letters of [a closed list](specs/mir.md#dates-in-a-format), `parse_time` reads what `format_time` writes, at full width (`%-d` for a day of one or two digits), and `charset` is `UTF-8`, `UTF-16LE`, `UTF-16BE` or `ISO-8859-1`. Errata, where the text was silent: what fails in a [coded text](specs/mir.md#coded-texts), the standards each digest follows, and which time a clock time is that a zone's clocks show twice or skip. Nobody who writes queries has to act; opentide writes these modules itself. Eight fixtures show it ([opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)).
- Erratum: the `boundaries` of `date_diff` are those that the zone's clocks show, so clocks put back can make the count negative ([specs/mir.md](specs/mir.md#functions), [opentidehq/opentide#5234](https://github.com/opentidehq/opentide/issues/5234)). Nobody has to act.

## language-yara-l 1.2

- Corrections from a comparison of the grammar with Google's current pages. The events of a search may say `left join <a> = <b>` and `right join <a> = <b>` ([opentide#5218](https://github.com/opentidehq/opentide/issues/5218)); `condition` may count a data table that `events` or `setup` reads, as `#table >= 0` ([opentide#5220](https://github.com/opentidehq/opentide/issues/5220)). opentide 1.5 refused both.
- **Breaking** for a query that was wrong already: `+`, `*`, `/` or `%` after `nocase`, or after the list of an `in`, is `yaral_parse_error` ([opentide#5219](https://github.com/opentidehq/opentide/issues/5219)), and so is a `cross join` outside the events of a search. opentide 1.5 accepted both. Put the arithmetic before the comparison, or the join in the events.

## language-exabeam 1.4

- A correction of the reference checker: a keyword is in any case of its ASCII letters, so `ın` (a dotless i) and `ſelect` (a long s) are words, not [`IN` and `SELECT`](specs/languages/exabeam-1.0.md). opentide already read them so. Nobody has to act.

## language-exabeam 1.3

- **Breaking** for a query that opentide misread: `a: AND b:"c"` (the value is missing), `OR:"x"`, `WHERE a:"b" AND LIMIT 5` (an operand is missing), `SELECT a AS b.c`, `RGX_EXTRACT("x", field)`, `SELECT NOT`, `WHERE a: LIMIT 5`, `RGX("x",)`, a `FOREACH` in a `FOREACH` and an `@` with no field are errors, as [the grammar](specs/languages/exabeam-1.0.md#filter-grammar) says. Quote a value that is an operator's word (`country:"IN"`). A field that starts with a keyword and a `-` (`from-host:"x"`) is no longer refused, nor are blanks around the `.` of a context table's column ([opentidehq/opentide#5217](https://github.com/opentidehq/opentide/issues/5217)).

## language-s1ql 1.7

- Corrections of the grammar of a hunt's pipeline ([language-s1ql](specs/languages/s1ql-1.0.md), [opentide#5196](https://github.com/opentidehq/opentide/issues/5196)): `parse … from` takes arithmetic, a `lookup` names columns, `by` right after `group` is the clause word, and the body of an unknown command respects parentheses, not square brackets. The engine already read these so. A subquery may start with a literal (`a in (5 > 3 | group 1 by a)`), which opentide 1.5 refused. The forms the engine reads leniently are listed. Nobody has to act.

## platform-wiz 1.3

- New checks of what a Wiz filter says, from public sources, with no field changes ([opentide#5170](https://github.com/opentidehq/opentide/issues/5170)). A raw record path (`rawAuditLogRecordPath`) and a regular expression are read: only what no dialect takes is refused (`wiz_filter_path`, `wiz_filter_regex`), and what Wiz may not take warns, because its dialects are unpublished. A path warns when the filter names no `origin`, or when its first name is no field of the record the named origins publish (CloudTrail, Google Cloud's `LogEntry`, Okta's `LogEvent`, the Kubernetes audit event; [raw-records.json](fixtures/platforms/wiz/raw-records.json)). A filter that can never match warns, in cases that hold however Wiz treats letter case and absent fields. A Go `int` in the catalogue is an integer, so `greaterThan: 1.5` on a JSON path is refused. The proofs V7 to V10 cover them. Rules that passed before still pass, except those with a broken path or pattern, which Wiz would refuse.

## platform-wiz 1.2

- Clarification, no field changes: a rule takes either the filter tree or Wiz's `opaMatcher` (Rego), never both, as Wiz's provider says of each; a matcher stays refused in 1.0. RFC 0038 records what was found on Rego: the provider's text, Wiz's GraphQL docstrings, and one third-party example, with no contract from Wiz.

## platform-wiz 1.1

- Corrections found while building it (opentide#5199), no field changes: a dotted key is refused (`wiz_filter_key`); `and` and `or` nest in the groups they list, never inside a filter key's group; a filter deeper than 128 is refused (`wiz_filter`); a field the provider requires, such as a JSON-path leaf's `path`, must be present; date filters take `inLast` and `beforeLast`, and the catalogue decides over the kind table; an exclusion entry with several conditions adds one leaf per condition, and no entry leaves the filters alone; the marker's lines end at a line feed and its white space is Unicode's `White_Space`. The reference `scripts/wiz_platform.py` follows, and also checks RFC 3339 ranges.

## platform-wiz 1.0 (beta)

- Normative, maturity beta: [RFC 0038](rfcs/0038-wiz-defend-platform.md) is accepted, for opentide 1.7.0. The spec gains its drift read-back (`cloudEventRule(id)`; `null` or `deletedAt` is `missing`) and caps the staging listing at 1000 pages. The shared tables (platforms, rule, deployment state, exclusions, validation, drift) gain their `wiz` rows in the spec update that ships the build, as for Rapid7.

## platform-wiz 1.0 (draft, beta)

- Still a draft, now a beta that does not wait for a tenant ([RFC 0038](rfcs/0038-wiz-defend-platform.md), [#396](https://github.com/opentidehq/specifications/issues/396)). Stress-tested against the code of Wiz's Terraform provider: requests nest filters and event names in `cloudEventRuleParams`, as the provider does; `origins` and `tags` are gone (`origin` is a filter key); the staging marker is the description's last line, `opentide: <uuid>`, matched over a full listing; filters are checked against a typed catalogue ([fixtures/platforms/wiz/catalogue.json](fixtures/platforms/wiz/catalogue.json)); the `cidr` exclusion is guarded for events with no address; and a Verification section requires the platform's decisions to be proved in Verus. Nothing in opentide changes until the RFC is accepted.

## exclusions 1.11, deployment-state 1.59

- Correction. The advice of `exclusion_adds_alerts` for a missing event or `new_terms` names a key, an event variable or a field of `new_terms.fields` only where an entry on it would be taken; where none qualifies it gives the rest of the advice and says so ([what the finding says](specs/exclusions.md#what-the-finding-says)). `fixtures/exclusions/forms.yaml` marks those four forms `qualifies: none`.
- The hygiene job and the applied exclusions state name `opentide exclusions hygiene --forget <platform>/<tenant>/<rule uuid>`, which drops the expired entries of a target no `RELEASE` deploy reaches once a person removed them on the tenant ([specifications#413](https://github.com/opentidehq/specifications/issues/413)).

## evasion 1.1, linting 1.6

- The evasion lints credit the Adversarial Detection Engineering framework and its authors, Nikolas Bielski and Daniel Koifman. A lint's page has a new optional key, `credit`, and an implementation of the evasion lints must show it and name the framework in its notices.

## evasion 1.0, linting 1.5, validation 1.62, configuration 1.11, backtest 1.18

- [RFC 0044](rfcs/0044-evasion-lints.md) and [RFC 0048](rfcs/0048-linting.md) are accepted. opentide 1.7.0 implements them, and nobody has to act before that.
- New spec [evasion](specs/evasion.md): lints for the ways around a detection rule, in 17 classes, written once over the MIR. Twelve new lint pages, and `fixtures/evasion/` with a module for each example.
- [linting](specs/linting.md) is normative: five levels, eight groups, conditions in `lint.toml`, and a comment that allows one finding with a reason.
- validation gains the level `advisory`, on which `--strict` does not fail, and configuration lists `lint.toml`. backtest reads its `conditions` with the same code as `lint.toml`, and no result changes.

## linting 1.4

- Draft. `alternative_missing` goes from `warning` to `info`: on a larger sample, 47 of 65 findings were worth a change, and a warning needs 80%. [RFC 0044](rfcs/0044-evasion-lints.md) has the tuned lints and their results. A lint on the MIR is skipped for a query that does not lower, now that every language except YARA does.

## language-s1ql 1.6

- Errata of the grammar. A method follows a field with an accessor in a rule body too (`resources[*].name.len() > 40`), as it does in a hunt; opentide 1.5 refuses it there, and that SentinelOne takes it is unverified ([opentidehq/opentide#5101](https://github.com/opentidehq/opentide/issues/5101)). After a word operator a `(` always opens a list of literals: a number may be negative, `null` is none, and no arithmetic or comparison operator follows the list ([specs/languages/s1ql-1.0.md](specs/languages/s1ql-1.0.md#grammar)).
- **Breaking** for a rule that opentide 1.5 misread: `tags[*].contains('x')` was a field and a string, and is `s1ql_unknown_function`, because `contains` is a method of arrays, which a rule body does not have. Write `tags[*] contains 'x'`.
- **Breaking** for a rule that was wrong already: a second comparison operator is `s1ql_parse_error` wherever it stands, as the grammar said. opentide 1.5 accepted `x and a = 1 = 2` ([opentidehq/opentide#5073](https://github.com/opentidehq/opentide/issues/5073)). Remove the second operator, or put the comparison it belongs to in parentheses.

## linting 1.3

- Draft, after a run on 19,435 public queries in 12 languages. `value_covered` is removed: it was true and rarely worth a change. `test_always_true` no longer reports a lone wildcard, which asks that a field exists, and `query_dead_branch` leaves out values in a list. RFC 0044's lints follow computed columns and filters in a row, and its lists cover ten schemas. No released opentide has these lints, so nobody has to act.

## exclusions 1.10, validation 1.61

- Corrections, as opentide implements them for 1.6.0 ([opentidehq/opentide#5015](https://github.com/opentidehq/opentide/issues/5015)). `exclusion_lifetime` counts an entry as changed when any of it differs from the base's entry of that name, `match` included, so widening an entry is checked again. On the default branch, a push run takes the commit before the push as its base, so a direct push no longer escapes the check. No released opentide checks this, so nobody has to act.

## platform-harfanglab 1.48

- Exclusions on a HarfangLab Sigma rule, as opentide implements them for 1.6.0 ([opentidehq/opentide#5080](https://github.com/opentidehq/opentide/issues/5080)): an entry on a rule whose condition asks for every selection (`all of them`) is `exclusion_query`, because the added selection would be asked for too and the rule would never alert; name the selections instead (`all of selection_*`). A boolean in a list is refused, and an address without a prefix is its network. The goldens name the host by `AgentHostname`: a tenant refuses `Computer` on every log source. Five new goldens. No released opentide compiles these exclusions, so there is nothing to do.

## mir 1.0

- Errata: the limits of an evaluation cover its values too. What it makes, copies and compares counts by its size, the memory it holds at one time is limited, and a list or a map that nests too deep is refused by name. No module changes, and no result does ([specs/mir.md](specs/mir.md#in-full), [opentidehq/opentide#5065](https://github.com/opentidehq/opentide/issues/5065)).

## mir 1.0

- Errata: the limits of an evaluation are stated. A budget counts steps and what is made, a caller may set it, and plans, terms and tests that nest too deep are refused by name. Neither limit changes a result ([specs/mir.md](specs/mir.md#in-full), [opentidehq/opentide#5065](https://github.com/opentidehq/opentide/issues/5065)).

## mir 1.0

- Errata, where the text was silent or could be read two ways: in a `stream` rule a `guardrail` on a plan counts the rows with the new event behind them, `cap` ranks an alert that waits together with the run's own, `dedup` acts within a run before the parts after it, and the order of a payload's values says nothing. The reference evaluator now applies `reruns` and the `delay` of a `stream`, which it ignored. No module changes, and none becomes invalid. Six fixtures show it ([specs/mir.md](specs/mir.md#the-alert-level), [opentidehq/opentide#5079](https://github.com/opentidehq/opentide/pull/5079)).

## mir 1.0

- Errata, where the text was silent: what each `unit` of the alert level is, and which rows its `trigger` counts. With `event`, the rows that the same events stand behind are one alert, and the `trigger` counts all rows of the run. Only the reference evaluator changes: no module does, and none becomes invalid. Two fixtures show it ([specs/mir.md](specs/mir.md#the-alert-level), [opentidehq/opentide#5064](https://github.com/opentidehq/opentide/issues/5064)).

## exclusions 1.9, platform-sysdig 1.41

- Exclusions on a tuning of a rule Sysdig manages compile with the event source the tenant's committed snapshot gives the rule, so `is`, `starts_with` and `ends_with` work there; before, such a tuning took `contains` alone. A `windows` rule, and a tenant without a snapshot, still take `contains` alone. A commit that changes the source in the snapshot deploys the tuning again, and deploy reads the rule on the tenant before it writes a `glob` exclusion. No released opentide compiles these exclusions, so nobody has to act ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#exclusions), [opentidehq/opentide#5070](https://github.com/opentidehq/opentide/issues/5070)).

## language-sigma 1.15

- `and`, `or`, and `not` are reserved in a Sigma condition: a search identifier with one of these names cannot be named there, as opentide already reports. pySigma reads it ([specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md#condition-grammar)). One fixture. Nothing to do, unless a search is called `and`, `or`, or `not`: rename it.
- The grammar of a Sigma 1 aggregation is written out (`| count(field) by group > 5`, `| near a and b`). Other text after the pipe is `sigma_parse_error`, not `sigma_aggregation`, as opentide already reports; both are errors under `standard`.

## exclusions 1.8, platform-elastic 1.13, platform-datadog 1.12

- Corrections, as opentide implements them for 1.6.0 ([opentidehq/opentide#5016](https://github.com/opentidehq/opentide/issues/5016)). On KQL and ES|QL, an entry on a column the query removed is `exclusion_field`, also without a schema, because the platform fails the whole query on it; the text said it excluded nothing. In ES|QL, a value the field's ECS type cannot hold is refused. On Datadog, a negative number is escaped (`@f:\-1`), with a new golden. No released opentide compiles these exclusions, so nobody has to act.

## mir 1.0

- Errata, where the text was silent: what one run of a rule leaves for the next. An alert counts as an earlier one, and opens an alert for `open_for`, only once it is raised; one that a `cap` drops may be raised by a later run; what the one more alert past a `cap` holds was raised; an alert of several rows is known by one row, which the engine picks. A trace may name several `runs`, and 17 fixtures run a rule more than once. No module changes, and none becomes invalid ([specs/mir.md](specs/mir.md#the-alert-level), [opentidehq/opentide#5064](https://github.com/opentidehq/opentide/issues/5064)).

## exclusions 1.7, platform-exabeam 1.7, platform-crowdstrike 1.11, platform-sentinel-one 1.12

- Exclusions, as opentide implements them for 1.6.0 ([opentidehq/opentide#4463](https://github.com/opentidehq/opentide/issues/4463)). Exabeam: a `raw` that reads a context table is a negated group of its own, and a value the field's type does not hold is refused. CrowdStrike: which functions a `raw` may call, and a query that ends with `|`. SentinelOne: a string on a number or boolean field is refused, and a `raw` may end in a `//` comment. No released opentide compiles these exclusions, so nobody has to act.

## language-exabeam 1.2

- **Breaking** for a query with a date or time that does not exist as a range bound (`time:[2026-02-30T00:00:00Z TO *]`, hour 25, a zone of `+99:00`): it is `exabeam_range`. Write a real one. What Exabeam answers to such a bound is Unverified ([specs/languages/exabeam-1.0.md](specs/languages/exabeam-1.0.md), [opentidehq/opentide#5024](https://github.com/opentidehq/opentide/issues/5024)).

## exclusions 1.6, platform-sysdig 1.40

- Sysdig: `is`, `contains`, `starts_with` and `ends_with` compile on a text field, as a `glob` exception that spells each letter in both cases, and `is` compiles on an IP address. Both were refused as unproven; a replay on Falco and Sysdig's own managed rules now show them. A `windows` rule, and a tuning of a rule Falco does not ship, take only `contains`. A number the field cannot hold is refused, since Falco would match another one. `evt.type` takes only `is` with the name of an event ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#exclusions), [opentidehq/opentide#4464](https://github.com/opentidehq/opentide/issues/4464)).

## mir 1.0

- Errata, found by running the fixtures on opentide's proved evaluator ([opentidehq/opentide#4516](https://github.com/opentidehq/opentide/issues/4516)). The engine picks which partition a [`session`](specs/mir.md#plans) counts first, and which of several equal alerts of one run [`dedup` or `suppression`](specs/mir.md#the-alert-level) lets through. The text did not say so, and the reference evaluator always took the order of the trace.
- The engine also picks the order in which [`any`, `list` and `set`](specs/mir.md#aggregates) with `"elements": "each"` read values out of lists, and a `set` keeps the first of equal values, where it stands: a, b, a gives a, b. The reference evaluator gave b, a.
- Four fixtures. No module changes.

## backtest 1.17, exclusions 1.5, configuration 1.10

- `opentide backtest --exclusions` reports what each exclusion removed: `removes`, `removes_nothing`, `overlaps` or `unknown`, and when `removes_nothing` may be said ([specs/backtest.md](specs/backtest.md#what-each-exclusion-removes), [opentidehq/opentide#4467](https://github.com/opentidehq/opentide/issues/4467)). A replay that cannot carry a rule's filters is `unsupported`, never a higher count.
- `opentide exclusions hygiene --unused <window>` lists the exclusions that removed nothing wherever they apply, and `opentide setup ci --exclusions-unused <window>` has the nightly job do it. Both are off by default; nothing is deleted ([specs/exclusions.md](specs/exclusions.md#the-hygiene-job), [specs/configuration.md](specs/configuration.md#exclusions-options)).

## deployment-state 1.58, platform-sysdig 1.39

- Erratum, [Inflight id record](specs/deployment-state.md#inflight-id-record) and [Sysdig replacement](specs/platforms/sysdig-1.1.md#replacement) ([opentidehq/opentide#4943](https://github.com/opentidehq/opentide/issues/4943)): while no shard binds a Sysdig rule that production deploys, a pull request's block with another name or kind than the rule the record binds waits (`sysdig_rule_shared`) when another open change also lists that rule. Closing one change could delete the other's copy.
- Erratum, [Deploy decisions](specs/deployment-state.md#deploy-decisions) row 3c ([opentidehq/opentide#4942](https://github.com/opentidehq/opentide/issues/4942)): a record binding whose rule the run retired is removed when only merged changes are left on it. One whose rule the run left, because production's replacement is unfinished, stays until its last change leaves it.

## sharing 1.6, sharing-misp 1.1, exclusions 1.4

- Sharing says how a rule's exclusions are taken out of its text: an entry with `tenants` goes with the comments above it, a `ticket` goes, the rest stays byte for byte, and a rule that cannot be edited so is `failed` / `private_exclusions` ([specs/sharing.md](specs/sharing.md#exclusions-in-a-shared-rule)). The MISP page said the source document is sent verbatim; it is the shared document ([specs/sharing/misp-1.0.md](specs/sharing/misp-1.0.md)). To replace events sent before, run `opentide share push` once without `--changed`.
- A generated rule page shows the exclusions for every tenant in full and gives the others only as a count per tenant ([specs/exclusions.md](specs/exclusions.md#sharing-and-generated-docs)).

## mir 1.0

- **Breaking** for a module that relied on the reference evaluator: `prefix`, `suffix`, `contains`, `glob`, `regex` and `word` never match a value that is no text, as the text already said of every operator. Write `"as": "string"` where the language reads a number as its text. Under `auto` they read both sides as text ([specs/mir.md](specs/mir.md#predicates), [#408](https://github.com/opentidehq/specifications/issues/408)).
- A `zone` is an IANA name or a fixed offset such as `-08:00`; a row of a `reference` has every column of its table, whatever `columns` names; a `fill` whose `from` or `to` is missing adds no row. The text did not say, and the reference evaluator stopped on two of the three ([#409](https://github.com/opentidehq/specifications/issues/409)).
- The schema takes an open value for the `missing` of a `concat`, as the text says of every option ([opentidehq/opentide#4969](https://github.com/opentidehq/opentide/issues/4969)).
- Eight fixtures.

## exclusions 1.3, platform-carbon-black-cloud 1.19

- Carbon Black Cloud: `cidr` compiles on the netconn address fields in the documented form (`netconn_ipv4:10.20.0.0/24`, `netconn_ipv6:"2001:db8::/32"`), no longer the undocumented escaped `\/` form, and no longer refused. Any other field stays `exclusion_operator_unsupported` ([specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md#exclusions)).
- Goldens list entries in name order, checked by `scripts/exclusion_fixtures.py`; the Datadog `letterless` golden is reordered ([specs/exclusions.md](specs/exclusions.md)).

## linting 1.2

- Draft: [`join_drops_rows`](lints/pages/join_drops_rows.toml) speaks only when a test after the join reads a left column that is not a key. On 3,928 queries lowered to the MIR it was right in 20 of 28 findings, against 15 of 35 as a text search, so it can ship as `info`. [RFC 0044](rfcs/0044-evasion-lints.md#on-lowered-queries) gives the same measurement for the evasion lints.

## mir 1.0

- [A key that repeats a value](specs/mir.md#a-key-that-repeats-a-value) ([#404](https://github.com/opentidehq/specifications/issues/404)): the `list_key` of a `group` may be `every`, which counts a row once per element of its list, repeats included, as SPL's `stats by` does. No other node takes it. Schema, reference evaluator and four fixtures. A module without it means what it did.
- Erratum: `list_distinct` keeps the first of equal elements, so a, b, a gives a, b. The text did not say, and the reference evaluator kept the last. One fixture.
- Errata: two SPL examples said what Splunk does not do. `search field!=a` asks that no value is a, not that some value is another; and `search NOT n<5` is `n>=5`, which drops an event without `n`. No meaning changes.

## mir 1.0

- Correction to the calendars below ([The alert level](specs/mir.md#the-alert-level), [opentidehq/opentide#4523](https://github.com/opentidehq/opentide/issues/4523)): Exabeam's `schedule` is hours of the day and not a recurrence rule, so it is written in `active`, and a schedule has exactly one of `every`, `times` and `stream`. An `active` item may name days of the month in `dates`, a schedule may have `begins` and `ends` (CrowdStrike's), and the text now says which hours count, as the reference evaluator now does. Six fixtures. No released implementation reads any of it yet.

## mir 1.0

- [The alert level](specs/mir.md#the-alert-level): a schedule may be a calendar, a cron or a recurrence, in the new key `times` ([opentidehq/opentide#4523](https://github.com/opentidehq/opentide/issues/4523)). Splunk, Graylog, Datadog and Exabeam rules run by one, and no module could say so. Schema and nine fixtures. A module without the key means what it did.

## deployment-state 1.57, platform-carbon-black-cloud 1.18, platform-sysdig 1.38

- Erratum, Carbon Black Cloud ([opentidehq/opentide#4856](https://github.com/opentidehq/opentide/issues/4856)): the staging cleanup deletes every report that holds the rule's IOC alone. Before, a rename cut off halfway left two reports it could never delete ([specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md#pull-request-staging)).
- Erratum, Sysdig ([opentidehq/opentide#4855](https://github.com/opentidehq/opentide/issues/4855)): a pull request that gives a rule its former name back takes it out of the policies the block does not name. Before, the rule went on running in a policy another open pull request had put it in ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#reconcile)).
- Erratum, Sysdig ([opentidehq/opentide#4855](https://github.com/opentidehq/opentide/issues/4855)), while production has not written its state for a rule yet: a pull request that takes production's rule back goes on recording it, with its policies ([specs/deployment-state.md](specs/deployment-state.md#deploy-decisions)).
- Erratum, Sysdig ([opentidehq/opentide#4941](https://github.com/opentidehq/opentide/issues/4941)): a pull request that renames a rule again joins the rule it replaces to no policy. Before, production's rule could stay in a policy no state named, and run on after it was disabled ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#lifecycle)).
- Erratum, Sysdig ([opentidehq/opentide#4836](https://github.com/opentidehq/opentide/issues/4836)): production takes its merged tuning again when its earlier job was stopped and another open pull request has renamed the tuning since. Before, it failed `sysdig_rule_name_taken` ([specs/deployment-state.md](specs/deployment-state.md#inflight-id-record)).

## platform-elastic 1.12

- [Prebuilt rules](specs/platforms/elastic-1.0.md#deploy) ([opentidehq/opentide#4803](https://github.com/opentidehq/opentide/issues/4803)): when Kibana answers a rule's `immutable` or `rule_source` in a form that does not read, deploy no longer takes the rule for the tenant's own. It fails the rule with `get_elastic_rule_failed` and changes nothing, and `retire-staging` keeps the copy for the next run. No Kibana version is known to answer so. Nothing to do.

## mir 1.0

- [Columns by pattern](specs/mir.md#columns-by-pattern): a `map` may say which columns stay or go by pattern, in the new keys `keep_like` and `drop_like`, for ES|QL's `KEEP event.*`, KQL's `project-away x*` and SPL's `fields x*` ([opentidehq/opentide#4520](https://github.com/opentidehq/opentide/issues/4520)). Before, such a stage had to be a box, which hid where every later column came from. Schema, reference evaluator and five fixtures. A module without the keys means what it did.
- Reference evaluator: a list of one value that a function gives is now that value in a test and in a scalar function, as [Values](specs/mir.md#values) says and the formal definition has it. Before, only a field's was. One fixture.

## deployment-state 1.56, platform-harfanglab 1.47, platform-carbon-black-cloud 1.17

- Errata, HarfangLab ([opentidehq/opentide#4851](https://github.com/opentidehq/opentide/issues/4851), [opentidehq/opentide#4852](https://github.com/opentidehq/opentide/issues/4852)): when a pull request turns a rule from `sigma` to `yara`, the inflight id record keeps the Sigma rule's address under `duplicates`, so the staging cleanup deletes that rule. Before, nothing named it, and it ran on staging after the pull request closed. A rule turned from `yara` to `sigma` and back takes its own file back, where every deploy failed on the file's name ([specs/deployment-state.md](specs/deployment-state.md#inflight-id-record), [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#yara-files)). Nothing to do. A Sigma rule an earlier version left on staging is deleted by hand.
- Erratum ([opentidehq/opentide#4895](https://github.com/opentidehq/opentide/issues/4895)): a pull request never deletes a rule it found by its marker to create it again on a tenant that production uses, whatever id the shard binds. A pull request whose own CrowdStrike copy was gone deleted production's rule ([specs/deployment-state.md](specs/deployment-state.md#deploy-decisions)). Nothing to do.
- Erratum, HarfangLab ([opentidehq/opentide#4894](https://github.com/opentidehq/opentide/issues/4894)): the check for a rule of the other kind runs after a retirement too. A rule turned from `sigma` to `yara` and retired in one merge left its Sigma rule running, and nothing said so ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#a-rule-of-the-other-kind-left-on-the-tenant)). Delete the rule that the warning names.
- Erratum, Carbon Black Cloud ([opentidehq/opentide#4853](https://github.com/opentidehq/opentide/issues/4853)): a report create with no clear answer fails with a message that names the report it may have left ([specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md)). If the console shows a second report of the title on no watchlist, delete it.

## deployment-state 1.55, platform-sysdig 1.37

- [Renames while no shard binds the rule](specs/platforms/sysdig-1.1.md#replacement) ([opentidehq/opentide#4883](https://github.com/opentidehq/opentide/issues/4883)): a Sysdig rename to a rule found by its marker records no `replaces`, since either rule may be production's. A pull request that renamed a rule away, back and away again had deleted production's rule. Both rules can run until `staging_cleanup`.
- [Deploy decisions](specs/deployment-state.md#deploy-decisions), new row 3d ([opentidehq/opentide#4756](https://github.com/opentidehq/opentide/issues/4756)): a delete of an id that deployment state also gives another rule, or, in a run that cannot persist state, one while a state file does not read, fails with the new error `deployment_state_delete_undecided`.

## platform-elastic 1.11

- [Type changes](specs/platforms/elastic-1.0.md#deploy) ([opentidehq/opentide#4756](https://github.com/opentidehq/opentide/issues/4756)): a pull request that changes an Elastic rule's `type` no longer deletes and recreates production's rule. Deploy sends nothing for it, says that the change is held and why, and the production run makes it after the merge. Other updates of production's rule from a pull request are sent as before. On a single tenant, a new type therefore runs only after the merge.

## validation 1.60

- The warning `harfanglab_unknown_setting` joins the platform advisories ([Platform advisories](specs/validation.md#platform-advisories)).

## platform-harfanglab 1.46, platform-datadog 1.11

- HarfangLab: an `action`, `maturity`, or `confidence` that is none of the documented words is the new warning `harfanglab_unknown_setting` ([Advisories](specs/platforms/harfanglab-1.0.md#advisories), [opentidehq/opentide#4824](https://github.com/opentidehq/opentide/issues/4824)). What deploys does not change: `action: Block` still deploys as an alert, and validation now says so.
- Datadog: when a rule's `detection.method` stops being `third_party`, deploy warns `datadog_third_party_cases_kept` if the rule still holds its third-party cases or Datadog refuses the update ([leaving `third_party`](specs/platforms/datadog-1.0.md#leaving-third_party), [opentidehq/opentide#4835](https://github.com/opentidehq/opentide/issues/4835)). To replace such a rule, deploy it once with a `DELETION` status, then with its own status again.

## platform-harfanglab 1.45, platforms 1.34, validation 1.59

- [Tenant check of a Sigma rule](specs/platforms/harfanglab-1.0.md#tenant-check-of-a-sigma-rule) ([opentidehq/opentide#4608](https://github.com/opentidehq/opentide/issues/4608)): `opentide validate query --live` checks HarfangLab Sigma rules on the tenant, which compiles each rule and stores nothing. Each rule is sent disabled, under an id of its own, and the first one shows whether the tenant honours the dry run; one that does not fails the run. YARA files are never sent, since a tenant would store them. The API token needs the permission to create Sigma rules, as a deploy does.

## linting 1.1 (draft)

- The lints of the drafts [RFC 0044](rfcs/0044-evasion-lints.md) and [RFC 0048](rfcs/0048-linting.md) were run on about 3,900 public KQL queries they had not seen, and samples of nearly every lint that had none were read. Seven codes left the [catalogue](lints/catalogue.toml) because fewer than half of their findings were worth acting on: `first_seen_key_broad`, `parent_process_only`, `privileged_account_excluded`, `missing_field_drops_event`, `letter_case_exact`, `filter_late`, and opentide's own `kql_where_not_first`. That share is now the bar for any new code. Nothing here is implemented yet, so nobody has to act.
- The names copied from LOLBAS, GTFOBins and LOOBins are out of RFC 0044: they are GPL-3.0, and the RFC links to the projects instead.

## platform-wiz 1.0 (draft)

- New draft, [RFC 0038](rfcs/0038-wiz-defend-platform.md) ([#396](https://github.com/opentidehq/specifications/issues/396)): Wiz Defend threat detection rules as the platform `wiz` (`platform::wiz::1.0`), event rules written in Wiz's own filter tree and runtime sensor rules, with pull-request staging by the tag `opentide_uuid`. Nothing in it has been sent to a Wiz tenant yet, and nothing in opentide changes until the RFC is accepted.

## platform-rapid7 0.1, language-leql 0.1 (drafts)

- New draft specs ([RFC 0037](rfcs/0037-rapid7-siem-leql.md), [opentidehq/specifications#395](https://github.com/opentidehq/specifications/issues/395)): the platform `rapid7`, custom detection rules of Rapid7 SIEM ([specs/platforms/rapid7-1.0.md](specs/platforms/rapid7-1.0.md)), and the language LEQL ([specs/languages/leql-1.0.md](specs/languages/leql-1.0.md)), with fixtures and request goldens derived from Rapid7's OpenAPI. Not normative until the RFC is accepted. Nothing to do.
- The platform-RFC check grandfathers the pull-request staging section by a list of RFC numbers instead of "below 0042", so the platform RFCs numbered before RFC 0041 but written after it (0037, 0038) need the section.

## deployment-state 1.54, platform-carbon-black-cloud 1.16

- Erratum, [Adoption](specs/deployment-state.md#adoption) ([opentidehq/opentide#4825](https://github.com/opentidehq/opentide/issues/4825)): a listed rule whose marker member, or the member that says which site or account it is in, has an unexpected type fails the lookup (`<platform>_rule_lookup_failed`). Before, it was read as someone else's rule, and deploy created a second copy. On Carbon Black Cloud the same holds for a report's title and IOCs, and for the watchlist's `report_ids` ([Deploy](specs/platforms/carbon-black-cloud-1.0.md#deploy)). Nothing to do.
## deployment-state 1.53, deployment 1.30, platform-sysdig 1.36

- Errata, Sysdig ([opentidehq/opentide#4780](https://github.com/opentidehq/opentide/issues/4780), [opentidehq/opentide#4781](https://github.com/opentidehq/opentide/issues/4781), [opentidehq/opentide#4783](https://github.com/opentidehq/opentide/issues/4783)): deploy takes a rule out of every policy an earlier run put it in, also one a closed pull request joined it to, or one it had no answer about. Before, a disabled rule could go on running. The inflight id record has a new optional section, `joined`, for the policies a pull request adds to production's rule ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#reconcile)).
- Errata, Sysdig ([opentidehq/opentide#4782](https://github.com/opentidehq/opentide/issues/4782), [opentidehq/opentide#4784](https://github.com/opentidehq/opentide/issues/4784), [opentidehq/opentide#4785](https://github.com/opentidehq/opentide/issues/4785)): a merged pull request no longer holds back the next rename, a pull request creates a tuning once when production's rule is gone, and it can give a rule its former name again before the staging cleanup has run ([specs/deployment-state.md](specs/deployment-state.md#inflight-id-record)).
- Errata ([opentidehq/opentide#4773](https://github.com/opentidehq/opentide/issues/4773), [opentidehq/opentide#4794](https://github.com/opentidehq/opentide/issues/4794)): the staging cleanup deletes a closed pull request's copy of a rule the default branch disables, and deleting a rule's file leaves the copy another open pull request staged ([specs/deployment.md](specs/deployment.md#retiring-deleted-rules)).

## deployment-state 1.52, platform-datadog 1.10, platform-crowdstrike 1.10, platform-harfanglab 1.44

- Erratum, [the end of a listing](specs/deployment-state.md#pull-request-staging) ([opentidehq/opentide#4792](https://github.com/opentidehq/opentide/issues/4792)): deploy counts each listed rule once by its id, against the largest total any page gave. Before, a rule deleted while Datadog, CrowdStrike or HarfangLab was being listed could hide another one, and deploy created that rule a second time. Such a lookup now fails with `<platform>_rule_lookup_failed`, and the next run settles it. On Datadog, a listed rule with no id, or with tags that are not a list, fails the lookup too. Nothing to do.

## platform-datadog 1.9

- Erratum, [the update body](specs/platforms/datadog-1.0.md#deploy) ([opentidehq/opentide#4778](https://github.com/opentidehq/opentide/issues/4778)): an update clears the calculated fields of a rule that no longer has any, with or without a schedule. Before, they stayed on the tenant, and every deploy found the same difference. Nothing to do: the next deploy clears them.

## deployment-state 1.51, deployment 1.29, platform-carbon-black-cloud 1.15

- Errata ([opentidehq/opentide#4750](https://github.com/opentidehq/opentide/issues/4750), [opentidehq/opentide#4751](https://github.com/opentidehq/opentide/issues/4751), [opentidehq/opentide#4752](https://github.com/opentidehq/opentide/issues/4752), [opentidehq/opentide#4763](https://github.com/opentidehq/opentide/issues/4763)): when production created a rule and its state has not reached the default branch yet, a pull request on the same tenant, and its staging cleanup, keep that rule. The target branch says whose it is, also under the status `[promotion]` moves the rule to. Before, a cleanup, a Sysdig rename, a removed CrowdStrike stop bound, a removal or `--prune` could delete production's rule ([specs/deployment-state.md](specs/deployment-state.md#deploy-decisions)).
- Errata ([opentidehq/opentide#4748](https://github.com/opentidehq/opentide/issues/4748), [opentidehq/opentide#4749](https://github.com/opentidehq/opentide/issues/4749)): on a tenant that is production's, a pull request that renames or disables a Carbon Black Cloud rule leaves production's report; the production run after the merge renames or deletes it ([specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md#pull-request-staging)).

## platform-harfanglab 1.43

- [Overrides](specs/platforms/harfanglab-1.0.md#action-maturity-and-confidence) ([opentidehq/opentide#4671](https://github.com/opentidehq/opentide/issues/4671)): a create with `null` overrides, assumed until now, is recorded on a tenant. No requirement changes.

## platform-carbon-black-cloud 1.14

- **Breaking**, [Reports of the same title](specs/platforms/carbon-black-cloud-1.0.md#reports-of-the-same-title) ([opentidehq/opentide#4653](https://github.com/opentidehq/opentide/issues/4653)): a deploy never replaces or deletes a watchlist report that has the rule's title but not its IOC. It creates the rule's own report beside it and warns `carbon_black_report_name_shared`. To do: when a rule replaces a report made by hand, delete that report in the console, or both alert.

## platform-splunk 1.16

- **Breaking**, [deploy](specs/platforms/splunk-1.0.md#deploy) ([opentidehq/opentide#4653](https://github.com/opentidehq/opentide/issues/4653)): a deploy never replaces or deletes a saved search a person made under the rule's name. A write fails with `splunk_saved_search_name_taken`, a delete leaves the saved search. To do: for a saved search last deployed by opentide 0.28.1 or earlier, or whose first deploy by 1.0.0 to 1.4.1 failed part way, add `opentide rule <uuid>` as the last line of its description in Splunk.

## deployment-state 1.50

- Erratum, [Inflight id record](specs/deployment-state.md#inflight-id-record) ([opentidehq/opentide#4702](https://github.com/opentidehq/opentide/issues/4702)): a run that persists state takes back a Sysdig rule its own rule's record lists under `displaced`, with or without the marker, and `staging_cleanup` keeps the entry while the tip deploys its name and kind. Before, a push that took a merged rename back failed `sysdig_rule_name_taken` until the next cleanup.

## platform-sysdig 1.35

- Erratum, the same: [What is adopted](specs/platforms/sysdig-1.1.md#pull-request-staging) names the `displaced` entry.

## mir 1.0

- [Detection MIR](specs/mir.md#verification): what adding, multiplying and dividing a `real` gives is now defined, as the exact result rounded once, half to even, and `list_sum` adds the same way. Before, the spec left it to the processor, so a sum could depend on the order of its values. The reference evaluator computes so too. No node, key or rule changes.

## platform-splunk 1.15

- Erratum ([opentidehq/opentide#4701](https://github.com/opentidehq/opentide/issues/4701)): a `scheduling.type: Real Time` block sends `is_scheduled = 1` and a cron, without which Splunk never starts the search, and its `lookback` is the [real-time window](specs/platforms/splunk-1.0.md#real-time-searches).
- [Frequencies](specs/platforms/splunk-1.0.md#frequencies) ([opentidehq/opentide#4689](https://github.com/opentidehq/opentide/issues/4689)): `splunk_frequency` refuses a `frequency` Splunk refuses (`90m`, `30h`, `31d`), and `splunk_frequency_uneven` warns about one that does not run every `frequency` (`45m`, `5h`, `7d`).
- `splunk_real_time_bounds` warns about a `Real Time` block whose `earliest` or `latest` is not a real-time one: it never runs.

## validation 1.58

- The constraint code `splunk_frequency` and the advisories `splunk_frequency_uneven` and `splunk_real_time_bounds` of platform-splunk 1.15.

## platform-splunk 2.5, backtest 1.16

Rules in the `platform::splunk::2.0` format ran on Splunk 9.4.18 and 10.9.0.3 ([opentidehq/opentide#4540](https://github.com/opentidehq/opentide/issues/4540)). No release implements 2.0 yet, so nobody has to change a rule.

- Errata: what the spec had wrong. The **subject of a mail** was stored and never used. A scheduled block with actions and **no `trigger.when`** ran them on every run, results or not, and is now refused (`splunk_trigger_missing`). A per-result throttle needs fields (`splunk_throttle_fields_missing`). `summary_index` changes the schedule by itself (`splunk_continuous_forced`), and `rss` does nothing for a name with a space (`splunk_rss_name`). Month and day names, days that never come, and a latest before its earliest are refused, as Splunk does.
- Errata: a rule whose saved search **another account created** is still the rule's, so a new deploy token no longer ends in `splunk_identity_conflict` ([finding the saved search](specs/platforms/splunk-2.0.md#finding-the-saved-search)).
- New: `schedule.index_earliest` and `schedule.index_latest`; a percentage as the threshold of `drops by` and `rises by`; `notable._entities`, the entity of a finding, and a `risk_message` for each risk object, from Splunk's published content schema ([structured parameters](specs/platforms/splunk-2.0.md#structured-parameters)); how [tokens](specs/platforms/splunk-2.0.md#tokens) are filled, and nine advisories.
- A backtest of a block with an index time window reads inside both windows ([specs/backtest.md](specs/backtest.md)).

## validation 1.57

- [Fixture checker](specs/validation.md): it applies `splunk_trigger_missing`, `splunk_throttle_fields_missing`, `splunk_continuous_forced` and `splunk_rss_name` to a `platform::splunk::2.0` block, with four invalid fixtures ([opentidehq/opentide#4540](https://github.com/opentidehq/opentide/issues/4540)).

## deployment 1.28

- Erratum ([opentidehq/opentide#4729](https://github.com/opentidehq/opentide/issues/4729)): `--prune` retires a rule once the checked-out commit no longer holds its file. A file that a sparse checkout left out, or whose deletion is not committed, still holds its rule ([specs/deployment.md](specs/deployment.md#retiring-deleted-rules)).

## versioning 1.5

- [Platform block revisions](specs/versioning.md#platform-block-revisions): a platform's block is corrected in place, and only a redesign gets a new major revision. This is what every platform spec already did; nothing changes for a user.

## platform-harfanglab 1.42

- [Constraints](specs/platforms/harfanglab-1.0.md#constraints): a block refused by the codes of 1.14 has no request body, and fails the dry run as it fails the deploy. The rule was only in RFC 0043; opentide already does this.

## governance

- Agents that change a spec follow one skill, [change-spec](.agents/skills/change-spec/SKILL.md), which first decides between a spec update and an RFC. Claude Code now reads the agent guide and the skills here (`CLAUDE.md`, `.claude/skills`); before, it read neither.
- A draft RFC says in an **Extends** line what is new, and CI refuses one whose only home is a spec that already exists. CI also checks that a spec's version is the same in its frontmatter, its History, [SPECS.md](SPECS.md) and this file.
- A new family of checks can be an RFC, as [RFC 0044](rfcs/0044-evasion-lints.md) is beside [RFC 0048](rfcs/0048-linting.md). One more check is a spec update. A spec update needs no issue of its own.
- An RFC is for a change that extends or changes the framework. A change that makes an existing spec more correct, complete or sound is a spec update, even when it is breaking ([When a change needs an RFC](GOVERNANCE.md#when-a-change-needs-an-rfc)). Before, any non-trivial or breaking change asked for one.
- [RFC 0042](rfcs/0042-harfanglab-sources-and-yara-ids.md) and [RFC 0043](rfcs/0043-harfanglab-rule-block-corrections.md) were spec updates to HarfangLab. They are `superseded` by [platform-harfanglab](specs/platforms/harfanglab-1.0.md), which has their text. No requirement changes.
- The RFC index lists [RFC 0041](rfcs/0041-pull-request-staging.md) as accepted, as the RFC itself says.

## validation 1.56

- New code `exclusion_adds_alerts` ([specs/validation.md](specs/validation.md#exclusions)).

## exclusions 1.2

- Exclusions say whether a platform filters rows or events, and `exclusion_adds_alerts` refuses an entry unless the form of the rule shows that it can only remove alerts. Its message names the entry, the text of the rule that makes it unsafe, what would go wrong and what to do instead, in the command line and the language server. The optional key `false_positive` names the false positive an entry is for ([specs/exclusions.md](specs/exclusions.md#what-an-exclusion-reaches)).

## contracts 1.0, mir 1.0

- Contracts are proved with every tenant's exclusions applied, those of `exclusions.toml` included, for every set of entries the calendar will leave: an exclusion loses nothing it does not cover, adds nothing and silences nothing (`exclusion_breaks_contract`, `exclusion_silences_rule`). A tenant whose entry hides what the contract would catch reads `proved outside NAME` ([specs/contracts.md](specs/contracts.md#exclusions-and-the-proof), [RFC 0040](rfcs/0040-query-contracts.md), amended). RFC 0052 (draft) follows.
- The MIR lowers the rule with its exclusions, and names the entry in `via`, with two fixtures ([specs/mir.md](specs/mir.md#lowering)).

## mir 1.0

- New section [Verification](specs/mir.md#verification) ([RFC 0045](rfcs/0045-detection-mir.md#9-formal-verification), section 9): opentide's implementation of the MIR is proved in full in Verus, from its first commit. One formal definition of what a module means (`meaning`, `rows`, `eval_pred`, `eval_term`), which other specifications state their theorems with; eleven theorems; rules that leave no part of the crate out; and the complete list of what is trusted.
- Errata, found by writing the theorems. **Position:** only an empty one promises anything; the input of a `group` without keys whose `on_empty` is `row`, and of a box that may answer with any table, is `optional`. **Canonical form:** names and constants are kept whatever they are called, an `int` is written in full and a `real` with a fraction or an exponent, and `-0.0` keeps its sign, for otherwise it reads back as another value. It leaves out the `reason` that an open value and a bound must give, so `module_of` no longer asks for one, and `explained`, which reading a text checks, does. It keeps a step's `times` of 1 beside a `within`, which requires one (a new fixture). No module changes.
- Errata, found by the RFC review. **One `missing`:** a field that is null is a column the row does not have, in an event and in a reference table, and a `join` no longer tells the two apart: `clash` is the side whose value stays unless it is missing, so `fill`, which had become the same as `left`, is gone. **Failure:** a run that fails raises no alert, whatever its trigger, and a part that fails does so whatever the parts beside it give. **Alerts:** `meaning` gives what an alert shows, the time of its run and not the run, so that theorem M6 can hold; `decides`, new in it, is what the alerts depend on apart from the values they show. **Names:** what a term reads (a parameter, an element, another side) MUST be given where it stands, so a plan in `once` cannot read a parameter from outside. Four valid and three invalid fixtures hold them. A module that has `clash: fill` or reads a name nothing gives is no longer well formed.
- Errata, found by writing the definition: what the text left open, and now says. White space around a number is not part of one; a whole number, time or duration past 64 bits is `missing`; a duration's text; a sum of times is `missing`; sessions are numbered through all partitions; steps alike take their rows in order; an occurrence of `pending` that is ruled out no longer waits; `holds` reads only the answer; `{"type", "value"}` types a value of a trace or an environment, and is a plain map in a module. The reference script followed four of these wrongly, and five fixtures hold them.
- Errata, found by proving that an empty **position** is strict: a step's `times` is at least 1. With 0 the step asked for no row, and yet its position said that no alert is there without one. A module with `times: 0` is no longer well formed, and an invalid fixture holds it. The theorem says it of any predicate that is true of no row, not only of one replaced by `false`.
- Errata, found by proving the **missing outcome in place**: a test gives its `both_missing` when a value it compares with is missing too, and a test of no `values` never asks for its `missing`; the text put `missing` there in every case. It now also says that other tests and open values may each turn out any way, and that in a `some` or `every` the value is missing in one element. `mir_reference.py` has it as `missing_in_place`.
- Errata, found by defining what an alert depends on: a `stream` rule runs at the arrival of each event of **its sources**, and no longer of any event. Before, an event that nothing in the rule reads could raise an alert whose trigger holds of no rows. A fixture holds it. The reference script now also lets a run see every event that had arrived by then, those of the same instant too, as the text says.
- Errata, found by proving which columns a `join` depends on: a right column that `names` renames to a name the right row has already takes its place, unless its value is missing, and no two columns get one name. Before, the text did not say, and the result turned on the order of the columns. A valid and an invalid fixture hold it.
- `lineage`, `decides` and `reads` are now defined, as sets of what is taken of the events of each source: that they are there, a column, or the whole row; and what it means that two traces agree on one. They are `None` only when a box reads `outside`. A row of an alert shows a `missing` column as one that is not there.
- Which texts are times, addresses and networks is now stated: no leap second, at most nine digits of a second, no IPv6 zone, one canonical form for an address. A constant that is none is refused.
- Errata, found by proving what an alert depends on: what the **alert's own terms** do when they fail. One that fails in `consumes`, `dedup`, `suppression` or `cap` fails the run. One that fails in `payload` is `missing`, because what an alert shows does not decide whether it is raised, which is what `decides` promises; the reference script failed the run there. One that `on_failure: drop` stops is `missing` and the alert stays, because there is no row to drop. A later run compares with what an earlier alert's terms gave then, so a key that holds the day of the run tells two days apart. Three fixtures hold what one run can show.
- Errata: how a **`real` reads as text**. The MIR spec said the shortest decimal form, but not where an exponent starts, and the reference script followed Python (`1e+16`, `1e-05`). It is now the canonical form's writing without a trailing `.0`, and a zero is `0` whatever its sign. One fixture.

## deployment 1.27

- Erratum ([opentidehq/opentide#4719](https://github.com/opentidehq/opentide/issues/4719)): `--prune` also retires a rule on the tenants its file no longer selects, and sends again the delete of a deleted file whose status was `DELETION`. A rule whose file a sparse checkout leaves out is not a deleted one ([opentidehq/opentide#4729](https://github.com/opentidehq/opentide/issues/4729)) ([specs/deployment.md](specs/deployment.md#tenants-a-rule-file-no-longer-selects)).
- Erratum ([opentidehq/opentide#4728](https://github.com/opentidehq/opentide/issues/4728)): a rule file moved to where deploy does not read it is not a deleted one ([specs/deployment.md](specs/deployment.md#retiring-deleted-rules)).

## platform-harfanglab 1.41, drift 1.24

- Erratum ([opentidehq/opentide#4721](https://github.com/opentidehq/opentide/issues/4721)): deploy escapes every text it writes into a decomposed HarfangLab YARA rule, joined lists included ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#yara-harfanglabyara)).
- Erratum ([opentidehq/opentide#4722](https://github.com/opentidehq/opentide/issues/4722)): drift compiles the rule ids a Datadog query names from deployment state, and compares the whole query ([specs/drift.md](specs/drift.md#placeholders)).

## backtest 1.15

- Erratum ([opentidehq/opentide#4687](https://github.com/opentidehq/opentide/issues/4687)): a backtest replays the schedule, the read span and the alert model of the request the deploy sends: a Splunk 1.0 `frequency` as its cron, with the block's `advanced` keys applied ([specs/backtest.md](specs/backtest.md#platforms)).

## deployment 1.26, platform-splunk 1.14

- Erratum ([opentidehq/opentide#4709](https://github.com/opentidehq/opentide/issues/4709)): `--prune` retires a deleted rule on the tenants of its promoted status too, where a failed production run may have left it ([specs/deployment.md](specs/deployment.md#retiring-deleted-rules)). A Splunk delete never removes a saved search that carries another rule's marker ([specs/platforms/splunk-1.0.md](specs/platforms/splunk-1.0.md#deploy)).

## validation 1.55

- [Language diagnostics](specs/validation.md#language-diagnostics) lists the two Sigma codes that platform-harfanglab 1.40 makes errors among the errors too.

## platform-harfanglab 1.40, language-sigma 1.14

- Under the `harfanglab` dialect, `sigma_unknown_logsource` and `sigma_unknown_field` are errors where a HarfangLab 6.3.25 tenant was recorded refusing the name, and stay warnings where that is not known ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196), [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#unknown-log-sources-and-fields)).

## platform-sentinel 1.9

- [Limits](specs/platforms/sentinel-1.0.md#limits): static validation refuses a Sentinel block past a limit Microsoft documents, 10 entity mappings, three identifiers in one mapping (`sentinel_entity_mapping_limit`) or 20 custom details (`sentinel_custom_details_limit`) ([opentidehq/opentide#4693](https://github.com/opentidehq/opentide/issues/4693)). Schema id unchanged.

## validation 1.54

- [Fixture checker](specs/validation.md): it applies `sentinel_entity_mapping_limit` and `sentinel_custom_details_limit` to a rule's `configurations.sentinel` block, with three invalid fixtures ([opentidehq/opentide#4693](https://github.com/opentidehq/opentide/issues/4693)).

## deployment 1.25, drift 1.23, platform-splunk 1.13, platform-splunk 2.4, platform-sentinel-one 1.11, platform-crowdstrike 1.9

- Erratum ([opentidehq/opentide#4694](https://github.com/opentidehq/opentide/issues/4694)): on a tenant only `PREVIEW` reaches, a pull request that renames a rule an earlier, merged pull request staged is staged: only another open change holds the rename back ([specs/platforms/splunk-1.0.md](specs/platforms/splunk-1.0.md#pull-request-staging)).
- Erratum ([opentidehq/opentide#4695](https://github.com/opentidehq/opentide/issues/4695)): a SentinelOne or CrowdStrike rule expected disabled that is gone from the tenant is in sync, since a disable creates nothing ([specs/drift.md](specs/drift.md#the-expectation)).

## deployment-state 1.49, platform-sysdig 1.34

- Erratum ([opentidehq/opentide#4627](https://github.com/opentidehq/opentide/issues/4627)): a Sysdig replacement whose finish would retire the only rule still running, because the block changed between a rule and a tuning again, is undone instead ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#replacement)).
- Erratum ([opentidehq/opentide#4630](https://github.com/opentidehq/opentide/issues/4630)): a run that persists state takes the Sysdig tuning that its own rule's inflight id record binds ([specs/deployment-state.md](specs/deployment-state.md#inflight-id-record)).

## deployment-state 1.48, platform-sentinel-one 1.10, platform-crowdstrike 1.8, platform-graylog 1.11, platform-datadog 1.8, platform-bitdefender 1.10, platform-exabeam 1.6, platform-google-secops 1.11, platform-harfanglab 1.39

- Erratum ([opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)): when a pull request created again a rule someone deleted on the tenant by hand, and closed without merging, the staging cleanup deletes that copy, since the shard binds another id. Before, it was left as production's and forgotten ([specs/deployment-state.md](specs/deployment-state.md#the-release-tenant-guard)).

## deployment-state 1.47, deployment 1.24, platform-splunk 1.12

- Erratum ([opentidehq/opentide#4643](https://github.com/opentidehq/opentide/issues/4643)): on a platform that keeps no id, a rule's address is production's also under the status `[promotion]` moves it to, so the staging cleanup keeps a merged rule whose production run failed ([specs/deployment-state.md](specs/deployment-state.md#inflight-id-record)).
- Erratum ([opentidehq/opentide#4644](https://github.com/opentidehq/opentide/issues/4644)): the fold leaves the copy of a rule its pull request took back before the merge in the record, for the staging cleanup to delete, instead of writing it to the shard ([specs/deployment-state.md](specs/deployment-state.md#on-merge-fold)).
- Erratum ([opentidehq/opentide#4645](https://github.com/opentidehq/opentide/issues/4645)): a rule the default branch retires is not deployed by production, so the cleanup deletes a pull request's copy of it.
- Erratum ([opentidehq/opentide#4646](https://github.com/opentidehq/opentide/issues/4646)): a run that wrote a rule and then failed records what it wrote ([specs/platforms/splunk-1.0.md](specs/platforms/splunk-1.0.md#pull-request-staging)).
- Erratum ([opentidehq/opentide#4647](https://github.com/opentidehq/opentide/issues/4647)): a pull request's run reads a rule back by the id its inflight id record binds ([specs/deployment.md](specs/deployment.md#deploy-verification)).

## deployment-state 1.46, sysdig-falco 1.5, splunk-macros 1.4, platform-sysdig 1.33

- Erratum ([opentidehq/opentide#4632](https://github.com/opentidehq/opentide/issues/4632)): on a tenant that is production's, a run that cannot persist state keeps a Falco definition or search macro that left its file, with `deployment_state_shard_kept`; the production run deletes it after the merge ([specs/deployment-state.md](specs/deployment-state.md#name-keyed-state-in-pull-requests)).
- Erratum ([opentidehq/opentide#4633](https://github.com/opentidehq/opentide/issues/4633)): a Falco definition, a search macro and a Sysdig tuning carry no marker, so two tenants shown to reach one backend bind each other's: a pull request updates what production deployed, and production takes over what a merged pull request created ([specs/deployment-state.md](specs/deployment-state.md#tenants-of-one-backend)).

## deployment-state 1.45, deployment 1.23, platform-carbon-black-cloud 1.13

- Erratum ([opentidehq/opentide#4606](https://github.com/opentidehq/opentide/issues/4606)): two configured tenants of one backend, one for pull requests and one for production, share its rules, so every guard that keeps production's rule on a tenant that accepts `RELEASE` keeps it on the other tenant too ([specs/deployment-state.md](specs/deployment-state.md#tenants-of-one-backend)). Each platform gets a backend key, the `setup` values that tell two backends apart; values that do not tell count as the same backend. A pull request may still update production's rule.

## deployment-state 1.44

- Erratum (opentidehq/opentide#4614): when the fold cannot read the rule of a merged Sysdig binding, it keeps the binding in the record with all its changes, none newly marked `merged`, for the next push that can read the rule to decide ([specs/deployment-state.md](specs/deployment-state.md#on-merge-fold)). A rule file or a rules folder that does not read counts as such, and is reported as `sysdig_production_name_unread`.

## platform-harfanglab 1.38

- Erratum (opentidehq/opentide#4598): `retire-staging` sends a recorded YARA id as one percent-encoded path segment, and refuses only a blank value, `.` and `..` ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#pull-request-staging)). A 6.3.25 tenant builds the id from the name the file is created with, so 1.24's refusal of whitespace kept every staging copy of a rule whose name has a space.

## platform-sysdig 1.32

- Erratum ([opentidehq/opentide#4626](https://github.com/opentidehq/opentide/issues/4626)): a pending replacement whose new rule is a tuning joins no policy when the next deploy finishes it, also when the block is now a rule of its own ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#replacement)). The tuning's name is the tuned rule's, which started to run in the block's policies and stayed in them.

## linting 1.0 (draft)

- New draft spec ([RFC 0048](rfcs/0048-linting.md), [specs/linting.md](specs/linting.md)): lint levels with `advisory`, eight groups, `[codes]` and `[[overrides]]` in `lint.toml`, the `# opentide:allow` comment, and a documentation page per lint. The catalogue and the pages are data in `lints/`.

## platform-harfanglab 1.37

- [Doctor](specs/platforms/harfanglab-1.0.md#doctor): `tenant_setup` checks each source the tenant setup names, at `SigmaSource/{id}/` or `YaraSource/{id}/` ([opentidehq/opentide#4217](https://github.com/opentidehq/opentide/issues/4217)). A missing source, or one of the other kind, is the error `harfanglab_source_missing`; any other answer is the warning `harfanglab_source_unchecked`. Recorded on a HarfangLab 6.3.25 tenant.

## platform-harfanglab 1.36

- An override the rule does not set is sent `null`, which clears it on the tenant, never `""` ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#action-maturity-and-confidence), [opentidehq/opentide#4297](https://github.com/opentidehq/opentide/issues/4297)); drift compares both overrides like any other member.

## platform-sysdig 1.31, deployment-state 1.43

- Erratum (opentidehq/opentide#4603): a run that cannot persist state never deletes the rule that the shard's Sysdig binding still `replaces`, nor takes it out of its policies in a rename back or in a disable under another name, also when the inflight id record binds it ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#replacement)). With production's rename unfinished, a pull request that deployed the old name and then the new one deleted the old rule. The production run retires it.
- The same issue: when the fold overwrites a Sysdig shard binding that still `replaces` a rule, that rule is listed under `duplicates`, since nothing else names it ([specs/deployment-state.md](specs/deployment-state.md#on-merge-fold)); and while the shard's binding still `replaces` a rule, neither a run that cannot persist state (its `--prune` included) nor `staging_cleanup` deletes any Sysdig rule the record holds for it: any may be the one that runs. The cleanup reports each as left.

## platform-harfanglab 1.35, language-sigma 1.13

- The [Sigma catalogue](specs/platforms/harfanglab-1.0.md#sigma-catalogue) is what a HarfangLab 6.3.25 tenant's compiler accepts, recorded on 2026-12-23 by dry-run compiles of 898 candidate names (opentidehq/opentide#4197 to #4200): 93 (product, category) pairs, 11,127 field entries, and 16 [field families](specs/platforms/harfanglab-1.0.md#field-families) whose members are listed.
- Added: the 11 ETW Threat Intelligence categories (#4197); the categories HarfangLab's documentation does not list but its stock rules or its API's list of log sources name, marked *undocumented* (#4200); the fields of every category, the 7 that 1.12 added with none among them. `eventlog` takes [the eventlog family](specs/platforms/harfanglab-1.0.md#the-eventlog-family).
- The 5 families by prefix (`Process`, `ProcessParent`, `ProcessGrandparent`, `Session`, `Agent`) become `agent`, `session`, and a process family per product, on the categories the tenant gives them; eight Windows categories take no process family, and a name that only starts like a member is no longer a field (#4198).
- An unknown field or category stays a warning; [sigma-1.0](specs/languages/sigma-1.0.md) 1.13 updates its counts.

## platform-harfanglab 1.34, language-sigma 1.12

- What a HarfangLab 6.3.25 tenant was recorded refusing (opentidehq/opentide#4196, [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#modifiers)): `exists`, `cased`, `windash`, `wide`, `utf16`, and `expand`, which HarfangLab's documentation lists, are refused as unknown, so each is the error `sigma_modifier_unsupported`. The `harfanglab` dialect accepts 16 modifiers, not 22.
- `version` alone is the error `sigma_modifier_combination` ([specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md#diagnostics)), with the invalid fixture `sigma_modifier_combination.harfanglab.sigma`; `gte|version` is accepted, and the other misuses of `version` stay warnings.

## platform-harfanglab 1.33

- Tenant recordings on HarfangLab 6.3.25 ([opentidehq/opentide#4600](https://github.com/opentidehq/opentide/issues/4600)). `harfanglab_yara_os`: a `meta.os` value that joins systems with commas and no blanks names those systems (`os: 'Windows,Linux'` is `os: [Windows, Linux]`), as the tenant reads it and as 51 of its stock YARA files write it; 1.21 refused it ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#yara-harfanglabyara)). Each joined system is checked as a value of its own, and a blank beside a comma stays refused. The [YARA profile](specs/platforms/harfanglab-1.0.md#yara-profile) cites the tenant's refusal of `with`, and [drift read-back](specs/platforms/harfanglab-1.0.md#drift-read-back) confirms that the final newline of a YARA `content` is stripped too; neither changes a rule.

## platform-harfanglab 1.32

- [Services](specs/platforms/harfanglab-1.0.md#services) and [event data fields](specs/platforms/harfanglab-1.0.md#event-data-fields) from a HarfangLab 6.3.25 tenant ([opentidehq/opentide#4205](https://github.com/opentidehq/opentide/issues/4205)): the eight services of `product: windows` (`application`, `security`, `system`, `powershell`, `powershell-classic`, `defender`, `terminalservices-remoteconnectionmanager`, `terminalservices-localsessionmanager`); `windefend`, which the tenant refuses, is gone. A service outside the list is an error (`sigma_unknown_logsource`), and `auditd` and `sysmon`, which the tenant's API lists and the documentation does not, a warning. A service with no category has the `eventlog` family (86 recorded fields and `EventID`; the seven the tenant refuses leave the `eventlog` row), and another field is an error (`sigma_unknown_field`). `event_data.*` and `user_data.*` are fields under a service or `eventlog` only, and an error elsewhere.

## language-sigma 1.11

- The `harfanglab` dialect follows platform-harfanglab 1.32: errors for a service, and for a field under a service alone, that the tenant refuses, and for an `event_data.` or `user_data.` field outside a service and `eventlog` ([opentidehq/opentide#4205](https://github.com/opentidehq/opentide/issues/4205)).

## deployment 1.22, platform-splunk 1.11 and 2.3

- Erratum (opentidehq/opentide#4594): when a deploy verifies its own delete, another copy of the rule that the run left on purpose and reported is not `lingering` ([specs/deployment.md](specs/deployment.md#deploy-verification)). A pull request run that deleted a Splunk rule and kept another open change's saved search of it waited out the 30 s window and warned `deploy_unverified`.

## deployment-state 1.42

- Erratum to 1.41 (opentidehq/opentide#4590): the fold compares a merged Sysdig binding's name under the status `[promotion]` moves the rule to, and routes it under that status too ([specs/deployment-state.md](specs/deployment-state.md#on-merge-fold)): a rename merged at a staging status is production's. A binding production does not deploy stays in the record while a change that did not merge still holds it, so the cleanup does not delete that change's staging copy.

## deployment-state 1.41

- Erratum (opentidehq/opentide#4590): the fold puts a merged Sysdig binding in the place of the shard's only when the pushed workspace deploys the rule under the binding's name and kind ([specs/deployment-state.md](specs/deployment-state.md#on-merge-fold)). A change that took its rename back and merged for its other changes had moved production's id to the dropped rename's rule, and a later pull request run could then delete the rule production runs. The copy goes to `duplicates`, and `staging_cleanup` deletes it. New warning `sysdig_production_name_unread`, when the fold cannot tell.
## platform-harfanglab 1.31

- Erratum (opentidehq/opentide#4604): a YARA create's id is `status[0].id`, and an update's, or a rule's read back, the top-level `id` ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#yara-files)). A HarfangLab 6.3.25 create answers no top-level `id`, so a first deploy read none and failed the rule with the file on the tenant.
- [The write's answer](specs/platforms/harfanglab-1.0.md#the-writes-answer) records the forms a 6.3.25 tenant answered: a create's `status` list, an update's echoed rule, and a refusal as HTTP `400` with `{"content": "<compiler message>"}` or `{"<member>": [messages]}`, whose message is the rule's reason.

## platform-sysdig 1.30

- Erratum (opentidehq/opentide#4535): in a run that cannot persist state, a rule of the change renamed again while disabled leaves its policies also when a marked rule of the third name is adopted in its place ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#replacement)). It was left in them, running, until the change closed.

## vocabulary-format 1.3

- Two entries of a vocabulary no longer share an `id` (#309, [specs/vocabularies/format.md](specs/vocabularies/format.md#requirements)). `scripts/validate.py` refuses it as `duplicate_id`, except in a file with a `source`, which keeps its upstream's ids: ATT&CK's `M1013` is both an Enterprise and a Mobile mitigation.
- `detection.composition`: "Threshold" had the `id` of "Independent" and gets its own. Objects name these entries by `name`, so no object changes, and no contract does.

## deployment-state 1.40, sysdig-falco 1.4, splunk-macros 1.3

- Erratum (opentidehq/opentide#4569, #4584): a name-keyed entry (Falco definition or Splunk macro) whose key reached the default branch without its change merging is handed to production by `retire-staging` instead of forgotten: the record entry is kept with its closed changes, and production takes an entry whose changes are all closed when its own file defines the key for that tenant, updates it, and writes it into the state file. A deploy reads the records only for keys its file defines, so `*_name_taken` on an all-closed entry now describes only the planning view (`validate`, drift). Before, every production deploy failed `*_name_taken` on it until someone intervened ([specs/deployment-state.md](specs/deployment-state.md#name-keyed-state-in-pull-requests)).

## platform-sysdig 1.29, deployment-state 1.39

- Erratum (opentidehq/opentide#4575), two ways a pull-request run forgot a Sysdig rule it left on the staging tenant ([specs/deployment-state.md](specs/deployment-state.md#inflight-id-record)):
  - A rule renamed again: the rule the run stops binding goes to the record's `duplicates`, unless the run deleted it or found it gone. A later run of the same rule, production's included, takes it back: by its marker, or a tuning by the list, its name and its kind. A rename whose merge the forge did not confirm therefore no longer fails `sysdig_rule_name_taken` in production.
  - A run that deleted a rule the shard of a `PREVIEW`-only tenant still binds keeps `replaces` in the record while the shard binds it, so a renamed tuning is not created again. The same for a tuning found gone.
  - The fold never displaces a rule production took back, and `staging_cleanup` keeps one that production is about to take back in the list.
  - A rename again of a rule another open change also lists is not made, with the warning `sysdig_rule_shared`: that rule is the other change's staging copy too. Nor is one that would take the place of another open change's older record binding.
  - A rename of a rule that both the shard and the record bind: the new binding's list holds the renaming change alone, so that the merge of another change that listed the old rule does not move the new one into the shard.
  - A run that goes by the shard's rule takes its change off a record binding production has moved on from, so that the change's merge does not displace production's rule; and an entry production took back stays listed while such a binding is there, for the fold.
  - A rule that a binding the fold removes from the record was replacing is listed under `duplicates`, when nothing else names it.
  - On a tenant whose shard binds another rule, `staging_cleanup` leaves a closed change's own rule to production only when the default-branch tip deploys that rule's name and kind, and then moves it to `duplicates` (also where the shard binds nothing, whatever the tip's name); it deletes any other. It used to leave and forget both.
  - Written out where the text did not say it: a replacement looks its new name up first, in every run; a block that keeps the record binding's own name and kind is no rename back; a rule the shard's binding still `replaces` is never retired.

## language-s1ql 1.5

- Erratum: the grammar's `compare` takes a list of items, as the engine reads it, where it said one call. SentinelOne's reference allows one `timeshift` a query; a second is not reported, since no refusal is measured ([specs/languages/s1ql-1.0.md](specs/languages/s1ql-1.0.md#definition)).

## deployment 1.21, platform-splunk 1.10 and 2.2

- Erratum (opentidehq/opentide#4587): a pull or merge request run's Splunk rename cleanup no longer deletes production's earlier-name saved search on a tenant that accepts `RELEASE` (left, `deployment_state_shard_kept`; a name the change recorded earlier goes to the record's `duplicates` for `staging_cleanup`), nor another open change's copy on a `PREVIEW`-only tenant: there it deletes only the old name the record binding holds for this change alone, and leaves any other with the new warning `splunk_renamed_search_kept` ([specs/platforms/splunk-1.0.md](specs/platforms/splunk-1.0.md#pull-request-staging)).

## language-sigma 1.10

- A value's text is the one YAML loads, and the checks of a value read that text ([opentidehq/opentide#4529](https://github.com/opentidehq/opentide/issues/4529), [specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md#lexical-structure-and-the-yaml-subset)): `cidr: |-` with a network under it is valid, and `cidr: |`, which keeps the line break after it, is `sigma_invalid_cidr`. More differences from pySigma are listed. No code or rule changes.

## language-sigma 1.9, platform-harfanglab 1.30

- Two invalid fixtures for the exceptions 1.8 named: a search identifier with no value, and an IPv6 zone id in `cidr` ([specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md#the-pysigma-oracle)).
- [The assembled document](specs/platforms/harfanglab-1.0.md#the-assembled-document) says that a date in a selection's `value` is written as a quoted string. No behaviour changes.

## deployment 1.20

- Erratum (opentidehq/opentide#4582): a run that cannot persist state deletes nothing production may own on a tenant that accepts `RELEASE`: no `--prune` delete by any address (shard id, derived address, HarfangLab YARA file found by marker), and no `DELETION` of a derived address or of an unbound rule found by marker. Each is `skipped` with `deployment_state_shard_kept` and left to the production run; the change's own record binding by a vendor id is still deleted ([specs/deployment.md](specs/deployment.md#in-a-run-that-cannot-persist-state)).

## platform-carbon-black-cloud 1.12

- Erratum (opentidehq/opentide#4566): for the org-wide `RELEASE`-tenant guard, a configured tenant whose `url` or `org_key` cannot be resolved in the run (an unset environment variable or secret, as for the production tenant in a staging job) counts as of the same organization, so retire leaves rather than deletes ([specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md#tenants-of-one-organization)).

## language-sigma 1.8

- Values pySigma cannot load or compare are the error `sigma_attribute_type` ([opentidehq/opentide#4529](https://github.com/opentidehq/opentide/issues/4529), [specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md#diagnostics)): in a search, an unquoted date, a number past the largest float, `!!binary` data; anywhere in the document, a value that is a date the calendar does not have or a radix without digits, a tag YAML does not know or that does not fit. An IPv6 zone id in `cidr`, a null or a mixed list as a search identifier's value, a merge key in a search, and what the engine does not report yet are named [pySigma exceptions](specs/languages/sigma-1.0.md#the-pysigma-oracle).

## platform-sysdig 1.28, deployment-state 1.38

- Erratum (opentidehq/opentide#4534): in a run that cannot persist state, a block renamed back to the shard rule's name takes the shard's rule again and retires the change's own rule (the record binding with `replaces`), so it is no longer left in its policies with nothing naming it; a failed retire is `sysdig_deploy_partial` with the binding kept. When another open change also holds that binding, the rule is left, only this change leaves the list, and the new warning `sysdig_rule_shared` is reported ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#replacement)).

## exclusions 1.0

- New spec [specs/exclusions.md](specs/exclusions.md) from accepted [RFC 0025](rfcs/0025-exclusions-on-every-platform.md): one entry shape with five case-insensitive operators, in the rule's platform block or in `.opentide/configurations/exclusions.toml` (`exclusions.policy::1.0`), compiled per platform, with an end that deploy enforces and a nightly hygiene job that redeploys for it. What was applied is recorded in `.opentide/states/exclusions/<uuid>.json` (`exclusions.state::1.0`, [schema](schemas/exclusions.state.1.0.schema.json)). There is no exclusion object: the `specs/objects/exclusion-1.0.md` of [specifications#120](https://github.com/opentidehq/specifications/issues/120) is not added.
- **Breaking for Sentinel and Defender rules that set `exclusions`.** The form `query`, `reason`, `tenant`, `let` is no longer read: it is `exclusion_invalid`, and `opentide migrate --exclusions-owner <team> --exclusions-expire-in <n>d` rewrites it. An entry has a `name` and an `owner`, and an `expires` when it is scoped to tenants.
- Fixtures under [fixtures/exclusions/](fixtures/exclusions/), checked in CI by `scripts/exclusion_fixtures.py`: compiled goldens for the fourteen platforms, a case per code, records.

## platform-sentinel 1.8

- **Breaking.** `exclusions[]` takes the shared entry; the old form is `exclusion_invalid` ([exclusions 1.0](specs/exclusions.md), [specs/platforms/sentinel-1.0.md](specs/platforms/sentinel-1.0.md)).

## platform-microsoft-defender 1.12

- **Breaking.** `exclusions[]` takes the shared entry; the old form is `exclusion_invalid` ([exclusions 1.0](specs/exclusions.md), [specs/platforms/microsoft-defender-1.0.md](specs/platforms/microsoft-defender-1.0.md)).

## platform-defender-for-endpoint 1.5

- `exclusions[]` no longer refers to Sentinel. No behaviour ([exclusions 1.0](specs/exclusions.md), [specs/platforms/defender-for-endpoint-1.0.md](specs/platforms/defender-for-endpoint-1.0.md)).

## platform-splunk 1.9

- **Exclusions** section: inline, one `search NOT (…)` stage ([exclusions 1.0](specs/exclusions.md), [specs/platforms/splunk-1.0.md](specs/platforms/splunk-1.0.md)).

## platform-splunk 2.1

- **Exclusions** section in [splunk-2.0](specs/platforms/splunk-2.0.md#exclusions): inline, the same `search NOT (…)` stage as 1.0, and the one exception to "the block alone decides". `schema_id` unchanged ([exclusions 1.0](specs/exclusions.md), [RFC 0030](rfcs/0030-splunk-2.0-saved-searches.md)).

## rule 2.0

- `exclusions` is a field of the [platform block envelope](specs/objects/rule-2.0.md#platform-block), so `rule.detection.<platform>.exclusions` is accepted. Amended before any release registers it ([exclusions 1.0](specs/exclusions.md)).

## platform-sentinel-one 1.9

- **Exclusions** section: inline, a negated group in every query ([exclusions 1.0](specs/exclusions.md), [specs/platforms/sentinel-one-1.0.md](specs/platforms/sentinel-one-1.0.md)).

## platform-crowdstrike 1.7

- **Exclusions** section: inline, one negated group after the filter ([exclusions 1.0](specs/exclusions.md), [specs/platforms/crowdstrike-1.0.md](specs/platforms/crowdstrike-1.0.md)).

## platform-carbon-black-cloud 1.11

- **Exclusions** section: inline for numbers and booleans; string operators and `cidr` unsupported until verified ([exclusions 1.0](specs/exclusions.md), [specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md)).

## platform-harfanglab 1.29

- **Exclusions** section: inline in the Sigma document; a YARA file takes none ([exclusions 1.0](specs/exclusions.md), [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md)).

## platform-elastic 1.10

- **Exclusions** section: inline: one negated filter of the rule, or ES|QL; not Kibana exception items ([exclusions 1.0](specs/exclusions.md), [specs/platforms/elastic-1.0.md](specs/platforms/elastic-1.0.md)).

## platform-graylog 1.10

- **Exclusions** section: inline, a negated group with case-insensitive regular expressions ([exclusions 1.0](specs/exclusions.md), [specs/platforms/graylog-1.0.md](specs/platforms/graylog-1.0.md)).

## platform-exabeam 1.5

- **Exclusions** section: inline, a negated group in every sequence ([exclusions 1.0](specs/exclusions.md), [specs/platforms/exabeam-1.0.md](specs/platforms/exabeam-1.0.md)).

## platform-google-secops 1.10

- **Exclusions** section: inline, `not` lines at the end of `events` ([exclusions 1.0](specs/exclusions.md), [specs/platforms/google-secops-1.0.md](specs/platforms/google-secops-1.0.md)).

## platform-datadog 1.7

- **Exclusions** section: inline, a negated group in every query; string values with letters are refused ([exclusions 1.0](specs/exclusions.md), [specs/platforms/datadog-1.0.md](specs/platforms/datadog-1.0.md)).

## platform-sysdig 1.27

- **Exclusions** section: native: Falco exceptions of the rule, for numbers, booleans and networks; string operators unsupported until verified ([exclusions 1.0](specs/exclusions.md), [specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md)).

## platform-bitdefender 1.9

- **Exclusions** section: unsupported ([exclusions 1.0](specs/exclusions.md), [specs/platforms/bitdefender-1.0.md](specs/platforms/bitdefender-1.0.md)).

## platforms 1.33

- `exclusions` in the shared block, the **Exclusions** column in the matrix ([exclusions 1.0](specs/exclusions.md), [specs/platforms/index.md](specs/platforms/index.md)).

## configuration 1.9

- `exclusions.toml` joins the overridable files; the hygiene job's options ([exclusions 1.0](specs/exclusions.md), [specs/configuration.md](specs/configuration.md)).

## workspace 1.21

- The exclusions hygiene job; `.opentide/states/exclusions/` ([exclusions 1.0](specs/exclusions.md), [specs/workspace.md](specs/workspace.md)).

## modifiers 1.3

- A modifier cannot edit `exclusions` ([exclusions 1.0](specs/exclusions.md), [specs/modifiers.md](specs/modifiers.md)).

## deployment 1.19

- Exclusions: the run's date, selection by change, failure, output, the re-arm ([exclusions 1.0](specs/exclusions.md), [specs/deployment.md](specs/deployment.md)).

## deployment-state 1.37

- The applied-exclusions state, `exclusion_state_unreadable` ([exclusions 1.0](specs/exclusions.md), [specs/deployment-state.md](specs/deployment-state.md)).

## drift 1.22

- The expectation compiles exclusions on the run's date; the note `exclusion_expired` ([exclusions 1.0](specs/exclusions.md), [specs/drift.md](specs/drift.md)).

## validation 1.53

- The sixteen `exclusion_*` codes; `--strict` never fails on a date ([exclusions 1.0](specs/exclusions.md), [specs/validation.md](specs/validation.md)).

## sharing 1.5

- Exclusions scoped to tenants are removed from a shared rule; `exclusions.toml` is never exported ([exclusions 1.0](specs/exclusions.md), [specs/sharing.md](specs/sharing.md)).

## platform-carbon-black-cloud 1.10

- Erratum, pull-request staging (opentidehq/opentide#4566): tenants of one organization (equal console `url` and `org_key`) share retire's org-wide search, so the `RELEASE`-tenant guard is read across them: retire never deletes an IOC id the tip deploys on any `RELEASE` tenant of the organization, and leaves it before any read. This closes a retire that deleted production's report and the permanent two-holder failure. New error `carbon_black_tenant_watchlist_shared` (validation and deploy): a block resolving to one watchlist on two tenants of one organization. A watchlist of only dangling ids, and one unreadable report in the organization, are stated to fail every retire there until fixed ([specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md#tenants-of-one-organization)).

## objective 2.0

- **A draft again** ([specifications#312](https://github.com/opentidehq/specifications/issues/312)): more changes to the objective model are wanted in the same major revision. No release registers it, so no file is affected. The rename to `requirements`, the UUIDs, `reuse` and coverage stay, and `rule::2.0` relies only on those. `objective::1.1` is the newest revision to write.
- **Breaking, new revision:** `objective::2.0` ([specs/objects/objective-2.0.md](specs/objects/objective-2.0.md), decided with accepted [RFC 0040](rfcs/0040-query-contracts.md), [specifications#307](https://github.com/opentidehq/specifications/issues/307)). `objective.signals` is `objective.requirements`: an entry is something to build, and a signal is the alert it raises. `severity` and `entities` move under a requirement's `signal`, and `data.requirements` is `data.description`. UUIDs, `reuse`, `parent`, composition and coverage are unchanged, entries of every revision reuse each other, and `objective::1.x` stays normative. No opentide release registers it yet.
- Fixtures: valid, invalid and `migration/objective-2.0/`, checked by `scripts/test_objective_2_0.py`, which also migrates the workspaces of `cross-object/signal-reuse/`.

## rule 2.0

- **Breaking, before any release registers it:** `rule.signals` is `rule.requirements`, `rule_signal_duplicate` is `rule_requirement_duplicate`, and `signal_covered_by_objective` is `requirement_covered_by_objective` ([specs/objects/rule-2.0.md](specs/objects/rule-2.0.md#what-the-rule-implements)). `cross-object/rule-2.0-signals/` is `cross-object/rule-2.0-requirements/`.

## validation 1.52

- The [requirement binding codes](specs/validation.md#requirement-bindings-objective20) of `objective::2.0`.

## metaschema-keywords 1.7

- The `requirement` model vocabulary that `reuse` binds on `objective::2.0`.

## contracts 1.0

- New: the contract language, in which a rule states what its queries must detect ([RFC 0040](rfcs/0040-query-contracts.md), accepted, [specs/contracts.md](specs/contracts.md), [specifications#302](https://github.com/opentidehq/specifications/issues/302)): the shape of `rule.contract`, values and formulas in Verus's syntax, the standard library, what an obligation means, assertions and labels inside a query, context, summaries and assumptions, verdicts, and proof hints. Fixtures in `fixtures/contracts/`, read by `scripts/contract_syntax.py`. No released schema accepts `rule.contract`: it comes with `rule::2.1`, after the semantics and the checker ([specifications#303](https://github.com/opentidehq/specifications/issues/303), [#304](https://github.com/opentidehq/specifications/issues/304), [#305](https://github.com/opentidehq/specifications/issues/305)).

## platform-splunk 2.0

- A second revision of the Splunk block, `platform::splunk::2.0`, beside 1.0 ([specs/platforms/splunk-2.0.md](specs/platforms/splunk-2.0.md), [RFC 0030](rfcs/0030-splunk-2.0-saved-searches.md), accepted, [specifications#151](https://github.com/opentidehq/specifications/issues/151)). 1.0 stays normative, and a block without `schema` is still 1.0: no existing block, tenant or modifier changes meaning.
- Each field sets one saved-search setting as written, an owned setting the block leaves out is sent at Splunk's default, and no tenant setting changes a value. The rule's UUID, in `action.opentide.param.rule_id`, finds its saved search.
- A catalog of Splunk's alert actions, extended per workspace with `[actions.<name>]` in `splunk.toml`, and `splunk_*` codes for what Splunk accepts silently.
- Enterprise Security's event-based detections. The finding-based type is reserved and refused, because no source confirms its settings.
- Fixtures `fixtures/platforms/splunk-2.0*`, with request goldens that `scripts/splunk_saved_search.py` derives and `scripts/test_platform_splunk.py` checks.

## platform-splunk 1.8

- Errata, the text now says what opentide does ([specs/platforms/splunk-1.0.md](specs/platforms/splunk-1.0.md)): the flat `splunk::2.x` keys and the bare identifiers are refused; `correlation_search` unset follows `enterprise_security`; `alert.managedBy` is sent empty; the block's `name` is not read. `fixtures/platforms/splunk-legacy.yaml` is now `fixtures/invalid/rule-splunk-legacy.yaml`.

## versioning 1.4

- [Platform block revisions](specs/versioning.md#platform-block-revisions): two live revisions of one platform block, chosen by the block's `schema`.

## modifiers 1.2

- `conditions.schema`: the block revision a modifier holds for, the platform's default when absent ([specs/modifiers.md](specs/modifiers.md#guard-conditions)).

## configuration 1.8

- `[actions.<name>]` and the tenant's `setup.version` in `platforms/splunk.toml` ([specs/configuration.md](specs/configuration.md#splunk)).

## validation 1.51

- The Splunk 2.0 codes and advisories; an advisory may be `info` ([specs/validation.md](specs/validation.md#splunk-20-blocks)).

## platforms 1.32

- Splunk's rows name both revisions ([specs/platforms/index.md](specs/platforms/index.md)).

## deployment 1.18

- Retiring a deleted rule with a 2.0 Splunk block ([specs/deployment.md](specs/deployment.md#retiring-deleted-rules)).

## drift 1.21

- The read-back of a 2.0 Splunk block ([specs/drift.md](specs/drift.md)).

## backtest 1.14

- The fields of a 2.0 Splunk block ([specs/backtest.md](specs/backtest.md)).

## rule 1.0, rule 1.1

- `configurations.splunk` takes `platform::splunk::2.0` ([specs/objects/rule-1.1.md](specs/objects/rule-1.1.md)).

## rule 2.0

- **Breaking, new revision:** `rule::2.0` ([specs/objects/rule-2.0.md](specs/objects/rule-2.0.md), [RFC 0012](rfcs/0012-rule-document-shape.md) accepted, [#24](https://github.com/opentidehq/specifications/issues/24)). A rule's content is in one `rule` block: `description`, `signals` (several objectives and signals), `mitre_attack`, `fidelity`, `analysis`, and `detection.<platform>` for the platform blocks, each with its own `status` and `alert_severity`. `configurations` and `platforms` are refused (`rule_legacy_key`). Platform block schemas are unchanged. No opentide release registers it yet.
- `rule::1.0` and `rule::1.1` are unchanged, stay normative and are not deprecated.
- Pins: `["rule::2.0"]` in `schemas/pins/rule.toml`. opentide's `cargo xtask vocab sync --check` fails until its bundled pins are synced.
- Fixtures: valid, invalid, `cross-object/rule-2.0-signals/`, `migration/rule-2.0/` and `rendering/`, checked by `scripts/test_rfc_0012.py`.

## versioning 1.3

- A revision is fixed by the first release that registers it, and may be amended in place before; version-neutral readers; findings, edits and promotion use the paths of the file's own revision; superseded is not deprecated ([specs/versioning.md](specs/versioning.md), [RFC 0012](rfcs/0012-rule-document-shape.md)).

## platforms 1.31

- [Where a rule revision puts each field](specs/platforms/index.md#where-a-rule-revision-puts-each-field): the 1.x paths the specs name, and what each is on `rule::2.0`. Schema ids unchanged.

## validation 1.50

- The [`rule::2.0` codes](specs/validation.md#rule-document-shape-rule20) and their fixtures.

## metadata 1.4, metaschema-keywords 1.6, modifiers 1.1, sharing 1.4

- `rule::2.0` documents: the `uuid` rule and `metadata.reviewed` ([specs/metadata.md](specs/metadata.md)); a `*` segment in pin paths ([specs/metaschema-keywords.md](specs/metaschema-keywords.md)); `alert_severity` is protected from modifiers ([specs/modifiers.md](specs/modifiers.md)); `rule_statuses` reads the enabled blocks only ([specs/sharing.md](specs/sharing.md)), and the MISP connector takes one relation per entry of `rule.signals` ([specs/sharing/misp-1.0.md](specs/sharing/misp-1.0.md)).

## release 1.0 (draft)

- New draft spec [release](specs/release.md) ([RFC 0039](rfcs/0039-environments-and-reconciled-releases.md), draft): ordered `[[environments]]` (`on = "pull_request"` or `"default_branch"`) replace `[[statuses]]`, strategies and `[promotion]`; each tenant belongs to one `environment`; a `rule::1.2` block carries `release` (the last environment it reaches, default the last) and `active` in place of `status`; `opentide deploy --environment <name>` reconciles the environment's desired state with per-tenant deployment records (`deployment.state::2.0`, a digest of what was sent, for every platform), so deletion is absence and `--strategy`, `--all`, `--prune`, the deprecated flags and promotion go. `[legacy_statuses]` keeps `rule::1.0`/`1.1` readable; `opentide migrate release` converts a workspace. Breaking on acceptance; nothing normative changes now.

## deployment 1.17

- Summary and Relationships point to the draft [release](specs/release.md) spec of [RFC 0039](rfcs/0039-environments-and-reconciled-releases.md). No change to the requirements.

## validation 1.49

- A `system: sentinel_one` hunt is checked offline, under the `search` profile of [s1ql-1.4](specs/languages/s1ql-1.0.md) ([opentidehq/opentide#4106](https://github.com/opentidehq/opentide/issues/4106)), and its 12 pipeline codes join [language diagnostics](specs/validation.md#language-diagnostics). All are errors: a hunt that passed because nothing checked it can now fail the `queries` check. No constraint code is added.

## s1ql 1.4

- The `search` profile, [specs/languages/s1ql-1.0.md](specs/languages/s1ql-1.0.md) ([opentidehq/opentide#4106](https://github.com/opentidehq/opentide/issues/4106), the follow-up of [RFC 0035](rfcs/0035-sentinelone-s1ql-language.md#follow-up)): a SentinelOne hunt is the filter of a rule, which may be empty, and `| command` stages (PowerQuery). The spec adds the grammar of the pipeline, a catalogue of the commands, a kind for each function (scalar, aggregate, window, array), and where each existing code applies in a hunt.
- 12 codes, errors under `search` only (39 stable `s1ql_*` diagnostics): `s1ql_unknown_command`, `s1ql_sort_direction`, `s1ql_columns_star`, `s1ql_command_position`, `s1ql_duplicate_let`, `s1ql_ambiguous_hyphen`, `s1ql_named_subquery`, `s1ql_first_last_without_sort`, `s1ql_nolimit_subquery`, `s1ql_dot_quote`, `s1ql_presence_in_expression` and `s1ql_subquery_position`. Each is a form SentinelOne's linter or a live case shows refused; a form its references are silent about is accepted.
- The oracle compares the pipeline rules of `pq_lint.py`, and reads SentinelOne's 130 live cases: 26 of the 37 a tenant refused are errors, and 11, which depend on a stage's columns or a tenant's tables, or have no linter rule, are listed exceptions.
- Replaced: "a hunt is not S1QL and MUST NOT be checked with this language". The `rule` profile does not change. Additive, so the file keeps its name and the schema id stays null. The link to the live cases is corrected.

## platform-sentinel-one 1.8

- [Query validation](specs/platforms/sentinel-one-1.0.md#query-validation): a `system: sentinel_one` hunt is checked offline under the `search` profile, never under `rule`. The block does not change.

## platforms 1.30

- The SentinelOne note of the capability matrix says a hunt is checked offline ([specs/platforms/index.md](specs/platforms/index.md)).

## rule 1.0 and rule 1.1

- History row, `schema_id` unchanged: a `searches[]` entry with `system: sentinel_one` is checked offline, as [S1QL](specs/languages/s1ql-1.0.md) under the `search` profile.

## validation 1.48

- The S1QL OCSF value hint `s1ql_ocsf_value` joins [language diagnostics](specs/validation.md#language-diagnostics) ([s1ql-1.3](specs/languages/s1ql-1.0.md), [opentidehq/opentide#4191](https://github.com/opentidehq/opentide/issues/4191)). It is a hint: it never fails a run. No constraint code is added.

## s1ql 1.3

- An OCSF value hint, [specs/languages/s1ql-1.0.md](specs/languages/s1ql-1.0.md) ([opentidehq/opentide#4191](https://github.com/opentidehq/opentide/issues/4191), part of [opentidehq/opentide#4128](https://github.com/opentidehq/opentide/issues/4128)): `s1ql_ocsf_value` (27 stable `s1ql_*` diagnostics), a hint for a literal compared by `=`, `==`, `!=`, `in` or `in:anycase` with an OCSF id attribute (`severity_id`, `class_uid`, `actor.user.type_id`) that no event class's enum holds. A quoted number is the number; the caption of one number has that number suggested (`severity_id = 'High'` suggests `4`). The uids of an extension the OCSF catalogue does not hold (SentinelOne's alerts, `class_uid = 99602001`) and the name attributes (`class_name`, `severity`) are not checked. The OCSF catalogue holds the enums. Additive, so the file keeps its name and the schema id stays null.

## deployment-state 1.36

- Erratum: a recorded rule that the vendor answers not found counts as gone only when the tenant's listing does not hold its id. A listing that still holds it fails the rule (`<platform>_rule_lookup_failed`) and keeps the binding, on every platform that adopts, instead of creating or adopting a second rule beside it ([opentide#4507](https://github.com/opentidehq/opentide/issues/4507), [specs/deployment-state.md](specs/deployment-state.md#adoption)).

## mir 1.0

- New: the detection MIR, one small language that every detection query lowers to ([RFC 0045](rfcs/0045-detection-mir.md), [specs/mir.md](specs/mir.md)): values and traces, three-valued predicates, 22 plan nodes, the alert level, open values and boxes for what is not known, and provenance, lineage and position as three readings every consumer shares. Schema [`mir.1.0.schema.json`](schemas/mir.1.0.schema.json), fixtures in `fixtures/mir/`, and a reference evaluator, `scripts/mir_reference.py`. No rule file changes.

## platform-harfanglab 1.28

- Erratum, retiring a closed pull request (opentidehq/opentide#4445): the YARA release guard applies at a uuid address, so a marked `YaraFile/<uuid>/` that the tip deploys as YARA on a `RELEASE` tenant is left as production's, never deleted; a uuid-valued entry whose listing holds two or more marked files is `staging_retire_failed` with the entry kept ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md)).

## platform-graylog 1.9

- A token that may not read every event definition: before the lookup's listing, deploy reads an id no definition has, and only Graylog's own `404` lets it go on (`graylog_rule_lookup_failed` otherwise); `opentide doctor --live` makes the same read in place of the listing. `eventdefinitions:read` must be held on every definition ([specs/platforms/graylog-1.0.md](specs/platforms/graylog-1.0.md)).

## platform-google-secops 1.9

- A recorded rule gone: only Google's own not-found (a `404` with `NOT_FOUND` in the error envelope) to `get`, `get deployment`, `update text`, `update scope` or `update deployment` means the rule is gone; any other `404` (a proxy's page) fails the rule and keeps the binding, never a second create. Under `DISABLEMENT` a rule found gone is looked up by its marker even when its text did not compile ([opentide#4345](https://github.com/opentidehq/opentide/issues/4345), [specs/platforms/google-secops-1.0.md](specs/platforms/google-secops-1.0.md)).

## platform-sentinel-one 1.7

- Pull-request staging: a rule sits in the narrowest scope it holds an id of (`groupId`, else `siteId`, else `accountId`), so a rule in a group is never adopted, nor deleted by `retire-staging`, for a site- or account-scoped tenant ([opentide#4375](https://github.com/opentidehq/opentide/issues/4375), [specs/platforms/sentinel-one-1.0.md](specs/platforms/sentinel-one-1.0.md)).

## platform-bitdefender 1.8

- Pull-request staging: an adopted rule of another kind than the block is refused by the listed `subtype` before anything is written, and a failed request to an adopted rule keeps the adopted id and `bitdefender_rule_adopted` ([opentide#4323](https://github.com/opentidehq/opentide/issues/4323), [specs/platforms/bitdefender-1.0.md](specs/platforms/bitdefender-1.0.md)).

## platform-sysdig 1.26, deployment-state 1.35

- Erratum (opentidehq/opentide#4341): in a run that cannot persist state, a `DISABLEMENT` whose shard binding row 3c keeps and whose rule was renamed is not replaced by a create: after the name check the run sends no write, records nothing, leaves the shard's rule in its policies, and warns `deployment_state_shard_kept`. A marked rule of the new name, or the record's own rule, is adopted or updated and disabled; a rule of this change renamed again while disabled leaves its policies under its held name ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md#replacement), [specs/deployment-state.md](specs/deployment-state.md#deploy-decisions)).

## platform-harfanglab 1.27

- Erratum, retiring a closed pull request (opentidehq/opentide#4423): a uuid-valued entry whose listing finds a marked file, on a `RELEASE` tenant where the tip deploys the rule as YARA, is left as production's copy and removed from the record with nothing deleted; any other marked file still fails `staging_retire_failed` ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md)).

## deployment-state 1.34

- Erratum (opentidehq/opentide#4383, #4474): `--json` `data.inflight_fold_failed` lists an inflight id record as `{object_uuid, code, message}` and a name-keyed record (Sysdig Falco or Splunk macros `<tenant>.json`) as `{record, code, message}`, `record` its workspace-relative path with `/` separators ([specs/deployment-state.md](specs/deployment-state.md#a-record-that-cannot-be-folded)).

## deployment-state 1.33, platform-sysdig-falco 1.3, platform-splunk-macros 1.2

- Erratum (opentidehq/opentide#4383), worded the same in all three: production treats an entry a name-keyed record names as the workspace's for a change not known to be closed (open, merged, or one the forge was not asked about); an entry whose listed changes the forge reports all closed is `retire-staging`'s, and production fails `*_name_taken` on it. The Sysdig Falco and Splunk macro binding checks are unchanged.

## platform-microsoft-defender 1.11

- Erratum (opentidehq/opentide#4435, #4436): a `404` is the rule missing only when its body is JSON whose `error.message` contains the rule id and not `/<id>`, case-insensitively; a route `404` echoing the path, or an HTML or non-JSON body, never is. The `DISABLEMENT` read and `PATCH` use the same test, and any other `404` there fails with the new `microsoft_defender_route_not_found` ([specs/platforms/microsoft-defender-1.0.md](specs/platforms/microsoft-defender-1.0.md)).

## language-sigma 1.7

- [`sigma_modifier_combination`](specs/languages/sigma-1.0.md) names every modifier that takes a string, with a number, a boolean, or a null: `cidr: 10`, `contains: null` ([opentidehq/opentide#4529](https://github.com/opentidehq/opentide/issues/4529)). The value modifiers table already said so. No code is added.

## vocabulary-format 1.2, vocabulary-catalog 1.1, metaschema-keywords 1.5, versioning 1.2 (RFC 0009)

Additive: no key, contract or pin changes. [RFC 0009](rfcs/0009-machine-readable-vocabulary-contract.md) is accepted ([#39](https://github.com/opentidehq/specifications/issues/39)).

- **Scoping is declared.** `actors`, `chaining_relations`, `signal.entities` and `surface` set a top-level `scoped = true`: their authored values are `<stage>::<key>`. A consumer reads that key and no longer infers it from `[[stages]]` ([specs/vocabularies/format.md](specs/vocabularies/format.md#scoped-vocabularies), [specs/metaschema-keywords.md](specs/metaschema-keywords.md#where-scoping-comes-from)).
- **`vocabularies/index.json`**, generated by `scripts/vocabulary_index.py`: each vocabulary's scoping, stages, contracts and counts, and under `bindings` each pinned field's contract and scoping for every object schema revision. A change to a vocabulary or a pin regenerates it.
- **Deprecation in place.** A vocabulary may carry a `deprecated` table (`since`, `sunset`, `reason`, `replacement`). It is not deleted before its sunset, at least 180 days later, or while a schema revision pins it.
- `scripts/validate.py` also fails when the catalogue disagrees with `vocabularies/`, when the index is stale, when a scoped vocabulary has a key without a declared stage, and when a vocabulary that is not deprecated has no keys.

## deployment-state 1.32

- `.opentide/inflight/` stays its own root and does not move under `.opentide/states/` ([specifications#31](https://github.com/opentidehq/specifications/issues/31)): pull and merge request jobs commit the first and never the second ([specs/deployment-state.md](specs/deployment-state.md#git-policy)). No path changes.

## workspace 1.20

- `.opentide/inflight/` is described with both its uses, the preview shards and the inflight id records ([specs/workspace.md](specs/workspace.md)).

## language-sigma 1.6

- [RFC 0036](rfcs/0036-sigma-language.md) is accepted, and [specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md) is normative. The [pySigma exceptions](specs/languages/sigma-1.0.md#the-pysigma-oracle) name every difference found beside pySigma 2.5.0, and an error now has four stated meanings. Spelled out as errors, since pySigma refuses them: a `cidr` network with host bits set (`10.0.0.1/8`), `.inf` and `.nan` as a field value, a `logsource` with no `category`, `product`, or `service`, a `related` entry without `id` or `type`, and a filter `condition` that is a list. No code is added.

## platform-harfanglab 1.26

- The three YARA questions of [specifications#68](https://github.com/opentidehq/specifications/issues/68) have [one table](specs/platforms/harfanglab-1.0.md#yara-profile), beside the Sigma ones: HarfangLab's agents run YARA 4.5, 4.3, or 4.2 ([opentidehq/opentide#4214](https://github.com/opentidehq/opentide/issues/4214)); eight confirmed modules ([opentidehq/opentide#4221](https://github.com/opentidehq/opentide/issues/4221)); `strings` is left out, never empty. `harfanglab_yara_context` takes `process`, `thread`, and `file.pdf` ([opentidehq/opentide#4211](https://github.com/opentidehq/opentide/issues/4211)). Schema id unchanged.

## language-yara 1.7

- [specs/languages/yara-1.0.md](specs/languages/yara-1.0.md#engine-versions): under the `harfanglab` profile, the new warning `yara_engine_version` for what YARA added after 4.2; `dotnet`, `string`, and `macho` confirmed; `pe.is_signed` and nine members of `pe.signatures[i]` are `yara_unknown_module_member` ([opentidehq/opentide#4213](https://github.com/opentidehq/opentide/issues/4213)); `filepath` is defined ([opentidehq/opentide#4212](https://github.com/opentidehq/opentide/issues/4212)). opentide's `development` already does all of it.

## validation 1.47

- `yara_engine_version` joins the YARA warnings of [language diagnostics](specs/validation.md#language-diagnostics), and the `harfanglab_yara_context` advisory lists `process`, `thread`, and `file.pdf`.

## platform-crowdstrike 1.6

- `query` is CQL, checked offline (22 `cql_*` codes, a correlation rule profile and a search profile). A Next-Gen SIEM query job is the reference; `--live` stays `supported: false`. The API gives a rule no repository or view, and `search-all` is the position taken, unverified. Custom IOA rules are outside `rule::1.0` and `rule::1.1` ([specs/platforms/crowdstrike-1.0.md](specs/platforms/crowdstrike-1.0.md), [specifications#69](https://github.com/opentidehq/specifications/issues/69)).
- `response.procedure.searches[]` names the hunt languages of `crowdstrike` (CQL) and `carbon_black_cloud` (Lucene, a process search) in `rule::1.0` and `rule::1.1`, and the search fixtures hold a hunt of each. Clarification, no field change ([specs/objects/rule-1.1.md](specs/objects/rule-1.1.md)).

## platform-carbon-black-cloud 1.9

- The rule query and a hunt are one language, Lucene as a process search, in the engine's Carbon Black dialect, with its codes and checks ([specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md), [specifications#70](https://github.com/opentidehq/specifications/issues/70)).

## platforms 1.29

- CrowdStrike's detection language is CQL, checked offline; `--live` is unchanged ([specs/platforms/index.md](specs/platforms/index.md)).

## validation 1.46

- CrowdStrike CQL and Carbon Black Cloud Lucene are named among the languages checked offline, for rules and hunts ([specs/validation.md](specs/validation.md#query-validation)).

## visibility 1.3

- No Carbon Black dataset and no column types: the vendor defines the whole process search schema. `columns` on it already failed; a fixture now holds it ([specs/visibility.md](specs/visibility.md#column-types)).

## Governance: tags

- **`main` is tagged `spec-YYYY.MM.DD.N`** (#46): CI tags each push that passes the checks and changes `specs/`, `vocabularies/`, `schemas/`, `fixtures/` or `conformance.md`. A tag names a state an implementation can pin, not a version, and never moves ([GOVERNANCE.md](GOVERNANCE.md#tags)).

## platform-harfanglab 1.25

- Erratum, retiring a closed pull request (opentidehq/opentide#4423): a uuid-valued entry answered not found under both kinds is deleted only when the complete YARA listing holds no file with the rule's marker (none needed on a tenant with no YARA source); an unreadable listing is `staging_retire_failed`. The release guard protects a copy only when the tip's `harfanglab` block has the copy's kind ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md)).

## deployment-state 1.31

- Erratum: Graylog's listing is read until the distinct definitions reach the largest `pagination.total`, not the top-level `total` ([specs/deployment-state.md](specs/deployment-state.md)).

## platform-graylog 1.8

- Erratum, the lookup's listing: definitions are read from `elements` and counted by `pagination.total`, never the top-level `total`, which Graylog 6.3.5 answers as `0`; the listing is whole when the distinct definitions read reach the largest total a page gave; an answer without `count` no longer fails the lookup ([specs/platforms/graylog-1.0.md](specs/platforms/graylog-1.0.md)).

## workspace 1.19

- Erratum, CI metadata sources ([specs/workspace.md](specs/workspace.md)): `change.platform` is the forge that hosts the repository. An Azure Pipelines run that builds a GitHub repository names GitHub's pull request (`platform` `github`, `SYSTEM_PULLREQUEST_PULLREQUESTNUMBER`, its `github.com` URL), never GitHub's internal id; the variables of the Azure Repos URL are listed (opentidehq/opentide#4355).

## platform-sysdig 1.25

- Erratum, Retire one rule step 1 (opentidehq/opentide#4420): "already gone" applies only where no read answered the rule (the pending `replaces` rule); after a `2xx` read of the id, a lookup that lacks it is `sysdig_rule_lookup_failed` (`staging_retire_failed` in retire-staging), nothing written, binding or entry kept ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md)).

## platform-sysdig 1.24

- Erratum, Retire one rule step 1: a lookup whose valid list does not hold the id being retired finds the rule already gone (retired, nothing written, no policy left); the lookup needs each rule's `id` and reads `name` and `details.append` where present, never `tags`. Replacement steps 4 and 5 cite the renumbered steps ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md)).

## platform-microsoft-defender 1.10

- Erratum, retiring a closed pull request: a `404` to the `DELETE` counts as deleted only when its body contains the recorded id; any other `404` is `staging_retire_failed` with the binding kept. Deploy-side: the `DELETION` row reads a `404` as already gone only when its body contains the rule id; any other `404` fails the rule ([specs/platforms/microsoft-defender-1.0.md](specs/platforms/microsoft-defender-1.0.md)).

## platform-carbon-black-cloud 1.8

- Erratum, retiring a closed pull request: the recorded IOC is looked for across every watchlist the listing returns, not only `setup.watchlist`; feed-subscribed watchlists are skipped, a listed report holds nothing only on Carbon Black Cloud's own not-found for it (a JSON `404` naming the report id), any other `404` is a failed read, every listed report answering `404` fails anyway, and the IOC is gone only when every listed report was read ([specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md)).

## platform-elastic 1.9

- Erratum, retiring a closed pull request ([specs/platforms/elastic-1.0.md](specs/platforms/elastic-1.0.md)): a `200` read must be that rule (`rule_id` equal to the recorded id, `tags` an array); any other answer, or one that does not read, is `staging_retire_failed` with the binding kept.

## platform-carbon-black-cloud 1.7

- Erratum, retiring a closed pull request ([specs/platforms/carbon-black-cloud-1.0.md](specs/platforms/carbon-black-cloud-1.0.md)): a watchlist listing and each report must read as their shapes (a report's `id` the one requested, `iocs_v2` an array of objects with an `id`), and two or more reports holding the recorded IOC fail too; any other answer, or one that does not read, is `staging_retire_failed` with the binding kept.

## platform-splunk 1.7

- Erratum, retiring a closed pull request ([specs/platforms/splunk-1.0.md](specs/platforms/splunk-1.0.md)): a `200` read must be that saved search (one `entry` item named the recorded name, with a `content` object); any other answer, or one that does not read, is `staging_retire_failed` with the binding kept.

## platform-sentinel 1.7

- Erratum, retiring a closed pull request ([specs/platforms/sentinel-1.0.md](specs/platforms/sentinel-1.0.md)): a `2xx` read must be that rule (a JSON object with a string `kind`, and a `name` equal to the recorded id when answered); any other answer, or one that does not read, is `staging_retire_failed` with the binding kept.

## platform-harfanglab 1.24

- Erratum, retiring a closed pull request for YARA files: exact recorded id, never trimmed; a `200` that is not that file is `staging_retire_failed`, entry kept; the marker is required (a signature without one is left; `displaced` skips it); the release guard keeps a YARA file the tip deploys to the tenant, and a YARA `duplicates` entry while no shard binds the rule there; a stored YARA id folds into the shard, never `duplicates` ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md)).

## platform-sysdig 1.23

- Erratum, Retire one rule and the inflight-record retire: another non-tuning rule of the name with a different id, custom or Sysdig's own, fails the retire before any policy is left (`sysdig_rule_name_taken`; `staging_retire_failed` in retire-staging), entry kept, nothing written. Retire-staging's rule read must carry a non-empty `name`, a `details` object and a `tags` array, and a read `404` counts as deleted only when the rule-name lookup answers a list without the id; a lookup that lists it or fails is `staging_retire_failed` ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md)).

## platform-exabeam 1.4

- Erratum, retiring a closed pull request: a rule read answered `404`, and a `DELETE` answered `404`, count as deleted only when the unfiltered rule list is a `2xx` list of rules with ids that lacks the bound id; otherwise `staging_retire_failed`, binding kept ([specs/platforms/exabeam-1.0.md](specs/platforms/exabeam-1.0.md)).

## platform-sysdig 1.22

- Clarification: a tuning bound only by an inflight id record names its tuning only in a run that reads that record (the staging run of a change it lists); a run that does not read records treats it as a name holder (`sysdig_rule_name_taken`, no second tuning, no double append); a shard binding counts in every run ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md)).

## deployment-state 1.30

- Erratum, `opentide deploy retire-staging`: `change_open` (error, exit 1, nothing read or sent) when the `--change-states` file answers `open` for a change named with `--closed-unmerged`; a `merged` answer for such a change is `change_merged` ([specs/deployment-state.md](specs/deployment-state.md#closed-without-merging)).

## drift 1.20

- [The expectation](specs/drift.md#the-expectation): a rule to disable or delete with no binding is skipped, except where the platform's spec defines a lookup without a binding. A HarfangLab YARA file is looked up by its marker ([harfanglab-1.0](specs/platforms/harfanglab-1.0.md#drift-read-back)): no candidate is `in_sync`, and a tenant with no YARA source is still skipped. With no binding, the remote id is the lookup's candidate when found, `null` otherwise.

## platform-harfanglab 1.23

- [A rule of the other kind left on the tenant](specs/platforms/harfanglab-1.0.md#a-rule-of-the-other-kind-left-on-the-tenant) ([opentidehq/opentide#4369](https://github.com/opentidehq/opentide/issues/4369)): after a Sigma write, deploy looks in the run's complete YARA listing for files with the rule's marker; one in the tenant's YARA source is the warning `harfanglab_rule_leftover`, one in another source an information note. With no complete listing in the run there is no check, and the check never makes a listing. Fixture `fixtures/platforms/harfanglab/leftover-yara.json`.

## platform-harfanglab 1.22

- [Tenant setup](specs/platforms/harfanglab-1.0.md#tenant-setup): validation reports, as the error `missing_field`, a tenant that sets no source key ([opentidehq/opentide#4258](https://github.com/opentidehq/opentide/pull/4258)), and a tenant with no source of a kind (neither the kind's key nor `source_id`) that a rule of the workspace deploys, `DELETION` and `INERT` aside, once per tenant and kind, naming the key and the rules ([opentidehq/opentide#4371](https://github.com/opentidehq/opentide/issues/4371)). A pull request's checks now fail what the deploy's compile (`compile_missing_field`) would. Schema id unchanged.

## validation 1.45

- [Platform setup](specs/validation.md#platform-setup): setup errors a platform spec requires, reported by the `configuration` check, which may read every rule of the workspace and set `VALIDATION_ERROR_RAISED`; the first is HarfangLab's `missing_field` for a tenant's sources ([harfanglab-1.0](specs/platforms/harfanglab-1.0.md#tenant-setup) 1.22). No new code.

## platform-harfanglab 1.21

- `harfanglab_yara_os` covers every `meta.os` value of a decomposed YARA block ([opentidehq/opentide#4372](https://github.com/opentidehq/opentide/issues/4372)), [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#constraints): a value that is not `Windows`, `MacOS`, or `Linux` (case-sensitive), alone or in a list, is refused. A comma-joined string such as `'Windows,Linux'` is refused with a message that says to write a list. Before, such values deployed as written and left `file` in `context` unrewritten. Schema id unchanged.

## validation 1.44

- `fixtures/invalid/rule-harfanglab-yara-os-unknown.yaml` (`harfanglab_yara_os`, `os: Windows,Linux`), and the fixture checker refuses a `meta.os` value outside the three systems ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#constraints) 1.21). No code is added.

## platform-harfanglab 1.20

- A rule of the other kind left on the tenant ([opentidehq/opentide#4224](https://github.com/opentidehq/opentide/issues/4224)), [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#a-rule-of-the-other-kind-left-on-the-tenant): a change of kind leaves the old rule live, so after a YARA write deploy reads `SigmaRule/{uuid}/` once. The tenant's own Sigma rule is the warning `harfanglab_rule_leftover`, a rule of another source an information note, any other answer nothing. The read never fails the rule, deletes, or changes state; a dry run does not read. Drift adds the finding note `harfanglab_rule_leftover` ([specs/drift.md](specs/drift.md)). A YARA file left by a Sigma rule is not specified yet.
- The advisory `harfanglab_rule_name_duplicate` ([specs/validation.md](specs/validation.md#platform-advisories)): two rules whose HarfangLab blocks are of the same kind share a `name`, compared exactly; computed over the workspace index, reported on the later rule. Fixtures `fixtures/platforms/harfanglab/leftover.json` and `fixtures/cross-object/harfanglab-name-duplicate/`. Schema ids unchanged.

## validation 1.43

- The advisory `harfanglab_rule_name_duplicate` ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#advisories) 1.20), the first platform advisory computed over the workspace index ([opentidehq/opentide#4224](https://github.com/opentidehq/opentide/issues/4224)).

## drift 1.19

- The finding note `harfanglab_rule_leftover`: a HarfangLab YARA rule whose uuid also names a live Sigma rule of the tenant's Sigma source ([opentidehq/opentide#4224](https://github.com/opentidehq/opentide/issues/4224)).

## platform-harfanglab 1.19

- [The write's answer](specs/platforms/harfanglab-1.0.md#the-writes-answer): any top-level `status` member decides, so `{"id": "x", "status": null}` fails the rule: a choice, unconfirmed on a tenant. The entry quoted as the reason is masked and cut to 2,000 characters ([opentidehq/opentide#4296](https://github.com/opentidehq/opentide/pull/4296)).

## platform-harfanglab 1.18

- YARA files are adopted by their marker ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#yara-files), [RFC 0042](rfcs/0042-harfanglab-sources-and-yara-ids.md), draft; [opentidehq/opentide#4194](https://github.com/opentidehq/opentide/issues/4194)): the tenant's id is kept in deployment state, `DISABLEMENT` updates and never creates, and `retire-staging` deletes by that id. A tenant with no YARA source sends no `DELETE`; a rule that changes from `yara` to `sigma` leaves its old file, removed by hand.

## platform-sysdig 1.21

- A rename row 3c keeps is recorded in the inflight id record as the new rule with `replaces` naming the shard's rule; a run that cannot persist state reads it over the shard's, so a rerun recreates neither the rule nor a tuning; the fold moves it into the shard without displacing and production finishes the replacement; on abandon the new rule is retired and a `replaces` the shard binds is skipped ([specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md), with deployment-state 1.25).

## sysdig-falco 1.2

- Inflight record: an `id` appears under at most one (kind, name, append) entry; one id bound twice fails `deployment_state_shape` ([specs/platforms/sysdig-falco-1.0.md](specs/platforms/sysdig-falco-1.0.md)).

## platform-google-secops 1.8

- Retiring the staging copy: a `displaced` entry's refused delete is `staging_retire_failed` with the entry kept, and is neither disabled nor archived; disable-and-archive follows only a marker check that passed ([opentidehq/opentide#4403](https://github.com/opentidehq/opentide/pull/4403); [specs/platforms/google-secops-1.0.md](specs/platforms/google-secops-1.0.md)).

## deployment-state 1.29

- Erratum, `opentide deploy retire-staging` ([opentidehq/opentide#4404](https://github.com/opentidehq/opentide/pull/4404)): the input is "closed without merging" (`--closed-unmerged <number>`, replacing `--change`, or `closed` in `--change-states`), and a merged change is never retired as closed; errors `staging_tip_unread`, `change_forge_unknown`, `change_merged` (exit 1, nothing deleted); an Exit semantics row for retire-staging, where a run that leaves every entry for want of an ownership check exits 0 ([specs/deployment-state.md](specs/deployment-state.md#closed-without-merging)).

## deployment-state 1.28

- Erratum: `derived_address_production_unread` (warning, the production `RELEASE` push's fold): when the workspace being pushed cannot be routed (a status that maps to no strategy, or a modifier error), every merged derived binding is dropped as production's, reported once with the reason; its staging copy may be left on the tenant and production is never touched ([specs/deployment-state.md](specs/deployment-state.md#on-merge-fold)).

## deployment-state 1.27

- Erratum, `opentide deploy retire-staging`: a platform whose connector cannot yet make the ownership check has its rule left and its record entry kept (a failed check removes the binding); `staging_retired` is logged as left with reason `ownership check not available`, exit 0; a later retire, once the platform has the check, deletes it ([specs/deployment-state.md](specs/deployment-state.md#the-ownership-check)).

## deployment-state 1.26

- Erratum, derived addresses on a tenant that accepts `RELEASE` (from the review of [opentidehq/opentide#4362](https://github.com/opentidehq/opentide/pull/4362)): the tip index is the union of the addresses under the pull request's and the tip's configuration; an unreadable tip, or a tip rule that cannot be routed, records no derived address on such a tenant and reports `derived_address_tip_unread` (warning) once; a pull-request run unbinds an address production now deploys; the fold's tip check uses the strategies the push deploys; `retire-staging` re-checks the tip before deleting any derived address ([specs/deployment-state.md](specs/deployment-state.md#inflight-id-record)).

## deployment-state 1.25

- The fold's contract, as implemented in [opentidehq/opentide#4314](https://github.com/opentidehq/opentide/issues/4314) (erratum to [RFC 0041](rfcs/0041-pull-request-staging.md)): the `opentide deploy --change-states FILE` forge-answer file (`{forge: {number: merged|open|closed}}`, duplicate keys refused, unnamed changes fall back to the version check and never displace, only `merged` displaces; an invalid file is `change_states_invalid`, exit 1, before anything is folded or sent); the save order on a displacement (the record, holding the displaced id, before the shard); `inflight_fold_failed` (record left as it was, its rule refused on every tenant, exit 1 even with nothing to deploy); log records `inflight_folded`, `inflight_displaced`, `inflight_duplicate`; a pull-request run that binds a different derived address (a Splunk rename, a `correlation_search` flip) moves the former one to the record's `duplicates`, which the JSON Schema now takes for the six platforms that keep no id; "an address production does not deploy there" is decided against every rule at the default-branch tip, the `RELEASE`-tenant guard covers derived-address `duplicates`, a rebound derived binding keeps only this run's change, and the fold drops a derived binding only when the tip deploys it; a Sysdig rename row 3c keeps is recorded with `replaces` naming the shard's id, read over the shard by a run that cannot persist state, and moved into the shard by the fold without displacing (a version-merged one goes to `duplicates` without `replaces`); the change-states file has a JSON Schema ([specs/deployment-state.md](specs/deployment-state.md#forge-answers---change-states)).

## deployment-state 1.24

- `harfanglab` is state-backed for YARA files and adopts them by marker ([specs/deployment-state.md](specs/deployment-state.md#adoption)).

## drift 1.18

- HarfangLab reads a YARA file by its binding or its marker ([specs/drift.md](specs/drift.md)).

## deployment 1.16

- HarfangLab YARA files are retired by their id, or by the marker lookup ([specs/deployment.md](specs/deployment.md#retiring-deleted-rules)).

## platforms 1.28

- HarfangLab's identity: Sigma by `metadata.uuid`, a YARA file by the id the tenant assigns ([specs/platforms/index.md](specs/platforms/index.md)).

## language-sigma 1.5, platform-harfanglab 1.17

- Under the Sigma `harfanglab` dialect, a misused `version` is a warning form of `sigma_modifier_combination` ([opentidehq/opentide#4303](https://github.com/opentidehq/opentide/issues/4303)), [specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md), [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#modifiers): `version` with no `lt`, `lte`, `gt`, or `gte`, or beside a modifier other than `lt`, `lte`, `gt`, or `gte`; and, beside `version` and a comparison, any value that is not a string of digits separated by dots, with the hint to quote the version: a number (YAML reads `3.10` as the float `3.1`, and a deploy would send `3.1`), a boolean, a null, a date, or another string. Warnings until HarfangLab documents what its tenant refuses; whether a version may carry a suffix (`3.2.1-rc1`) is unverified, and it warns. New fixture `fixtures/languages/sigma/invalid/sigma_modifier_combination.harfanglab.warning.sigma`, a warning pySigma refuses (it has no `version`). Schema ids unchanged.

## platform-harfanglab 1.16

- **Breaking:** a rule of a kind with no source (no `sigma_source_id` or `yara_source_id`, and no deprecated `source_id`) fails `compile_missing_field`; it was sent with `source_id: null`. A `DELETION` never fails it ([specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#tenant-setup), [RFC 0042](rfcs/0042-harfanglab-sources-and-yara-ids.md), draft).
- Source ids per kind: `sigma_source_id` and `yara_source_id`; `source_id` is deprecated ([opentidehq/opentide#4207](https://github.com/opentidehq/opentide/issues/4207)).
- Drift compares each kind's own members and `content` without its final newlines ([#4208](https://github.com/opentidehq/opentide/issues/4208), [#4209](https://github.com/opentidehq/opentide/issues/4209)).

## drift 1.17

- HarfangLab's members are compared per kind and `content` without its final newlines ([specs/drift.md](specs/drift.md)).
- A rule that does not compile is `unreadable` (`rule not compiled (<code>)`) and the other rules are compared ([opentidehq/opentide#4223](https://github.com/opentidehq/opentide/issues/4223)).

## validation 1.42

- The advisory `harfanglab_source_id_deprecated` (warning) joins [platform advisories](specs/validation.md#platform-advisories). No constraint code is added.

## platform-harfanglab 1.15

- [Doctor](specs/platforms/harfanglab-1.0.md#doctor): what `opentide doctor --live` checks on a HarfangLab tenant, never writing ([opentidehq/opentide#4217](https://github.com/opentidehq/opentide/issues/4217)). `connectivity` reads one Sigma rule. `tenant_setup` reads one YARA file first, a refusal being the warning `harfanglab_yara_unreadable`, then sends `OPTIONS` to each endpoint, Sigma rules first: an answer without a `POST` action, or with another status than `5xx` or `401`, is the warning `harfanglab_write_unconfirmed`; `5xx` or `401` fails the check. Additive; schema id unchanged.

## platform-harfanglab 1.14

- HarfangLab 6.3 rule block corrections ([RFC 0043](rfcs/0043-harfanglab-rule-block-corrections.md), draft; epic [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227)), from a HarfangLab 6.3.25 tenant, its 6.3 documentation, and the 2,521 Sigma rules and 794 YARA files HarfangLab ships. Sigma: OR groups, an optional `group` on the entries of one selection name, which become a list of maps in first-seen group order; grouped and ungrouped entries under one name are `harfanglab_sigma_group_mixed`; deploy refuses `sigma_duplicate_key` instead of sending the rule with one entry lost ([#4204](https://github.com/opentidehq/opentide/issues/4204)). `logsource.service`, with `category` optional beside it; four services named by the evidence listed in the Sigma taxonomy's spelling (`security`, `system`, `powershell`, `windefend`; the spellings unverified), any other a `sigma_unknown_logsource` warning; `event_data.` and `user_data.` fields accepted ([#4205](https://github.com/opentidehq/opentide/issues/4205)). An empty `group` or `service` is `harfanglab_sigma_empty`. A Sigma rule `name` of at most 100 characters (`harfanglab_sigma_name`; the tenant answers a longer one with an HTTP 500 page, [#4219](https://github.com/opentidehq/opentide/issues/4219); the unit, Unicode scalar values, unverified). A selection `value` takes `null` and lists of strings, numbers, and `null`; a decimal in a comparison is [language-sigma](specs/languages/sigma-1.0.md)'s `sigma_comparison_decimal` ([#4220](https://github.com/opentidehq/opentide/issues/4220)); a text correction removes booleans from a list's items, which the opentide model never took. YARA, decomposed form: `meta.os` one OS or a list without duplicates (`harfanglab_yara_os`), the `file` context rewritten per OS in order and meta `os` joined with commas (how HarfangLab reads it unverified); `meta.score` also an integer from 0 to 100 (`harfanglab_yara_score`); `strings` optional ([#4222](https://github.com/opentidehq/opentide/issues/4222)). Advisory `harfanglab_block_not_stable`: a blocking `action` without `maturity: Stable` only alerts; drift does not report a rule HarfangLab promoted from testing to stable ([#4215](https://github.com/opentidehq/opentide/issues/4215)). New fixtures: `fixtures/platforms/harfanglab-sigma-groups.yaml`, `harfanglab-yara-multi-os.yaml`, five invalid fixtures, the request goldens and tenant under `fixtures/platforms/harfanglab/` (checked by `scripts/test_platform_harfanglab.py`), and two drift cases. The fixture checker applies the five new codes. Schema id unchanged.

## language-sigma 1.4

- The `harfanglab` dialect takes a `service` ([RFC 0043](rfcs/0043-harfanglab-rule-block-corrections.md), [opentidehq/opentide#4205](https://github.com/opentidehq/opentide/issues/4205)): a `product` with a `category`, a `service`, or both; a `service` outside the platform's list is `sigma_unknown_logsource`; a field under `event_data.` or `user_data.` is never `sigma_unknown_field`. Valid fixture `fixtures/languages/sigma/valid/service-event-data.harfanglab.sigma`.

## validation 1.41

- HarfangLab constraint codes `harfanglab_sigma_name`, `harfanglab_sigma_group_mixed`, `harfanglab_sigma_empty`, `harfanglab_yara_os`, `harfanglab_yara_score`, their invalid fixtures, and the advisory `harfanglab_block_not_stable` ([RFC 0043](rfcs/0043-harfanglab-rule-block-corrections.md)).

## platforms 1.27

- The `harfanglab` row names `harfanglab_sigma_name` ([RFC 0043](rfcs/0043-harfanglab-rule-block-corrections.md)).

## platform-harfanglab 1.13

- From the review of 1.13: a YARA body carries `id` on the `PUT` and the `POST`, a Sigma body never; the drift read-back agrees that a disabled YARA file is never created (opentidehq/opentide#4194 implements it); a write-back's `metadata.modified` bump is expected in the round trip; `date` and `modified` hold a datetime's day.
- Write-back, [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#write-back): reverse mappings of `global_state` (to `action`, with the agent flags that follow it; `disabled` and a flag alone are not expressible), `hl_status` (`maturity`), `rule_confidence_override` (`confidence`) and `rule_level_override` (`response.alert_severity`); a setting the `content` carries (a Sigma document's maturity and level, a decomposed YARA meta's confidence and `score`) is refused (`derived_field`); with reverse fixtures ([opentidehq/opentide#4243](https://github.com/opentidehq/opentide/issues/4243)).
- Request bodies, [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#request-bodies), aligned with what a HarfangLab 6.3.25 tenant does ([epic opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227)): no `overwrite` in any body ([#4192](https://github.com/opentidehq/opentide/issues/4192)); a YARA file sends `block_on_agent` and `quarantine_on_agent`, and `DISABLEMENT` sends `global_state: disabled` with both flags off for both kinds, never creating a YARA file (the flags' effect is documentation-derived, unconfirmed) ([#4195](https://github.com/opentidehq/opentide/issues/4195)); `rule_confidence_override` and `rule_level_override` only when the author sets `confidence` or `response.alert_severity`, so removing one leaves the tenant's earlier override ([#4210](https://github.com/opentidehq/opentide/issues/4210), clearing it is [#4297](https://github.com/opentidehq/opentide/issues/4297)); the Sigma document carries `references`, `date`, and `modified` ([#4218](https://github.com/opentidehq/opentide/issues/4218)).
- The write's answer, [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#the-writes-answer): a create or update is deployed only at HTTP 200 or 201 with an answer whose first `status` entry is `true`, or that echoes the rule back with its `id`; a `false` entry or no entry fails the rule and the exit code ([#4193](https://github.com/opentidehq/opentide/issues/4193)). Schema id unchanged.

## metadata 1.3

- A rule's `metadata.uuid` is a UUID of any version from 1 to 8 written `8-4-4-4-12`, never the nil or the max UUID ([opentidehq/opentide#4225](https://github.com/opentidehq/opentide/issues/4225)). A rule may keep the id it was imported with: HarfangLab ships Sigma rules with version 1 UUIDs. Every other object's `metadata.uuid`, and a signal's `uuid` and `reuse`, stay UUIDv4. Relaxes a requirement; nothing valid before becomes invalid. Schema ids unchanged; `rule-1.0` and `rule-1.1` record it in their history.

## validation 1.40

- `uuid-format` takes a rule's `metadata.uuid` of any version from 1 to 8, never nil or max ([metadata](specs/metadata.md) 1.3, [opentidehq/opentide#4225](https://github.com/opentidehq/opentide/issues/4225)). Fixtures: `valid/rule-1.1-imported-uuid.yaml`, `invalid/rule-nil-uuid.yaml`, `invalid/rule-max-uuid.yaml`, `invalid/rule-v9-uuid.yaml`, `invalid/objective-v1-uuid.yaml` (an objective keeps the UUIDv4 rule).

## validation 1.39

- [Language diagnostics](specs/validation.md#language-diagnostics): under the Sigma `harfanglab` dialect, `sigma_modifier_unsupported` and a `count()` aggregation (`sigma_aggregation`) are errors ([language-sigma 1.3](specs/languages/sigma-1.0.md), [opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196)). No constraint code is added.

## platform-harfanglab 1.12

- [Sigma language and dialect](specs/platforms/harfanglab-1.0.md#sigma-language-and-dialect): a modifier outside the [list](specs/platforms/harfanglab-1.0.md#modifiers) and a `count()` aggregation are errors, the list gains HarfangLab's own `version` (22), as language-sigma 1.3 below says. The [catalogue](specs/platforms/harfanglab-1.0.md#sigma-catalogue) follows HarfangLab 6.3 as far as it is known ([opentidehq/opentide#4198](https://github.com/opentidehq/opentide/issues/4198)): 64 pairs (9 new categories with no fields transcribed yet, among them `windows` `filesystem_event`, undocumented but used by HarfangLab's stock rules), 745 field entries (`Protection`, `ServiceName`, `SignatureDetails` on Windows and `Stdin`, `Stdout` on Linux `process_creation`), and 5 field families by prefix (`Process`, `ProcessParent`, `ProcessGrandparent`, `Session`, `Agent`). Schema id unchanged.

## language-sigma 1.3

- Under the Sigma language's `harfanglab` dialect, what HarfangLab's tenant refuses is an error ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196)), [specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md), [specs/platforms/harfanglab-1.0.md](specs/platforms/harfanglab-1.0.md#modifiers), and [language diagnostics](specs/validation.md#language-diagnostics):
  - `sigma_modifier_unsupported`, a modifier of the Sigma specification outside HarfangLab's list (`neq`, `i`, `m`, `s`, `minute` to `year`), is an error, not a warning. A tenant refusal was observed for `re|i` ([opentidehq/opentide#4203](https://github.com/opentidehq/opentide/issues/4203)); the other nine are refused because the list is closed, not observed one by one.
  - `count()` after a condition is the error `sigma_aggregation`; the other Sigma 1 aggregations stay its warning. `count` is the word after the pipe as YAML reads it. New fixture `fixtures/languages/sigma/invalid/sigma_aggregation.harfanglab.warning.sigma` (`max`); `sigma_aggregation.harfanglab.sigma` (`count()`) is now an error.
  - HarfangLab's own modifier `version` joins the dialect's list, which is 22 ([opentidehq/opentide#4201](https://github.com/opentidehq/opentide/issues/4201)): `AgentVersion|gte|version: 3.2` is clean: a comparison beside `version` takes a version string or a number, not only a number, and a decimal beside it is not `sigma_comparison_decimal`. Under `standard` it stays `sigma_unknown_modifier`.
- The pySigma exceptions follow: `sigma_modifier_unsupported.harfanglab.sigma` is an error pySigma loads, and `sigma_aggregation.harfanglab.warning.sigma` a warning pySigma refuses.
- Validation now refuses HarfangLab Sigma blocks it passed; the language spec is a draft, so the file keeps its name and the schema ids are unchanged.

## language-sigma 1.2

- Two valid fixtures of the `harfanglab` dialect ([specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md), from the review of 1.1, [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227)): `fixtures/languages/sigma/valid/upper-case-keywords.harfanglab.sigma`, upper-case `AND` and `OR` between operands, clean under `harfanglab` (pySigma refuses it, so the fixtures paragraph names it as the one valid fixture pySigma does not load); and `fixtures/languages/sigma/valid/comparison-integer.harfanglab.sigma`, an integer with `gt` and `lte`, which is never `sigma_comparison_decimal`. No code, rule or schema id changes.

## validation 1.38

- The Sigma code `sigma_comparison_decimal` joins [language diagnostics](specs/validation.md#language-diagnostics) ([language-sigma 1.1](specs/languages/sigma-1.0.md), [opentidehq/opentide#4220](https://github.com/opentidehq/opentide/issues/4220)): an error under the `harfanglab` dialect. No constraint code is added.

## language-sigma 1.1

- The `harfanglab` dialect follows HarfangLab 6.3.25's engine, as live tests against a tenant found ([opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227)), [specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md):
  - a `re` value is read as Rust `regex` syntax, not RE2: `(?x)`, `(?i-u)`, `\u2800`, `a{1,1001}` are taken, `\Q…\E` and `\101` refused ([opentidehq/opentide#4202](https://github.com/opentidehq/opentide/issues/4202));
  - the inline-flag warning of `sigma_invalid_regex` is the `standard` dialect's alone: the tenant takes `(?i)` and refuses `re|i` ([opentidehq/opentide#4203](https://github.com/opentidehq/opentide/issues/4203));
  - an upper-case `AND` or `OR` between two operands is a keyword; the `standard` dialect reports it as `sigma_parse_error`, as before ([opentidehq/opentide#4206](https://github.com/opentidehq/opentide/issues/4206));
  - a new code, `sigma_comparison_decimal` (18 stable `sigma_*` diagnostics): a decimal with `lt`, `lte`, `gt`, or `gte` is an error under `harfanglab`; an integer is not reported ([opentidehq/opentide#4220](https://github.com/opentidehq/opentide/issues/4220)). Fixture `fixtures/languages/sigma/invalid/sigma_comparison_decimal.harfanglab.sigma`.
- Additive and draft, so the file keeps its name and the schema id stays null.

## deployment-state 1.23

- Erratum, [inflight id record](specs/deployment-state.md#inflight-id-record): a record holding only `displaced` or `duplicates` entries is valid (`platforms` and `changes` stay required but may be empty objects), which a fold leaves after moving the record's last binding into the shard; a record holding none of the three is deleted. `schemas/inflight.deployment.1.0.schema.json` now requires a non-empty `platforms`, `displaced`, or `duplicates` and still refuses empty `displaced`/`duplicates` maps and per-platform maps. New fixtures: a displaced-only valid record and `invalid/all-empty.json`. Schema id unchanged (`inflight.deployment::1.0`): no released opentide uses it yet. Found in the review of [opentidehq/opentide#4270](https://github.com/opentidehq/opentide/issues/4270).

## deployment-state 1.22

- Erratum, deploy decisions row 3b ([specs/deployment-state.md](specs/deployment-state.md#deploy-decisions)): a binding whose remote rule is gone and whose marker lookup finds no match is removed. `DELETION` counts as deleted; `DISABLEMENT` warns `external_id_missing`. A run that persists state removes it from the shard; a run that cannot removes a record binding and, under row 3c, leaves a shard binding on a tenant that accepts `RELEASE` untouched. 1.21 could be read as keeping the stale binding forever.

## deployment-state 1.21

- Pull-request staging on every platform ([RFC 0041](rfcs/0041-pull-request-staging.md), draft; [specifications#234](https://github.com/opentidehq/specifications/issues/234); [opentidehq/opentide#4228](https://github.com/opentidehq/opentide/issues/4228), [#4229](https://github.com/opentidehq/opentide/issues/4229)). New requirement: every platform deploys to a staging tenant from a pull or merge request (create, update, disable, delete). [Adoption](specs/deployment-state.md#adoption): a rule with no binding is looked up on the tenant by its opentide marker before a create, in every run; one match is adopted (`<platform>_rule_adopted`), several fail (`<platform>_rule_duplicated`), a failed lookup fails and never falls through to a create (`<platform>_rule_lookup_failed`). Deploy decisions rows 3b, 4, 4a, 7, 7b; `deployment_state_unpersisted` (row 6) remains only for a platform that does not adopt (a deployer plugin). [Inflight id record](specs/deployment-state.md#inflight-id-record) `.opentide/inflight/deployment/<uuid>.json` (`inflight.deployment::1.0`): the shard format plus the changes holding each binding, published by the staging job (CI requirement 9), read after the shard, folded into the shard by the production job, and used by `opentide deploy retire-staging` (`staging_cleanup`, CI requirement 10) to delete a closed, unmerged change's staging copy; the six platforms without vendor ids are recorded by their derived address for that cleanup. Name-keyed records for Sysdig Falco definitions and Splunk macros. New JSON Schema `schemas/inflight.deployment.1.0.schema.json`; fixtures `fixtures/inflight/deployment/`, checked by `scripts/inflight_deployment_fixtures.py`. Shards unchanged; schema id unchanged. Review round: retire never folds; fold covers every record; a different shard id is displaced into the record's `duplicates`, which `staging_cleanup` deletes; second review round: the shard is the state of the tenants production deploys and the record the state of the tenants only `PREVIEW` reaches, so change items carry `merged: true` (set by the fold), only a binding a merged change held on a tenant that accepts `RELEASE` is folded, a `PREVIEW`-only tenant's bindings stay in the record, change lists are never empty, retire deletes every binding no open or merged change holds after an ownership check (whatever the default branch holds), the scheduled `staging_cleanup` sweeps every record, and lookups exclude ids under `duplicates`; production reads the name-keyed records for ownership; row 3c only on tenants that accept `RELEASE`; third review round: retire never deletes what the default-branch tip deploys on a tenant that accepts `RELEASE`, a failed ownership check leaves the rule (`staging_retired`, left), the record gains `displaced` (shard bindings the fold displaced, retired without the marker requirement), a version-merged binding never displaces without the forge, production writes name-keyed entries it bound into the state file, and `staging_cleanup` holds the staging lock; row 3b in every run; row 3c: a run that cannot persist state never deletes, unbinds or replaces a shard binding (`deployment_state_shard_kept`); one exact match rule (case as written, last description line, candidates bound to another rule excluded); listings end on the API's end marker; [Concurrency](specs/deployment-state.md#concurrency) and [Forks](specs/deployment-state.md#forks-and-the-jobs-write-access) (`staging_record_unpublished`, `pull_request_target` forbidden); `.opentide/inflight/` MUST be committed (`inflight_record_ignored`). Name-keyed records get schema ids `sysdig.falco.inflight::1.0` and `splunk.macros.inflight::1.0`, JSON Schemas, fixtures, and `scripts/inflight_name_keyed_fixtures.py`.

## workspace 1.18, deployment 1.15, drift 1.16

- [workspace](specs/workspace.md#inflight-id-records): inflight id records beside the shards; `deploy_staging` publishes them; new `staging_cleanup` job. [deployment](specs/deployment.md): creates look up by marker first; staging tenants take creates on every platform. [drift](specs/drift.md): on a `PREVIEW`-only tenant a record binding counts after the shard; `ci_cannot_create` only for a platform that does not adopt ([RFC 0041](rfcs/0041-pull-request-staging.md)).

## Pull-request staging in the platform specs

- A "Pull-request staging" section (marker, listing call and cost, adoption codes, record, delete call on close, what was not verified) in [sentinel-one-1.0](specs/platforms/sentinel-one-1.0.md#pull-request-staging) 1.6 (new marker: description line `opentide: <uuid>`, a full cursor listing of 100 per page; `description__contains` only once verified), [crowdstrike-1.0](specs/platforms/crowdstrike-1.0.md#pull-request-staging) 1.5 (new marker: description line; the ids query and entities read), [bitdefender-1.0](specs/platforms/bitdefender-1.0.md#pull-request-staging) 1.7 (the existing `opentide:<uuid>` tag), [google-secops-1.0](specs/platforms/google-secops-1.0.md#pull-request-staging) 1.7 (the existing `opentide_uuid` meta entry), [datadog-1.0](specs/platforms/datadog-1.0.md#pull-request-staging) 1.6 (tag `opentide_uuid:<uuid>`, the create-confirmed listing), [exabeam-1.0](specs/platforms/exabeam-1.0.md#pull-request-staging) 1.3 (description line), [graylog-1.0](specs/platforms/graylog-1.0.md#pull-request-staging) 1.7 (tag on 7.2; new description paragraph on 6.3 to 7.1, which changes those create goldens), [sysdig-1.1](specs/platforms/sysdig-1.1.md#pull-request-staging) 1.20 (new marker: tag `opentide_uuid:<uuid>`, listed by name; the create and update goldens gain it; a tuning is never adopted), [sysdig-falco-1.0](specs/platforms/sysdig-falco-1.0.md#pull-request-staging) 1.1 and [splunk-macros-1.0](specs/platforms/splunk-macros-1.0.md#pull-request-staging) 1.1 (by key, only entries the state or inflight record already owns) ([RFC 0041](rfcs/0041-pull-request-staging.md)). The rules that deploy never lists or rediscovers are replaced by the exact lookup by marker. A listing that reaches its page cap fails the lookup; server-side filters are optional and only where verified. Falco definitions and Splunk macros state the fork limitation: a rerun without a published record is `*_name_taken` on its own entry. Review round: listings end on the API's end marker or total; Graylog puts its tag first (the 7.2 goldens change), drops `query=tags:opentide`, and accepts the description marker on 7.2; Google SecOps lists archived rules and retire deletes; Exabeam states its unpaged-listing risk; Sysdig's rename in a pull request leaves the shard's rule.

## platform-sentinel 1.6

- Pull-request staging ([RFC 0041](rfcs/0041-pull-request-staging.md), [opentidehq/opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): a new "Pull-request staging" section. The address is derived from the rule, so there is no lookup; a pull or merge request run records it in the inflight id record, and `opentide deploy retire-staging` deletes a closed change's staging copy, only after an ownership check (the id equals the rule uuid and the rule is `Scheduled` or `NRT`; weak, stated). Schema id unchanged.

## platform-microsoft-defender 1.9

- Pull-request staging ([RFC 0041](rfcs/0041-pull-request-staging.md), [opentidehq/opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): a new "Pull-request staging" section. The address is derived from the rule, so there is no lookup; a pull or merge request run records it in the inflight id record, and `opentide deploy retire-staging` deletes a closed change's staging copy, only after an ownership check (the id is `opentide-` and the rule uuid). Schema id unchanged.

## platform-splunk 1.6

- Pull-request staging ([RFC 0041](rfcs/0041-pull-request-staging.md), [opentidehq/opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): a new "Pull-request staging" section. The address is derived from the rule, so there is no lookup; a pull or merge request run records it in the inflight id record, and `opentide deploy retire-staging` deletes a closed change's staging copy, only after an ownership check (the saved search's last description line is `opentide rule <uuid>`; a same-named search without it is never deleted). Schema id unchanged.

## platform-harfanglab 1.11

- Pull-request staging ([RFC 0041](rfcs/0041-pull-request-staging.md), [opentidehq/opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): a new "Pull-request staging" section. The address is derived from the rule, so there is no lookup; a pull or merge request run records it in the inflight id record, and `opentide deploy retire-staging` deletes a closed change's staging copy, only after an ownership check (the rule's source is the tenant's `source_id`). Schema id unchanged.

## platform-carbon-black-cloud 1.6

- Pull-request staging ([RFC 0041](rfcs/0041-pull-request-staging.md), [opentidehq/opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): a new "Pull-request staging" section. The address is derived from the rule, so there is no lookup; a pull or merge request run records it in the inflight id record, and `opentide deploy retire-staging` deletes a closed change's staging copy, only after an ownership check (the report holds exactly the rule's one IOC). Schema id unchanged.

## platform-elastic 1.8

- Pull-request staging ([RFC 0041](rfcs/0041-pull-request-staging.md), [opentidehq/opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): a new "Pull-request staging" section. The address is derived from the rule, so there is no lookup; a pull or merge request run records it in the inflight id record, and `opentide deploy retire-staging` deletes a closed change's staging copy, only after an ownership check (the `rule_id`, a whole `opentide` tag, and not a prebuilt rule). Schema id unchanged.

## validation 1.37

- The S1QL OCSF hint `s1ql_ocsf_field` joins [language diagnostics](specs/validation.md#language-diagnostics) ([s1ql-1.2](specs/languages/s1ql-1.0.md), [opentidehq/opentide#4141](https://github.com/opentidehq/opentide/issues/4141)). It is a hint: it never fails a run. No constraint code is added.

## s1ql 1.2

- An OCSF path hint, [specs/languages/s1ql-1.0.md](specs/languages/s1ql-1.0.md) ([opentidehq/opentide#4141](https://github.com/opentidehq/opentide/issues/4141), part of [opentidehq/opentide#4128](https://github.com/opentidehq/opentide/issues/4128)): `s1ql_ocsf_field` (26 stable `s1ql_*` diagnostics), a hint for a field path of two or more segments whose first segment begins no catalogued name, that the Open Cybersecurity Schema Framework does not resolve, and in which one edit to the first unknown segment (two for names of 16 characters or longer) gives a path it resolves, which is suggested (`actor.usr.name` suggests `actor.user.name`). SentinelOne's data lake stores OCSF attributes at the event's root next to its own and third-party fields, so only a near miss is reported; a path OCSF resolves is never `s1ql_field_near_miss`. A new catalogue, the OCSF 1.10 schema (Apache-2.0): the core and the platform extensions (Linux, Windows, macOS); a vendor's extension is not read. Additive, so the file keeps its name and the schema id stays null.

## validation 1.36

- The S1QL near-miss hint `s1ql_field_near_miss` joins [language diagnostics](specs/validation.md#language-diagnostics) ([s1ql-1.1](specs/languages/s1ql-1.0.md), [opentidehq/opentide#4133](https://github.com/opentidehq/opentide/issues/4133)). It is a hint: it never fails a run. No constraint code is added.

## s1ql 1.1

- A near-miss field hint, [specs/languages/s1ql-1.0.md](specs/languages/s1ql-1.0.md) ([opentidehq/opentide#4133](https://github.com/opentidehq/opentide/issues/4133), part of [opentidehq/opentide#4128](https://github.com/opentidehq/opentide/issues/4128)): the one exception to "an unknown field MUST NOT be a diagnostic" is `s1ql_field_near_miss` (25 stable `s1ql_*` diagnostics), a hint for a field that is not catalogued and is one edit (two for names of 16 characters or longer) from a catalogued field, with the catalogued name suggested; when the name's first segment begins a catalogued name, only the names under that segment are compared (`osSrc.process.pid` is not a near miss of `src.process.pid`). It is never an error or a warning; an unknown field that is not a near miss still gets no finding. Additive, so the file keeps its name and the schema id stays null.

## language-sigma 1.0

- New language spec (draft), [specs/languages/sigma-1.0.md](specs/languages/sigma-1.0.md) ([RFC 0036](rfcs/0036-sigma-language.md), draft; [opentidehq/opentide#1561](https://github.com/opentidehq/opentide/issues/1561)): the Sigma language (id `sigma`, `.sigma` files), with the detection rules, correlation rules, and filters of Sigma specification 2.1.0, the YAML subset, the condition grammar and its precedence, the `standard` and `harfanglab` dialects, 17 stable `sigma_*` diagnostics (10 errors, four with a warning form; `sigma_aggregation`, an error under `standard` and a warning under `harfanglab`; 2 warnings; 2 codes that are hints under `standard` and warnings under `harfanglab`; 2 hints), highlighting on the existing HighlightSpec captures, and the attribute, modifier, taxonomy, and HarfangLab catalogues. pySigma 2.x is the conformance oracle: it loads a rule exactly when the engine reports no error. Conformance files under `fixtures/languages/sigma/`, checked by `scripts/test_language_sigma.py`.

## platform-harfanglab 1.10

- Sigma is checked offline under [sigma-1.0](specs/languages/sigma-1.0.md)'s `harfanglab` dialect ([RFC 0036](rfcs/0036-sigma-language.md), draft), answering the Sigma questions of [specifications#68](https://github.com/opentidehq/specifications/issues/68): Sigma specification 2.1.0; HarfangLab's [21 modifiers](specs/platforms/harfanglab-1.0.md#modifiers), with a specification modifier outside the list a warning; the 55 (product, category) pairs and their fields in the [catalogue](specs/platforms/harfanglab-1.0.md#sigma-catalogue); a selection is one AND map, entries with the same `name` merge, and a repeated field with the same modifiers is `sigma_duplicate_key`.
- [The assembled document](specs/platforms/harfanglab-1.0.md#the-assembled-document) and [where each diagnostic is reported](specs/platforms/harfanglab-1.0.md#where-a-diagnostic-is-reported) on the block's fields. The "Sigma: not checked" row of the validation table is replaced. The YARA questions of #68 are unchanged. Schema id unchanged.

## platforms 1.26

- HarfangLab Sigma is checked offline against the Sigma language under its `harfanglab` dialect; the footnote, the `--live` note, and the static-validation bar no longer say Sigma is not checked. `can_validate` stays `false`.

## validation 1.35

- The Sigma language's diagnostics join [language diagnostics](specs/validation.md#language-diagnostics) ([sigma-1.0](specs/languages/sigma-1.0.md)); a HarfangLab `sigma` block is checked offline under the `harfanglab` dialect. No constraint code is added.

## s1ql 1.0

- New language spec, [specs/languages/s1ql-1.0.md](specs/languages/s1ql-1.0.md) ([RFC 0035](rfcs/0035-sentinelone-s1ql-language.md), [specifications#67](https://github.com/opentidehq/specifications/issues/67)), recording what opentide 1.5.0 implements ([opentide#1562](https://github.com/opentidehq/opentide/issues/1562)): S1QL 2.0, the language of a SentinelOne STAR rule body (language id `s1ql`, `.s1ql` files); one `rule` profile; the grammar (implicit AND, word operators with `:matchcase` and `:anycase`, list operands, `any()` and `all()`, `$"regex"`, triple-quoted and raw strings, `[*]`); 24 stable `s1ql_*` diagnostics, each with SentinelOne's evidence (a rule of `pq_lint.py`, a live regression case, or a reference section); highlighting on the existing HighlightSpec captures; catalogues that never make a finding for an unknown field; and `pq_lint.py` at SentinelOne's commit `f2bad1ab5a88` (AGPL-3.0, fetched at run time, never shipped) as the oracle.

## sentinel-one 1.5

- The rule queries (`condition.single_event.query`, `condition.correlation.sub_queries[].query`) are [S1QL 2.0](specs/languages/s1ql-1.0.md), as the STAR body deployed with `queryLang: "2.0"`. S1QL 1.0 is not allowed and there is no `query_lang` field. A new [Query validation](specs/platforms/sentinel-one-1.0.md#query-validation) section names STAR rule creation as the authority and the `--live` PowerQuery run as an approximation, with what the run misses (shortcut fields and pipes, which STAR refuses; the correlation limits). A `system: sentinel_one` hunt is PowerQuery. The two examples and the fixtures (`fixtures/platforms/sentinel-one.yaml`, the two `rule-with-rule-id` fixtures, the two drift `reverse/` queries) move from S1QL 1.0 (`EventType = "Process Creation" AND TgtProcName Contains "cmd.exe"`) to 2.0 (`event.type = 'Process Creation' AND tgt.process.name contains 'cmd.exe'`) ([RFC 0035](rfcs/0035-sentinelone-s1ql-language.md), [specifications#67](https://github.com/opentidehq/specifications/issues/67)). Schema id unchanged.

## validation 1.34

- SentinelOne rule queries are checked offline against S1QL 2.0 (`s1ql_*` diagnostics, `.s1ql` files); the offline list and the `--live` row say so. A `system: sentinel_one` hunt is PowerQuery and is not checked offline in opentide 1.5.0, and MUST NOT be reported as checked ([RFC 0035](rfcs/0035-sentinelone-s1ql-language.md)).

## rule 1.1

- History row, `schema_id` unchanged: a `searches[]` entry with `system: sentinel_one` is PowerQuery, the language of `opentide query --platform sentinel_one`, not checked offline in opentide 1.5.0 ([RFC 0035](rfcs/0035-sentinelone-s1ql-language.md)).

## rule 1.0

- History row, `schema_id` unchanged: the same clarification.

## platforms 1.25

- The SentinelOne row's detection language is S1QL 2.0, with a note that the `--live` PowerQuery run approximates STAR rule creation and that the analysis engine checks rule queries offline.

## validation 1.33

- A UUID comparison folds ASCII case only and never trims: a reference, a binding or an identifier with blanks around its UUID names nothing ([RFC 0011](rfcs/0011-signal-reuse.md) clarified, [opentide#4071](https://github.com/opentidehq/opentide/issues/4071)).

## objective 1.1

- History row: the same clarification. No field change; `schema_id` unchanged.

## deployment 1.14

- [Deploy verification](specs/deployment.md#deploy-verification) ([RFC 0034](rfcs/0034-deploy-verification.md), now accepted; [opentide#4039](https://github.com/opentidehq/opentide/issues/4039)): after its writes, `opentide deploy` reads back each rule it wrote with the platform's drift read-back and unchanged check, on by default (`--no-verify` opts out). A rejected read is read again for a 30 s window, the same on every platform; a rejected rule is never written again. `deploy_unverified` and `verify_unreadable` are warnings that `--strict` makes errors (exit 1); `verify_unsupported` never fails a run. `--json` rows gain `verified`, `verification`, `differences` and `verify_reason`, and the summary `verification`. Additive to the result's keys; a deploy now makes one read per written rule.

## threat 1.1

- **Chaining relations are scoped: `<stage>::<relation>`, canonical `sequence::precedes`.** The project owner settled it ([opentide#4073](https://github.com/opentidehq/opentide/issues/4073), [specifications#219](https://github.com/opentidehq/specifications/pull/219)): `prefix::verb` is the one model of a staged vocabulary, as [format](specs/vocabularies/format.md#scoped-vocabularies) says. [RFC 0009](rfcs/0009-machine-readable-vocabulary-contract.md) is amended: `chaining_relations` sets `scoped = true` with `actors`, `signal.entities` and `surface`, and no longer leaves `threat.chaining` bare. Because relation names are unique across stages, an implementation MAY also accept the bare relation as a shorthand; the scoped form is the canonical and suggested one.
- **`preceeds` was a misspelling; the relation is `precedes`.** `vocabularies/chaining_relations.vocab.toml`: `precedes` is a new key at `version = "2.0"` and `preceeds` gets `removed = "2.0"` ([RFC 0003](rfcs/0003-per-key-vocabulary-versioning.md): a rename is a major contract). `chaining_relations::1.0` is unchanged; `chaining_relations::2.0` has `precedes` and not `preceeds`. "occuring" is "occurring" in the descriptions.
- **[threat-1.1](specs/objects/threat-1.1.md) is a new schema revision** (`threat::1.1`): the same object as `threat::1.0` with `threat.chaining` pinned to `chaining_relations::2.0` in `schemas/pins/threat.toml`; every other pin is equal. A published revision's pin never moves, so `threat::1.0` keeps `chaining_relations::1.0` and stays normative. Implementations SHOULD keep accepting `preceeds` and `sequence::preceeds` on `threat::1.0` with a deprecation warning that names `sequence::precedes`, so workspaces written against 1.0 keep validating; on `threat::1.1` they are reported with that replacement.
- `scripts/object_fixtures.py` checks `threat.chaining` against the contract the schema pins (`chaining_relation_unknown`); new fixtures `valid/threat-1.1.yaml`, `valid/threat-chaining-bare.yaml`, `valid/threat-chaining-preceeds-1.0.yaml`, `invalid/threat-chaining-preceeds-1.1.yaml`, `invalid/threat-chaining-wrong-stage.yaml`.

## threat 1.0

- History row, `schema_id` unchanged: the `chaining` entry is defined (`vector`, `relation`, `description`), a relation is written `<stage>::<relation>` (the bare relation accepted as a shorthand), and `preceeds` is a deprecated misspelling, still valid here because this schema pins `chaining_relations::1.0`.

## chaining_relations 2.0

- `precedes` replaces the misspelled `preceeds` (`precedes` `version = "2.0"`, `preceeds` `removed = "2.0"`); `chaining_relations::1.0` is unchanged. Pinned by `threat::1.1` only.

## validation 1.32

- Chaining relations are scoped and checked against the contract the schema pins; `preceeds` is a deprecation warning on `threat::1.0` and an error naming `precedes` on `threat::1.1`. The fixture checker proves `chaining_relation_unknown`.

## workspace 1.17

- The generated artifacts of `threat::1.1`: `threat.1.1.schema.json` and `threat.1.1.template.yaml`.

## deployment 1.13

- [Failed runs](specs/deployment.md#failed-runs): a deploy that sent and failed with no failed rule reports `failure.code` `tenant_unreachable` when every tenant that failed could not be reached (a refused or dropped connection, an unknown host, a proxy, or an untrusted certificate), naming the first under `tenant` and every one under `unreachable_tenants` when several, as `opentide validate query --live` does; it reported `command_failed` before ([opentide#4014](https://github.com/opentidehq/opentide/issues/4014)). A tenant that answered too slowly stays `command_failed`; exit codes unchanged.

## deployment 1.12

- [Failed runs](specs/deployment.md#failed-runs): a deploy that sent and failed with no failed rule reports `failure.code` `authentication_failed` when every tenant that failed refused its credential (an HTTP `401`, or a role the tenant refuses), naming the first under `tenant` and every one under `refused_tenants` when several refused, as `opentide validate query --live` and `doctor` do; any other such run is `command_failed`, and a failed rule is `issues_found`. A deploy reported `command_failed` for a refused credential before ([opentide#4014](https://github.com/opentidehq/opentide/issues/4014)). Additive to the spec, which named no code; exit codes unchanged.

## platform-elastic 1.7

From the nightly platform tier against real Kibana 8.19.25 and 9.5.6. Corrections to what Kibana does, as the product now does it; no key, block shape or request golden changes. Schema id unchanged.

- Kibana's rule preview does not catch a Lucene syntax error (`process.name:(` passes); the Query validation text that said it did is corrected. Live validation (`opentide validate query --live`) asks Elasticsearch to parse each Lucene query: `POST <sources>/_validate/query?explain=true&ignore_unavailable=true&allow_no_indices=true` with a `query_string` body (`analyze_wildcard: true`), for the event query of a `query`, `threshold`, `new_terms` or `threat_match` rule and a `threat_match`'s `threat.query` on `threat.index` (`*` when no source is named). `valid: false` or a `400` rejects the rule; zero shards is a warning; `401` or `403` fails the tenant. A deploy does not send it ([opentide#4042](https://github.com/opentidehq/opentide/pull/4042), [opentide#4011](https://github.com/opentidehq/opentide/issues/4011)).
- Drift: an indicator match rule sent without `threat.indicator_path` is held with `threat_indicator_path: "threat.indicator"`, and a machine learning rule's string `job_id` is answered as a list of one; both are in sync ([opentide#4038](https://github.com/opentidehq/opentide/pull/4038), [#4010](https://github.com/opentidehq/opentide/issues/4010), [#4012](https://github.com/opentidehq/opentide/issues/4012)).

## splunk-macros 1.0 (normative)

- [splunk-macros-1.0](specs/platforms/splunk-macros-1.0.md) is `status: normative` and [RFC 0033](rfcs/0033-splunk-search-macros.md) is accepted, as opentide implements it: [opentide#3993](https://github.com/opentidehq/opentide/pull/3993) (offline: configuration, resolution, expansion, diagnostics), [#3996](https://github.com/opentidehq/opentide/pull/3996) (deploy and `opentide sync splunk`), [#3997](https://github.com/opentidehq/opentide/pull/3997) (the drift kind `splunk_search_macro`), with the fixes [#4027](https://github.com/opentidehq/opentide/pull/4027), [#4029](https://github.com/opentidehq/opentide/pull/4029), [#4033](https://github.com/opentidehq/opentide/pull/4033) and [#4034](https://github.com/opentidehq/opentide/pull/4034); [opentide#3554](https://github.com/opentidehq/opentide/issues/3554) and [#3555](https://github.com/opentidehq/opentide/issues/3555) are closed. No change to the requirements. Its Unverified section now records the probes run on Splunk 9.4.18 and 10.6.1.1. References to the spec drop "draft".

## sysdig-falco 1.0 (normative)

- [sysdig-falco-1.0](specs/platforms/sysdig-falco-1.0.md) is `status: normative` and [RFC 0029](rfcs/0029-falco-definitions.md) is accepted, as implemented in opentide 1.3.0 and 1.3.1 ([opentide#3457](https://github.com/opentidehq/opentide/issues/3457), [#3493](https://github.com/opentidehq/opentide/issues/3493), [#3560](https://github.com/opentidehq/opentide/issues/3560)). No change to the requirements. [falco-1.0](specs/objects/falco-1.0.md) stays withdrawn. References to the spec drop "draft".

## platforms 1.23

- Block `status` is required on every platform ([specifications#50](https://github.com/opentidehq/specifications/issues/50)): the shared block, the static-validation bar and the defaults say so, and the generated-schema drift row `every platform | status` is dropped. A correction to match opentide ([opentide#493](https://github.com/opentidehq/opentide/pull/493), [RFC 0007](rfcs/0007-elastic-security-platform.md) section 8); platform `schema_id`s unchanged.
- The `[platform]` table of a platform file takes `enabled`, `name` and `description` only, stated once in [The `[platform]` table](specs/platforms/index.md#the-platform-table) ([specifications#78](https://github.com/opentidehq/specifications/issues/78)). The examples in the platform specs, RFCs 0007, 0016 and 0017, and five `fixtures/platforms/*/tenant.toml` files drop `identifier`, `subschema` and `flags`, which opentide refuses as unknown keys. `scripts/platform_config_keys.py`, run by `scripts/validate.py` and its tests, checks every `[platform]` table in the specs, RFCs and fixtures against the key list.

## configuration 1.7

- A platform file is keyed by its filename stem alone, and the keys of its `[platform]` table are those of [platforms](specs/platforms/index.md#the-platform-table); `platform.identifier` and `tide.identifier` are not keys ([specifications#78](https://github.com/opentidehq/specifications/issues/78)).

## rule 1.0, rule 1.1

- History rows: the configurations block row marks a platform block's `status` required ([specifications#50](https://github.com/opentidehq/specifications/issues/50)). No field change; `schema_id`s unchanged.

## platform-carbon-black-cloud 1.5

- The first report tag is the block `status`, now required on every platform block ([specifications#50](https://github.com/opentidehq/specifications/issues/50)); the note that an omitted `status` is tagged `None` is removed.

## platform-graylog 1.6

From the product's answer to [opentide#4019](https://github.com/opentidehq/opentide/issues/4019): the notification check of 1.5 stays optional, but is no longer skipped silently. No key, block shape or request golden changes. Schema id unchanged.

- When deploy cannot read a notification a rule names before a create or an update (a `403` for want of `eventnotifications:read`, a `404` that is not Graylog's `Notification <id> doesn't exist`, a `5xx`), it warns `graylog_notification_unchecked`, once for each rule, naming each id and the HTTP status (a `403` names the missing permission) and saying that Graylog will not check the id either. The deploy goes on, so the least-privilege token still deploys; Graylog's own `doesn't exist` still fails the rule as `graylog_definition_invalid`. The tenant setup says `eventnotifications:read` is optional.

## platform-graylog 1.5

From the nightly platform tier against real Graylog 6.3 and 7.2 ([opentide#4016](https://github.com/opentidehq/opentide/issues/4016) to [#4021](https://github.com/opentidehq/opentide/issues/4021), [#4024](https://github.com/opentidehq/opentide/issues/4024)). The spec states what Graylog does and what the product now does about it; no key, block shape or request golden changes (the added requests are reads). Schema id unchanged.

- The server version is read from `GET /api/` (no permission), not `GET /api/system` (`system:read`), so the documented least privilege deploys ([opentide#4044](https://github.com/opentidehq/opentide/pull/4044)). `opentide doctor --live` probes with one event-definition read, `GET /api/events/definitions/paginated?page=1&per_page=1`.
- Before a create or an update (not a `DISABLEMENT`), deploy reads each notification id (`GET /api/events/notifications/<id>`); Graylog's `Notification <id> doesn't exist` fails the rule as `graylog_definition_invalid` naming `notifications`, with nothing written. Any other answer (a `403` without `eventnotifications:read`, a route's `404`, a `5xx`) lets the deploy go on ([opentide#4048](https://github.com/opentidehq/opentide/pull/4048)).
- Before an update or a `DISABLEMENT`, deploy reads the definition's `_scope`; anything but `DEFAULT` is `graylog_definition_immutable`, with nothing sent. Graylog 7.x's HTTP 500 `Entity scope cannot be modified.` maps to the same code. Graylog's own `doesn't exist` on that read recreates the definition ([opentide#4051](https://github.com/opentidehq/opentide/pull/4051)).
- Drift read-back: `config.streams` and `config.stream_categories` are sets (Graylog answers them sorted); `whole_number: false` on `avg` and `strategy: COUNT` on `percentage` are series defaults, and only those two ([opentide#4040](https://github.com/opentidehq/opentide/pull/4040)).

## backtest 1.13

- A Graylog 6.3 backtest counts through `POST /api/views/search/sync` (a `count()` pivot, with a `time` row grouping for bins) where `POST /api/search/aggregate` refuses a `timeunit` grouping; Graylog 7.x is unchanged ([opentide#4043](https://github.com/opentidehq/opentide/pull/4043)).

## deployment-state 1.20

- `opentide deploy migrate-state` moves the legacy ids of every platform that keeps ids into shards (SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps, Datadog), each checked against its platform's id pattern, and drops only the keys of platforms that address rules without an id ([opentide#4047](https://github.com/opentidehq/opentide/pull/4047)). It moved SentinelOne and CrowdStrike only.

## platforms 1.24

- The [External rule ids](specs/platforms/index.md#external-rule-ids) note names every platform `migrate-state` moves, as deployment-state 1.20 has it.

## splunk-macros 1.0 (draft)

- New draft spec [splunk-macros-1.0](specs/platforms/splunk-macros-1.0.md) (`splunk.macros::1.0`, [RFC 0033](rfcs/0033-splunk-search-macros.md); [opentide#3554](https://github.com/opentidehq/opentide/issues/3554), [opentide#3555](https://github.com/opentidehq/opentide/issues/3555)): an organisation's Splunk search macros as top-level `[[macros]]` of `platforms/splunk.toml`, each naming its tenants, keyed on a tenant by (app, name, argument count).
- Keys `name`, `args`, `definition`, `iseval`, `validation`, `errormsg`, `description`, `app`, `sharing` (`app` or `global`), `tenants`, `enabled`; configuration codes `splunk_macro_config`, `splunk_macro_tenant`, `splunk_macro_name`, `splunk_macro_args`, `splunk_macro_duplicate`, `splunk_macro_cycle`, `splunk_macro_definition`.
- A Splunk rule's macro calls are resolved (the file, the tenant's snapshot, the engine's catalogue) and expanded before the SPL check: `splunk_macro_call`, `splunk_macro_unknown`, `splunk_macro_arity`, `splunk_macro_not_deployed`, `splunk_macro_not_visible`, `splunk_macro_depth`, `splunk_macro_expansion`.
- Deploy writes macros through `configs/conf-macros` and their ACL before the saved searches that call them, records them in `.opentide/states/splunk-macros/<tenant>.json` (`splunk.macros.state::1.0`), and retires them only under `--retire-definitions`. `opentide sync splunk` writes the snapshot `.opentide/catalogs/splunk/<tenant>/`. Every wire behaviour is documented, not probed.
- Probed with ESCU on Splunk 10.6.1.1: a stanza an app ships answers `400` to a delete (`cannot be deleted in config=macros`), its local copy included, so `splunk_macro_managed`'s reason is Splunk's refusal, not a revert to the app's default.

## drift 1.15

- The kind `splunk_search_macro` for `splunk`: key `{app, name, arity}`, read `GET /servicesNS/nobody/<app>/configs/conf-macros/<stanza>`, both directions, reverse mapping of the managed fields; fixtures in `fixtures/drift/splunk_search_macro/`, synthetic. `--kind` takes it. RFC 0024's placeholder row is superseded.

## platform-splunk 1.5

- A pointer to the search macros of `splunk.toml` ([splunk-macros-1.0](specs/platforms/splunk-macros-1.0.md)).

## deployment-state 1.19

- The Splunk search macros state file, `.opentide/states/splunk-macros/<tenant>.json` (`splunk.macros.state::1.0`), with its schema `schemas/splunk.macros.state.1.0.schema.json`.

## deployment 1.11

- `--retire-definitions` covers Splunk search macros; a narrowed deploy may select a macro by its key and never deletes one.

## workspace 1.16

- `splunk.toml` holds `[[macros]]`; `.opentide/states/splunk-macros/` and `.opentide/catalogs/splunk/<tenant>/` join the layout.

## validation 1.31

- [Splunk search macros](specs/validation.md#splunk-search-macros): the macro configuration codes and the rule codes; the macros state files are read in `full` scope.

## configuration 1.6

- `platforms/*.toml` names `sysdig.toml`'s and `splunk.toml`'s `[[macros]]`.

## platform-sentinel-one 1.4

- The cool-off is the member `coolOffSettings` (plural) of the rule's `data`, not `coolOffSetting` ([opentide#3599](https://github.com/opentidehq/opentide/issues/3599), [opentide#3979](https://github.com/opentidehq/opentide/pull/3979)): the spec names it with SentinelOne's citations, and the drift read-back compares it; a tenant holding the singular is `drifted`. The SentinelOne drift fixtures follow (`cool_off_as_plural_name` became `cool_off_as_singular_name`). Schema id unchanged.

## workspace 1.15, deployment-state 1.18, configuration 1.5

- A tenant that accepts both `PREVIEW` and `RELEASE` (both listed, or no `strategies`) is written by the staging and the production deploy, and read by the drift job, under locks of their own ([opentide#3680](https://github.com/opentidehq/opentide/issues/3680)). [Workspace](specs/workspace.md#tenants-that-accept-both-strategies): where the staging deploy is generated, or the drift job runs in `PREVIEW` scope, GitLab's `deploy_staging`, `deploy_production` and `drift` jobs share `resource_group: opentide-deploy`.
- GitHub Actions keeps each deploy job's own `concurrency` group, and Azure Pipelines one lock per environment. `opentide setup ci` warns on both, naming each tenant, the race, and the fix: list one strategy per tenant. Whether a shared GitHub group with `queue: max` would meet deployment-state CI requirement 1 is left open (RFC 0024, unresolved question 5).

## platform-sysdig 1.19

- Deleting a binding reads the rule first: a `404` is the rule gone only when the rule-name lookup answers a list without its id. Then no policy is left, no `DELETE` is sent, the binding is removed, and the rule is `skipped`, already gone. A failed read or lookup, or a lookup that still lists the id after the read's `404`, fails the rule with nothing written.

## platform-google-secops 1.6

- A `DELETION`'s `NOT_FOUND` is confirmed against the instance's rule list, every page: only a list without the rule is `skipped`, already gone; a list that names it or fails fails the rule and keeps the binding, and only a JSON object is a page; a page token seen before ends the list unconfirmed. A `404` without Google's envelope fails the rule.

## platform-datadog 1.5

- Under `DELETION` or `DISABLEMENT`, a `404` to the `GET`, the `PUT` or the `DELETE` is the rule gone only when the organisation's custom rules, listed after it (every page), lack its id; a list that holds the id or fails fails the rule and keeps the binding. `isDeleted: true` is gone as read.

## platform-exabeam 1.2

- A `DELETION` whose `DELETE` answers `404`, or a `DISABLEMENT` whose `PUT` does, is gone only when the tenant's rule list, unfiltered and matched on `id`, does not hold the rule; a list that holds it, fails or is not a list of rules with ids fails the rule and keeps the binding.

## platform-crowdstrike 1.4

- A `DELETION` whose `DELETE` answers `404` or `409` reads the rule back: only a `2xx` that does not hold it is `skipped`, already gone, and removes the binding. A rule held `deleting` is read again, three reads at most; any other read, or a rule still `deleting` after the third, fails the rule and keeps the binding.
- Drift finds the rule by `id` or `rule_id` (Falcon's `id` is the version's), and reads a `200` whose only errors have `code` `404` as `missing`.

## platform-sentinel-one 1.3

- A `DELETION` whose `DELETE` answers `400` (`Could not find rule with id`), `404`, or `200` with `affected` `0` reads the rule back: only a `2xx` that does not hold it is `skipped`, already gone, and removes the binding; any other read fails the rule and keeps the binding.
- Every `200` `DELETE` is read back too, since the console counts in `affected` a rule it only disabled: a rule still held is deleted again, three passes at most, then fails and keeps the binding.

## drift 1.14

- The read endpoints table states CrowdStrike's read by `id` or `rule_id` and its `200` with a `404` error (platform-crowdstrike 1.4).

## platform-sentinel 1.5

- A `DELETION` reads the rule first, as ARM answers the `DELETE` of a rule the workspace does not hold with `204`: ARM's not-found sends no `DELETE` and is `skipped`, already gone; any other failed read fails the rule.
- ARM's not-found, for drift and deploy, needs `not found` in the message and the rule id as `'<id>'` or `/<id>'`; a `NotFound` that only quotes the request's path is the route's.

## platform-graylog 1.4

- A `DELETION` reads the definition first, as Graylog answers 204 to the `DELETE` of an id it does not have: a `404` `Event definition <id> doesn't exist` sends no `DELETE`, removes the binding and is `skipped`, already gone; any other failed read fails the rule and keeps the binding.
- The not-found signal, for drift and deploy, is that exact message under a `404`.

## drift 1.13

- The read endpoints table states Sentinel's and Graylog's tightened not-found signals (platform-sentinel 1.5, platform-graylog 1.4).

## platform-carbon-black-cloud 1.4

One rule, one report ([RFC 0032](rfcs/0032-carbon-black-one-rule-one-report.md), [opentide#3619](https://github.com/opentidehq/opentide/issues/3619)). Breaking: a block that sets `report` no longer validates.

- `report` is removed from the block. A block that sets it fails `carbon_black_report_removed`; migration removes the key.
- The report's title is the rule's trimmed `name`, and it holds exactly one IOC, the rule's (`id` `metadata.uuid`, `values` the query). An update replaces `iocs_v2`, `description`, `tags` and `severity`: no merged tags, no severity that only rises.
- Two rules that would deploy to one report (same trimmed `name`, same watchlist, a tenant both reach) fail `carbon_black_report_collision`.
- Reports shared before 1.4: a deploy takes the rule's IOC out of every other report of the watchlist that holds it, and deletes a report it leaves empty (warnings `report_ioc_removed`, `report_auto_deleted`).
- A report the watchlist refuses after its create is deleted again; when that fails, the failure names its id ([opentide#3682](https://github.com/opentidehq/opentide/issues/3682)).
- Drift: a foreign IOC in the rule's report is `drifted`. Fixtures: `fixtures/invalid/rule-carbon-black-report.yaml`; in `fixtures/drift/carbon_black_cloud/`, the shared-report cases are replaced by foreign-IOC cases (`another_ioc_*`, `disabled_report_holds_another_ioc`, `ioc_member_set_on_the_tenant`), copied from opentide#3920.

## drift 1.12

- Carbon Black Cloud's shared-report deploy defect is fixed: reports are no longer shared (platform-carbon-black-cloud 1.4).

## platform-splunk 1.4

- From a live Splunk Enterprise 10.6.1.1 run of `opentide drift`: every setting the compile can emit has a default when the block omits it, restored where the tenant holds another non-empty value; `actions` is compared as a set.
- An enabled action's omitted parameter holds the tenant's `alert_actions` value (not `action.email.to`).
- The order of an update's two requests.
- Only Splunk's `Could not find object` 404 means not there: a `DELETION` of it is `skipped`; any other 404 is the route.
- The words Splunk stores as `1` or `0` in a text setting, and only those, equal a held boolean.

## drift 1.11

- Splunk's omitted-settings deploy defect is fixed; the members it leaves to the tenant are named in splunk-1.0 1.4.

## platform-elastic 1.6

- From a live Kibana 9.3.0 run of `opentide drift`: each action's `uuid`, and the default `frequency` of an action sent without one, are Kibana's, not drift. Recorded fixtures (`recorded_*`).
- Write-back of `severity` and `risk_score`: both when the block sets `risk`, as one alert level when it does not.
- A `DELETION` answered with Kibana's rule-not-found is `skipped`, already gone; a route 404 fails the rule.

## platform-graylog 1.3

- From a live Graylog 7.2.2 run of `opentide drift`: an aggregation's `config.event_limit: 0` and a `field_spec` provider's `exclude_empty_fields: true` are Graylog's defaults, in sync only when not sent and held at that value. Recorded fixtures (`recorded_*`).

## platform-harfanglab 1.9

- A `DELETE` answered with a 404 whose JSON has a string `detail` is `skipped`, already gone; any other 404 fails the rule.

## backtest 1.12

- A cut read under a `<`, `<=`, `==` or `!=` trigger is no bound: `incomplete` whatever its count, never a base for `max_increase` or `grandfathered`.

## backtest 1.11

- An Elastic run reads `[t − lookback, t]`, its end instant included (Kibana's `lte`); a replay does the same.

## backtest 1.10

- A rule whose whole output does not count as an alert is `skipped` (`not_counted`): nothing is sent or gated.
- The note `retention_unknown`: a retention asked for could not be read, so the window is not clipped.
- A Splunk rule with no `trigger.type` is one notable per run that returns a result (Splunk's default digest mode).

## backtest 1.9

- A `[tenants.backtest]` credential is not assumed read-only: the native plan is tried, and a privilege refusal falls back to replay or estimate, or `unsupported` where the rule has no replay; never `unreachable` when no search was refused.

## backtest 1.8

Clarifications from the implementation reviews of opentide#3772 (the SDK's errors), #3773 (calibration), #3779 (retired tenants) and #3780 (`--samples`):

- A tenant that a platform block's `tenants` list no longer names, while the block stays, is `skipped` (`retired`), like the tenants of a removed block.
- An SDK names a Datadog job that may remain on the error it raises (`jobs`, with `job_may_remain`), as well as on standard error. A report still never names one.
- `--samples N` keeps at most 20 grouping keys, counted exactly. A cached measurement that holds them is written readable by its owner only.
- Calibration takes the version in force at an instant from the last first-parent commit at or before it, by commit time. A history that does not reach the window's start gives `history_unavailable`. The absolute error is |backtest − real| ÷ max(real, 1), with percentiles interpolated linearly between ranks.
- No fixture's expected result changes.

## backtest 1.7

Clarifications from the final implementation review of opentide#3764 (zone-aware schedules):

- A cron hour step that selects only one hour (`2/24`) fires once a day, so it is fixed to a local hour.
- No recurrence run's local time is before `schedule.start`'s, also where the start falls in a repeated or skipped time.
- An `HOURLY`, `MINUTELY` or `SECONDLY` recurrence with `INTERVAL` over 1 counts its steps in local time. Where the zone changes its offset between the day before `schedule.start` and the window's end, the rule is `unsupported` on that tenant, and the result names the schedule, the zone and the first change. `INTERVAL=1` and every cron are modelled.
- No fixture's expected result changes.

## backtest 1.6

Clarification from the second implementation review of opentide#3764 (zone-aware schedules):

- A cron schedule fires several times a day when its hour field is `*`, has a step (`*/2`, `0/2`, `0-23/2`) or selects all 24 hours; a list or range short of all 24 hours is fixed to a local hour.
- `BYHOUR` on any frequency, `HOURLY`, `MINUTELY` and `SECONDLY` included, is fixed to a local hour: once at the first of a repeated time.
- An `HOURLY` recurrence without `BYMINUTE` or `BYSECOND`, or a `MINUTELY` one without `BYSECOND`, takes the missing field from `schedule.start`'s local clock, as RFC 5545 takes it from `DTSTART`.
- No fixture's expected result changes.

## backtest 1.5

Clarifications from the implementation reviews of opentide#3764 (zone-aware schedules) and opentide#3762 (the run path):

- A run time is a real instant and its window is absolute, whatever the zone.
- Where a zone's clock changes, a schedule that fires several times a day fires at every real instant whose local time matches (twice in a repeated hour, never in a skipped one); a schedule fixed to a local hour fires once, at the first of a repeated time, and a skipped time moves forward by the gap's length. Unverified, and the plan says so for a zone other than UTC.
- A change that removes a platform block reports each tenant of that block `skipped` (`retired`), never leaves it out.
- No fixture's expected result changes.

## backtest 1.4

From the implementation review of opentide#3755 (Datadog historical jobs):

- Under `native_jobs`, a backtest MUST cancel and delete every job it creates, whatever ends the run (an error, the `timeout`, an interrupt, a cut create request).
- A job is named so that one whose create got no readable answer can be found by a read and deleted; such a create is never resent except after a `429`.
- New note `job_may_remain`: a job the backtest could not confirm deleted. The job is named on standard error, never in a report.
- No fixture's expected result changes.

## drift 1.10

- A write-back the validate gate refuses leaves its `write_back` fixes `not_attempted` with a `reason_code` such as `write_back_invalid`, not `planned`; the findings the gate blames name the diagnostics in `reason`. A dry run marks them the same way.
- The objects a deploy sends, which the allow-list checks, are those its own plan sends to its tenant, as its dry run would list them.
- `not_attempted` wins over `not_expressible` for a partly expressible finding whose write-back the gate refuses; `reason` still names the refused fields and `files` what would have been written.

## drift 1.9

- Reverse fixtures may be `{field, held, refused}`, where `refused` is opentide's `reason_code` and nothing is written; optional `index` (the held path's array indexes) and `variant` (the rule shape, listed in each platform's README).
- `text` is what the reverse mapping writes for `held`, and compiles back to a value equal to `held` under the field's comparison.
- Fix rows gain `reason_code` (stable `snake_case`, implementation-defined and documented) and `reason` for `not_expressible`, `reported`, `failed` and `not_attempted`; a refused field at a path marked `secrets` is counted, never named.
- A partly expressible finding writes what it can and is `not_expressible`; a failed write is `failed`. Two findings writing one field differently are both `not_expressible`, not `conflict`, and still write their other fields.
- A run that fixes in both directions applies the write-back first and deploys from what it leaves. When the write-back is not applied (the validate gate refuses it or any write fails), no deploy starts.
- Fix rows gain `result: not_attempted` for a tenant-direction deploy that did not start: the write-back was not applied, or the deploy would send another object (a Falco macro a rule names) that the run did not find in sync, in flight, sent by another of its deploys or written back whole, including one `--kind` left out. It makes the run `drift_unresolved` and never `drift_fix_failed`.
- Reverse fixtures' `refused` is checked as `snake_case`, and `variant` against the README's `Variants:` line.

## backtest 1.3

From the implementation review of opentide#3689 (the `backtest.toml` model):

- `daily_mean` and `max_increase` are finite numbers: TOML's `inf`, `-inf` and `nan` are `backtest_invalid_value`. No budget could mean them; the reference validator accepted them.
- The reference validator rejects a blank `name` (`" "`), as the spec's `backtest_invalid_value` row already said.
- No fixture's expected result changes.

## backtest 1.2

Clarifications found by the implementation review of opentide#3687 (the simulator), where a platform's documentation leaves the order open:

- `daily` holds UTC days, the first partial, also when the effective window starts inside a day.
- The trigger compares the run's raw row count; for a per-group unit, each group's own count.
- Whole-rule suppression is decided per run, per-group suppression per alert; a window ends exactly at its start plus `duration`; a suppressed alert never extends it; a folded alert passes the next run's suppression.
- Deduplication by document marks a document seen when it raises an alert, so one dropped by a per-run cap may alert in a later overlapping run.
- A Splunk result without a throttling field is one group of the empty value (unverified).
- No valid file changes meaning, and no fixture's expected result changes.

## backtest 1.1

- A base with no counts (`unreachable` or `unsupported`) is no base: `max_increase` is not checked against it, as grandfathering already ignored it.
- A lower-bound base still feeds `max_increase`; the rise it gives can only be overstated, so the check stays fail-closed.
- The base is measured over the head's window.
- No valid file changes meaning and no fixture's expected result changes. Found by the implementation review of opentide#3686.

## drift 1.8, workspace 1.14, configuration 1.4

- The nightly drift job holds one environment's credentials and one deploy lock, so it runs one strategy:
  - `RELEASE` is production (GitLab `resource_group: opentide-production`) and `PREVIEW` is staging (`opentide-staging`; GitHub `environment: staging`).
  - `setup ci --drift-strategy all` is a usage error; `opentide drift --strategy all` still works by hand.
  - The strategy is fixed at generation: no manual-run input or schedule variable changes it.
- GitHub's job waits, in either scope, for `deploy_production` on the default branch and `deploy_staging` on any branch. GitLab uses `staging/drift` with `action: access`; Azure uses the matching environment's Exclusive Lock.
- The CI jobs table gains `deploy_staging` and its lock.
- A tenant that accepts both strategies is written by two deploy jobs with different locks; this is a stated gap (opentide#3680).
- A GitLab drift pipeline run by hand runs no other job.
- The fix pull request never touches `.opentide/inflight/`.
- `--no-drift-fix-pr` turns a recorded `--drift-fix-pr` off on a regenerate.
- Clarified: `opentide drift --platform` repeats, as the synopsis showed; the job passes one per `--drift-platform`.

## drift 1.7

- Neither `drift.policy::1.0` nor `drift fix` has shipped, so the tightenings below need no new contract.
- The drift policy:
  - `platform` is a registry identifier. A kind of one platform narrowed to another is `drift_policy_invalid` (1.6 accepted a rule that could never match).
  - An empty `platform`, `tenant` or `fields`, and the root path as a pattern, are invalid.
  - A file that does not read is `drift_policy_invalid`. Faults name the file, line and column; an overlap names both rules.
- Layering: `drift.toml` merges like any configuration file. The parent instance comes last and wins, and arrays replace. Each layer's file passes every check on its own.
- A `fields` rule never matches a finding with no field. A large `inflight_max_age` must not overflow.
- `drift fix`:
  - `data.fixes` holds one entry per `drifted`, `missing`, `lingering` or `not_deployed` finding; 1.6 said one per finding.
  - `--to report` gives `direction: null`, `action: report`, `result: reported`, and `--only` with it is a usage error.
  - `--to` keeps `inflight_max_age`, and still stops on an invalid policy.
- The write-back's validation reads exactly what `validate` would read after the write; an overlay qualifies.

## validation 1.30

- [Drift policy](specs/validation.md#drift-policy): validation checks `drift.toml` in every layer and reports `drift_policy_invalid`.

## objective 1.1 (normative)

- [RFC 0011](rfcs/0011-signal-reuse.md) is accepted and `objective::1.1` is normative. A signal entry is a definition or a `reuse` binding of a definition on another objective in the workspace.
- A dangling binding is `invalid_ref`, and a signal definition UUID used twice (or equal to an object's `metadata.uuid`) is `duplicate_id` from `id-uniqueness`, reported after the first in index order. The draft codes `unresolved_signal` and `duplicate_signal_uuid` never shipped and are retired.
- An entry gets one code, in a fixed order; UUIDs compare without regard to case; on 1.1 a definition's `parent` must be a definition in the library; bindings resolve against the full index in narrow runs and honour inflight shards; editors complete, hover and navigate signal UUIDs from the live index; the forward migration rewrites only `metadata.schema`.
- Index order is families `threat`, `objective`, `rule`, then paths in byte order, then `metadata.uuid` before definitions; a UUID resolves to its first occurrence. `self_signal` means the objective also defines the UUID, whoever owns it. A definition's codes are independent; on 1.1 its `uuid` must be UUIDv4 (`invalid_uuid`, check `uuid-format`). The library is the first occurrence of each definition UUID: a later duplicate is `duplicate_id` only and adds nothing. An unknown key on a binding is the model's unknown-key error in `signal_entry_mixed`'s place.
- Indirect coverage: each indirect objective has one reason (`owns` when it owns a signal in S, else `shares`) and lists `S ∩ effective_signals` as its via-signals.
- `fixtures/cross-object/signal-reuse/`: two workspaces with hand-written expected diagnostics, coverage, implementing rules and MISP relations; `scripts/test_rfc_0011.py` checks a reference reading of the rules against them.

## validation 1.29

- [Signal bindings](specs/validation.md#signal-bindings): the `objective::1.1` codes (`binding_requires_1_1`, `signal_entry_mixed`, `invalid_uuid`, `invalid_ref`, `self_signal`, `duplicate_signal`, `signal_tlp`, `duplicate_id`), their order, checks and paths.

## misp 1.0

- Every `opentide-relation` value is emitted lowercase, whatever case the source uses. An objective's relation to the owner of a bound signal is emitted without `threats`, and never the objective itself.

## objective 1.0

- A top-level `composition` is an unknown key, as opentide has reported since 0.21; the composition is `objective.composition`. The fixtures drop the root copy.

## objective 1.0, rule 1.0, rule 1.1

- History rows: `objective::1.1` is normative. No field change.

## backtest 1.0

- New spec from accepted [RFC 0023](rfcs/0023-backtesting-and-alert-budgets.md) (revision 3): `opentide backtest` counts the alerts a rule would have raised on each tenant it deploys to, over whole UTC days, and checks them against alert budgets in `backtest.toml` (`backtest.policy::1.0`): one `[budget]`, `[[overrides]]` in file order, expiring `[[exceptions]]`. The bundled file fails nothing; `breach = "error"` turns on a fail-closed gate. Statuses, levels, exit codes, fidelity (`native`, `replayed`, `estimated`), lower bounds, the command's output, the CI step, safety, calibration, and each platform's target fidelity.

## configuration 1.3

- `backtest.toml` joins the overridable files; its `[[overrides]]` and `[[exceptions]]` merge by `name`; `[tenants.backtest]` in platform files.

## platforms 1.22

- The `backtest` column names each platform's fidelity (`native`, `replayed`, `estimated`); HarfangLab, Sysdig and Bitdefender are `unsupported`.

## platforms 1.21

- A `backtest` column in the capability matrix, `no` for every platform until its backtester lands; target fidelities in the note.

## validation 1.28

- Validation checks `backtest.toml` and reports the `backtest_*` codes.

## drift 1.6

- Read-back conformance fixtures for every platform with a read-back are in `fixtures/drift/<platform>/` (synthetic, copied from opentide at a named commit, with the three Sysdig kinds).
- `expected/<case>.json` is `{state, differences}`: `state` is a States value, and `differences` is non-empty exactly when `state` is `drifted`. It replaces `{in_sync, differences}`. The Sysdig layouts (rule, Falco definition, policy name, membership as an array of findings) are described in Fixtures.

## drift 1.5

- The read endpoints table links the Sentinel, Datadog and Bitdefender read-backs, now stated in their platform specs, and notes each one. No requirement changes.

## platforms 1.20

- The Drift note: Sentinel, Datadog and Bitdefender join the read-backs stated in their platform specs, implemented but not qualified; the note lists every platform. Every `drift` capability stays `no`.

## platform-sentinel 1.4

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (Sentinel); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-datadog 1.4

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (Datadog); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-bitdefender 1.6

- Drift read-back: the listing endpoint, the not-found rule, the shape of the answer, the disable and delete expectations, and what is unverified (Bitdefender); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-sentinel-one 1.2

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (SentinelOne); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-sysdig 1.18

- Drift read-back: each kind's endpoint (`rule`, `sysdig_falco_definition`, `sysdig_policy_membership`, `sysdig_policy_name`), the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified; fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4). In sync is "the tenant holds what the repository defines" (drift 1.3), no longer "the next deploy would send it nothing".

## sysdig-falco 1.0 (draft rev. 5)

- Drift: the read's not-found signal, linked to the read-back in sysdig-1.1.

## platforms 1.19

- The Drift note: Sysdig's read-backs are stated, implemented but not qualified.

## drift 1.4

- Two requirements: the verdict and its explanation agree: on every parity fixture a rule is `drifted` exactly when a difference is listed, and at run time a rejection with no profile field stays `drifted` with no difference, noted `no_field_identified`; a `404` is `missing` only when the answer identifies the rule, any other `404` is `not_reached`, and uncertain is never `in_sync`.
- A deletion's expectation is what the platform's deletion leaves: Google SecOps `deletion = archive` expects the archived rule (a live one is `lingering`); `deletion = delete` expects none.
- Deploy defects: Splunk send-time cron fixed (opentide#3607); new Splunk row (omitted typed settings restored in part, opentide#3612; removed settings open, opentide#3610); Elastic #3600 fixed (opentide#3611); new Carbon Black Cloud row, open (opentide#3619). The read endpoints table follows the platform specs.

## platforms 1.18

- The Drift note: nine read-backs are implemented but not qualified, because no tenant answer has been recorded. Every `drift` capability stays `no`.

## platform-microsoft-defender 1.8

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (Microsoft Defender); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-splunk 1.3

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (Splunk); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-exabeam 1.1

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (Exabeam); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-crowdstrike 1.3

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (CrowdStrike); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-harfanglab 1.8

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (HarfangLab); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-graylog 1.2

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (Graylog); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-carbon-black-cloud 1.3

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (Carbon Black Cloud); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-google-secops 1.5

- Drift read-back: the endpoint, the not-found signal, the shape of the answer, the disable and delete expectations, and what is unverified (Google SecOps); fixtures synthetic, `drift` stays `no` ([drift](specs/drift.md) 1.4).

## platform-elastic 1.5

- The comparison is fixed (opentide#3611): omitted block keys must be empty or Kibana's documented default; `required_fields[].ecs` is ignored; a top-level `false` is not empty.

## drift 1.3

- Drift is a point-in-time check, independent of any deploy: an object is in sync when the tenant holds what the repository defines. The verdict is the platform's unchanged check, a pure function that a deploy skipping unchanged writes must also use; six deploys that never read before writing no longer leave their platforms `unsupported`.
- From the independent review: a field a merge-update cannot clear is still drift; a disable expects what the platform's disable leaves; Sysdig membership under `DISABLEMENT`; placeholders inside strings and send-time values; `enabled` is not a 1:1 write-back; `autoDisabled` at its own member; `401`/`403` and a route `404` are `not_reached`; `--allow-drift` and `--to report` never pass an incomplete run; a `passed` run says how many were not compared; `--only` lists the rest as `excluded`; a fix never creates a `not_deployed` rule; `compiled/<name>.json` fixtures; a read-back is stated in its platform spec before `drift` is `yes`. Deploy verification is out of scope (specifications#172).

## platform-elastic 1.4

- A comparison follows drift 1.3: a key the block can set and omits must be empty or Kibana's default; the preserved fields without their table are the tenant's. Open in opentide#3600.

## platform-datadog 1.3

- What is left to the tenant is stated as a rule; no behaviour change.

## workspace 1.13

- Drift job step 6: `--only repository` lists the rest as `excluded`; `drift_unresolved` keeps the pull request without failing the job.

## deployment 1.10

- Relationships follow drift 1.3: the unchanged check models this deploy's write.

## platforms 1.17

- The Drift note follows drift 1.3.

## drift 1.2

- Paths: an empty key is written `\e`, valid only as a whole key, so it never prints as the root path; a string that follows none of the rules is not a path.

## drift 1.1

- `--allow-drift`'s exit 0 carries no `failure` (the JSON envelope has `failure` exactly when the exit code is not 0); `drift_found` stays the code of exit 1.

## drift 1.0

- First normative spec, [specs/drift.md](specs/drift.md) ([RFC 0024](rfcs/0024-drift-detection.md), [#123](https://github.com/opentidehq/specifications/issues/123)). `opentide drift` reads each deployed object back and reports every difference; it never writes. An object is `in_sync` exactly when the next deploy would send it nothing, and for a rule the verdict is the platform's own deploy check, called; a profile only explains it. States `in_sync`, `inflight`, `drifted`, `missing`, `lingering`, `not_deployed`, `unreadable`, `not_reached`, `unsupported`. Inflight reconciliation on `PREVIEW` tenants, with `stale_inflight` and `inflight_max_age`. Exit codes `drift_found`, `drift_incomplete`, `drift_policy_invalid`, and the `--json` and Markdown report. Redaction and read-only by construction. Object kinds `rule`, `sysdig_falco_definition`, `sysdig_policy_membership`, `sysdig_policy_name`. Directions `tenant` and `repository`, and the drift policy `.opentide/configurations/drift.toml` (`drift.policy::1.0`). `opentide drift fix` (a dry run unless `--yes`) with `drift_unresolved`, `drift_fix_failed`, `drift_fix_invalid`, `planned` and `data.fixes`. A platform's `drift` capability is `yes` only once its read-back and parity fixtures land and its deploy defects are fixed. Fixtures under `fixtures/drift/`, checked by `scripts/test_rfc_0024.py`.

## versioning 1.1

- Every supported schema revision works for validation, deployment, documentation, export, query checks, promotion, sharing, and editor validation. A missing schema is an error. Migration is explicit and does not change `metadata.version` ([specifications#27](https://github.com/opentidehq/specifications/pull/27); implementation gap: [opentide#394](https://github.com/opentidehq/opentide/issues/394)).

## versioning 1.0

- Initial normative spec bootstrapped from opentide `SCHEMA_REVISION.md`.

## metadata 1.2

- Optional `metadata.reviewed` on `rule::1.1` only ([RFC 0008](rfcs/0008-rule-reviewed-date.md)). `rule::1.0`, `threat::1.0`, and `objective::1.0` reject the field.

## metadata 1.1

- Optional `metadata.pap` ([RFC 0005](rfcs/0005-sharing-system.md)). `metadata.organisation.uuid` is the default sharing publishing organisation.

## metadata 1.0

- Initial normative spec bootstrapped from opentide `models/metadata.py`.

## threat 1.0

- Bump `threat.mitre_attack` pin to `att&ck::1.2` (ATT&CK 20.0). Additive minor; `att&ck::1.1` keys are unaffected ([opentide#568](https://github.com/opentidehq/opentide/issues/568)).
- Correct `threat.surface` to stage-scoped values (`<stage>::<key>`, e.g. `OS::Windows::Desktop`). The vocabulary groups keys under stages and the same key name is defined under two of them — `VPN`, `VPN::OpenVPN`, `VPN::WireGuard`, `Wireless` and `Industrial` are each both `Infrastructure` and `Protocol` — so a bare key name was ambiguous and those five values were unreachable. The prior description asserting values "are not prefixed with the stage id" was wrong and is corrected in place; no vocabulary version bump, as `surface::1.0` key names are unchanged and only the authored encoding is corrected.
- Bump `threat.actors.name` pin to `actors::1.1`. The 220 galaxy clusters added at `actors::1.1` were present in the vocabulary but unreachable behind the `actors::1.0` pin, so a correctly-authored MISP cluster UUID was reported as an unknown vocabulary value. Additive minor; `actors::1.0` keys are unaffected.
- Correct `threat.impact` and `threat.leverage` to non-empty `list[string]`; semicolon-packed strings are invalid and MUST NOT collapse to the first token ([#12](https://github.com/opentidehq/specifications/issues/12)).
- Correct `threat.actors` to `list[ThreatActor]` with scoped `name`; pin path is `threat.actors.name` ([#11](https://github.com/opentidehq/specifications/issues/11)).
- Initial normative spec bootstrapped from opentide `models/threat.py`.

## visibility 1.2

- The Defender KQL system is `microsoft_defender`, the platform that replaces the removed `defender_for_endpoint` ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)). `schema_id` stays `visibility::1.0`.

## visibility 1.1

- Under `sentinel`, an unknown, undeclared KQL name that is a near miss of a declared or catalog table (equal once case, `_`, `-` and whitespace are ignored, or one edit away, two for names of eight characters or more; not `_CL`) is the error `kql_table_misspelt`, suggesting the table; it was the `kql_unknown_table` warning ([opentide#1818](https://github.com/opentidehq/opentide/pull/1818)). `schema_id` stays `visibility::1.0`.

## visibility 1.0

- First normative spec, [specs/visibility.md](specs/visibility.md) ([RFC 0013](rfcs/0013-visibility-logsource-is-a-dataset.md), [#63](https://github.com/opentidehq/specifications/issues/63)). A `[[logsources]]` entry's `name` is its dataset (KQL table, Splunk sourcetype, Elastic index pattern), and it may list `columns` as a table keyed by column name (`type`, optional `description`), which the query checks use like the columns of a table they ship. The opentide 0.20.0 keys (`tables`, `indexes`, `sourcetypes`, `macros`, `indices`, `data_views`, `ecs`) now fail validation; `schema_id` stays `visibility::1.0`. Also normative: an undeclared name the implementation does not know keeps `kql_unknown_table` at its profile's severity, and under opt-in a KQL name is checked whatever its case. Fixtures under `fixtures/visibility/`. Corrected 2026-11-03, before release, from a draft with singular dataset keys per system ([#64](https://github.com/opentidehq/specifications/pull/64)).

## sysdig-falco 1.0

- Draft rev. 4: the kind `sysdig_falco_definition` for [drift](specs/drift.md): its key, in sync, read, and reverse mapping (`condition` and `items` only) ([RFC 0024](rfcs/0024-drift-detection.md)).
- Draft rev. 3: the entries move into the Sysdig platform file, the top-level `[[macros]]` and `[[lists]]` of `.opentide/configurations/platforms/sysdig.toml`, with the same keys, codes, resolution, deploy, and state. A separate `platforms/sysdig-falco.toml` (revisions 1 and 2, opentide 1.3.0) is refused with `sysdig_falco_file_moved` and never read (opentidehq/opentide#3560).
- Draft rev. 2: offline, `sysdig_falco_base_missing` and `sysdig_falco_name_taken` are an error on a tenant with a committed snapshot and a warning on one without, as `falco_unknown_macro`; deploy preflight stays an error.
- The deploy rows are applied: sysdig-1.1 1.14, deployment-state 1.16 (the state file), deployment 1.7 (`--retire-definitions`), workspace 1.10, and validation 1.27.
- Draft ([specs/platforms/sysdig-falco-1.0.md](specs/platforms/sysdig-falco-1.0.md), [RFC 0029](rfcs/0029-falco-definitions.md) rewritten; opentidehq/opentide#3457, #3493): an organisation's Falco macros and lists per Sysdig tenant, `[[lists]]` and `[[macros]]` with `name`, `tenants` (required), `description`, `items` or `condition`, `append`, and `enabled`. Configuration codes `sysdig_falco_config`, `sysdig_falco_tenant`, `sysdig_falco_duplicate`, `falco_definition_name`, `falco_append_condition`, `falco_definition_cycle`. Resolution per tenant; deploy keyed per tenant by (kind, name, append) in `.opentide/states/sysdig-falco/<tenant>.json`. TOML fixtures under `fixtures/platforms/sysdig-falco/`; the request goldens are renamed `sysdig-falco-*.api.json`.

## falco 1.0

- **Withdrawn** before any release, by the user's decision: Falco macros and lists are Sysdig configuration, `[[macros]]` and `[[lists]]` in `.opentide/configurations/platforms/sysdig-falco.toml` ([sysdig-falco-1.0](specs/platforms/sysdig-falco-1.0.md)). `status: deprecated`; the family, its fixtures, and its pin table are removed.
- Draft rev. 5: resolution through the workspace's definitions is applied in sysdig-1.1 1.12, with its implementation (opentidehq/opentide#3493). A definition deploys to a tenant when it is enabled, its status's strategy deploys, and its `tenants` include it. Resolution runs per reached tenant; a base that does not deploy to a tenant leaves the name to its snapshot; an append alone defines no name; appends join after their base in file-path order.
- Draft rev. 4: RFC 0029's rows that opentidehq/opentide#3513 implements are applied in workspace 1.8, validation 1.25, and sysdig-1.1 1.11 (row (d), the snapshot's per-name ids). Resolution through the workspace's definitions follows with its implementation. Still draft: the deploy rows wait for the definitions' deploy.
- From the write probes on a tenant ([RFC 0029](rfcs/0029-falco-definitions.md), F10 to F16): Sysdig does not check a definition's `version` and the last writer wins, so the binding records `version` and write safety compares it before and after a `PUT` (`sysdig_falco_changed`, a warning, and `sysdig_falco_overwritten` on read-back); names are immutable; an append with no base and a second base of a name are refused, and those messages map to their codes; Sysdig does not validate a macro's fields, so the engine's offline check is required; deleting a list named inside a value list succeeds and takes its appends (macros not probed), which is why a base is never deleted automatically. Questions 1 to 4 settled.
- Draft object family `falco::1.0` ([specs/objects/falco-1.0.md](specs/objects/falco-1.0.md), [RFC 0029](rfcs/0029-falco-definitions.md), [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457)): an organisation's own Falco macro or list, a base or an append (Sysdig's `user_known_*` and `user_expected_*` hooks included), deployed to Sysdig through `/api/secure/falco/macros` and `/api/secure/falco/lists` with each entry id in deployment state. Definitions deploy before the rules that name them; an append is deleted with its object, and a base is only retired on request (`deploy --retire-definitions`), after checks; validation resolves the workspace's definitions before the snapshot, whose `macros.json` and `lists.json` gain `ids`, `appends`, and `managed` on acceptance. Four constraint codes with five invalid fixtures; three valid fixtures and three request goldens.

## objective 1.1

- `objective.mitre_attack` is pinned to `att&ck::1.2` (ATT&CK 20.0), as in `objective::1.0` ([opentide#568](https://github.com/opentidehq/opentide/issues/568)).
- Draft schema `objective::1.1` ([RFC 0011](rfcs/0011-signal-reuse.md)). A signal entry may be a definition or `reuse: <signal-uuid>`, binding a signal defined on another objective already in the repository. `objective::1.0` stays normative for definition-only objectives and is not deprecated.

## objective 1.0

- Bump `objective.mitre_attack` pin to `att&ck::1.2` (ATT&CK 20.0). Additive minor; `att&ck::1.1` keys are unaffected ([opentide#568](https://github.com/opentidehq/opentide/issues/568)).
- Rules reference an objective, or a signal defined under it, through `detection_model`.
- Signal bindings are `objective::1.1`. Field tables unchanged ([RFC 0011](rfcs/0011-signal-reuse.md)).
- `objective.signals[].effort` is an integer implementation-effort score from 1 to 10 and is no longer pinned to the `efforts` vocabulary. The type said integer while the pin named four string categories, so no authored value could satisfy both ([#42](https://github.com/opentidehq/specifications/issues/42)).
- `objective.signals[].entities` is stage-scoped: an authored value is `<stage>::<key>` (`Host::Process`). Seven of the 28 keys are defined under two stages, so the bare key name could not tell a host account from a cloud account and seven values were unreachable. Stage ids are capitalised to `Host`, `Network`, `Cloud`. No key changes, so `signal.entities::1.0` is unaffected ([RFC 0005](rfcs/0005-scoped-signal-entities.md)).
- Initial normative spec bootstrapped from opentide `models/objective.py`.

## rule 1.1

- A write-back by drift fix is an edit of the object: `metadata.modified` and `metadata.version` change as any edit's do ([RFC 0024](rfcs/0024-drift-detection.md)). Additive; `schema_id` stays `rule::1.1`.
- `configurations.datadog` (`DatadogConfig`, `platform::datadog::1.0`, [specs/platforms/datadog-1.0.md](specs/platforms/datadog-1.0.md)) is added, and a `system: datadog` hunt is in the Datadog search syntax ([RFC 0022](rfcs/0022-datadog-cloud-siem-platform.md)). Additive; `schema_id` stays `rule::1.1`.
- `configurations.microsoft_defender` (`MicrosoftDefenderConfig`, `platform::microsoft_defender::1.0`, [specs/platforms/microsoft-defender-1.0.md](specs/platforms/microsoft-defender-1.0.md)) replaces `configurations.defender_for_endpoint`, which is removed and is now an unknown key ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)). `schema_id` stays `rule::1.1`.
- `configurations.exabeam` (`ExabeamConfig`, `platform::exabeam::1.0`, [specs/platforms/exabeam-1.0.md](specs/platforms/exabeam-1.0.md)) is added, and a `system: exabeam` hunt is in the Exabeam Query Language ([RFC 0018](rfcs/0018-exabeam-platform.md)). Additive; `schema_id` stays `rule::1.1`.
- `configurations.google_secops` (`GoogleSecopsConfig`, `platform::google_secops::1.0`, [specs/platforms/google-secops-1.0.md](specs/platforms/google-secops-1.0.md)) is added ([RFC 0019](rfcs/0019-google-secops-yara-l.md)). A hunt with `system: google_secops` is a YARA-L search. Additive; `schema_id` stays `rule::1.1`. New fixture `fixtures/valid/rule-google-secops-spray-1.0.yaml`.
- `configurations.graylog` (`GraylogConfig`, `platform::graylog::1.0`, [specs/platforms/graylog-1.0.md](specs/platforms/graylog-1.0.md)) is added ([RFC 0017](rfcs/0017-graylog-platform.md)). Additive; `schema_id` stays `rule::1.1`.
- `configurations.bitdefender` (`BitdefenderConfig`, `platform::bitdefender::1.0`, [specs/platforms/bitdefender-1.0.md](specs/platforms/bitdefender-1.0.md)) is added ([RFC 0016](rfcs/0016-bitdefender-gravityzone-platform.md)). Additive; `schema_id` stays `rule::1.1`.
- `configurations.sysdig` (`SysdigConfig`, `platform::sysdig::1.0`, [specs/platforms/sysdig-1.0.md](specs/platforms/sysdig-1.0.md)) is added ([RFC 0014](rfcs/0014-sysdig-falco-platform.md)). Additive; `schema_id` stays `rule::1.1`.
- Optional `response.procedure.searches[].language`, so an Elastic hunt can say which language its `query` is in: `kuery`, `lucene`, `eql`, or `esql`, the names elastic-1.0 uses. It is set only with `system: elastic`; every other system implies its language. Omitted means unknown and not analysed, as before ([specifications#58](https://github.com/opentidehq/specifications/issues/58)). Additive; `schema_id` stays `rule::1.1`. New fixtures `fixtures/valid/rule-1.1-search-language.yaml` (an ES|QL hunt) and `fixtures/invalid/rule-search-language.yaml`.
- Correct the `severity` pin to `alert_severity::1.0`. The normative text, the default (`Informational`) and every rule fixture already used alert labels, but the pin named `severity::1.0`, the Threat Severity incident scale, so a conforming rule failed validation. Corrected in place, as the pin disagreed with this spec rather than the spec changing; threats keep `severity::1.0`.
- Bump `techniques` pin to `att&ck::1.2` (ATT&CK 20.0). Additive minor; `att&ck::1.1` keys are unaffected ([opentide#568](https://github.com/opentidehq/opentide/issues/568)).
- `configurations.elastic` (`ElasticConfig`, `platform::elastic::1.0`) is added ([RFC 0007](rfcs/0007-elastic-security-platform.md)). Additive; `schema_id` stays `rule::1.1`.
- Correct `detection_model`: it references an objective UUID or the UUID of any signal defined under an objective. Both are referenceable by design; a signal reference implements that signal, and its owning objective is the rule's objective. The objective-only wording was wrong. New fixture `fixtures/cross-object/rule-references-signal.yaml`.
- `detection_model` may name `objective::1.0` or `objective::1.1`. Indirect coverage comes from `reuse` ([RFC 0011](rfcs/0011-signal-reuse.md)).
- Minor MDR revision `rule::1.1` with optional `metadata.reviewed` ([RFC 0008](rfcs/0008-rule-reviewed-date.md)). `rule::1.0` remains normative. A consumer treats `rule::1.0`, a missing `reviewed`, or a `reviewed` instant older than a supplied window as unreviewed.

## rule 1.0

- A write-back by drift fix is an edit of the object: `metadata.modified` and `metadata.version` change as any edit's do ([RFC 0024](rfcs/0024-drift-detection.md)). Additive; `schema_id` stays `rule::1.0`.
- `configurations.datadog` (`DatadogConfig`, `platform::datadog::1.0`, [specs/platforms/datadog-1.0.md](specs/platforms/datadog-1.0.md)) is added, and a `system: datadog` hunt is in the Datadog search syntax ([RFC 0022](rfcs/0022-datadog-cloud-siem-platform.md)). Additive; `schema_id` stays `rule::1.0`.
- `configurations.microsoft_defender` (`MicrosoftDefenderConfig`, `platform::microsoft_defender::1.0`, [specs/platforms/microsoft-defender-1.0.md](specs/platforms/microsoft-defender-1.0.md)) replaces `configurations.defender_for_endpoint`, which is removed and is now an unknown key ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)). `schema_id` stays `rule::1.0`.
- `configurations.exabeam` (`ExabeamConfig`, `platform::exabeam::1.0`, [specs/platforms/exabeam-1.0.md](specs/platforms/exabeam-1.0.md)) is added, and a `system: exabeam` hunt is in the Exabeam Query Language ([RFC 0018](rfcs/0018-exabeam-platform.md)). Additive; `schema_id` stays `rule::1.0`.
- `configurations.google_secops` (`GoogleSecopsConfig`, `platform::google_secops::1.0`, [specs/platforms/google-secops-1.0.md](specs/platforms/google-secops-1.0.md)) is added ([RFC 0019](rfcs/0019-google-secops-yara-l.md)). Additive; `schema_id` stays `rule::1.0`.
- `configurations.graylog` (`GraylogConfig`, `platform::graylog::1.0`, [specs/platforms/graylog-1.0.md](specs/platforms/graylog-1.0.md)) is added ([RFC 0017](rfcs/0017-graylog-platform.md)). Additive; `schema_id` stays `rule::1.0`.
- `configurations.bitdefender` (`BitdefenderConfig`, `platform::bitdefender::1.0`, [specs/platforms/bitdefender-1.0.md](specs/platforms/bitdefender-1.0.md)) is added ([RFC 0016](rfcs/0016-bitdefender-gravityzone-platform.md)). Additive; `schema_id` stays `rule::1.0`.
- `configurations.sysdig` (`SysdigConfig`, `platform::sysdig::1.0`, [specs/platforms/sysdig-1.0.md](specs/platforms/sysdig-1.0.md)) is added ([RFC 0014](rfcs/0014-sysdig-falco-platform.md)). Additive; `schema_id` stays `rule::1.0`.
- Optional `response.procedure.searches[].language`, so an Elastic hunt can say which language its `query` is in: `kuery`, `lucene`, `eql`, or `esql`, the names elastic-1.0 uses. It is set only with `system: elastic`; every other system implies its language. Omitted means unknown and not analysed, as before ([specifications#58](https://github.com/opentidehq/specifications/issues/58)). Additive; `schema_id` stays `rule::1.0`. New fixtures `fixtures/valid/rule-1.0-search-language.yaml` (an ES|QL hunt) and `fixtures/invalid/rule-search-language.yaml`.
- Correct the `severity` pin to `alert_severity::1.0`. The normative text, the default (`Informational`) and every rule fixture already used alert labels, but the pin named `severity::1.0`, the Threat Severity incident scale, so a conforming rule failed validation. Corrected in place, as the pin disagreed with this spec rather than the spec changing; threats keep `severity::1.0`.
- Bump `techniques` pin to `att&ck::1.2` (ATT&CK 20.0). Additive minor; `att&ck::1.1` keys are unaffected ([opentide#568](https://github.com/opentidehq/opentide/issues/568)).
- `configurations.elastic` (`ElasticConfig`, `platform::elastic::1.0`) is added ([RFC 0007](rfcs/0007-elastic-security-platform.md)). Additive; every existing rule stays valid and `schema_id` stays `rule::1.0`.
- Correct `detection_model`: it references an objective UUID or the UUID of any signal defined under an objective. Both are referenceable by design; a signal reference implements that signal, and its owning objective is the rule's objective. The objective-only wording was wrong. New fixture `fixtures/cross-object/rule-references-signal.yaml`.
- `detection_model` may name `objective::1.0` or `objective::1.1`. Indirect coverage comes from `reuse` ([RFC 0011](rfcs/0011-signal-reuse.md)).
- Initial normative spec bootstrapped from opentide `models/rule.py` (exemplar template).

## workspace 1.12

- Inflight shards gain a second consumer, drift on tenants that accept `PREVIEW`; the CI jobs table gains `drift`; `.opentide/configurations/drift.toml` joins the configuration files ([RFC 0024](rfcs/0024-drift-detection.md)).

## workspace 1.11

- `platforms/sysdig.toml` holds the Sysdig Falco macros and lists; `platforms/sysdig-falco.toml` is refused (`sysdig_falco_file_moved`).

## workspace 1.10

- `.opentide/states/sysdig-falco/`, the per-tenant state of the Sysdig Falco definitions (deployment-state 1.16).

## workspace 1.9

- The Falco definition family of 1.8 is removed before any release: Falco macros and lists are `.opentide/configurations/platforms/sysdig-falco.toml` ([sysdig-falco-1.0](specs/platforms/sysdig-falco-1.0.md)).

## workspace 1.8

- The optional Falco definition family: `objects/falco-definitions/` (`paths.objects.falco`), `falco.1.0.schema.json`, `falco.1.0.template.yaml` (falco-1.0, draft; opentidehq/opentide#3513).

## workspace 1.7

- `.opentide/catalogs/sysdig/<tenant>/`, the Sysdig tenant snapshot `opentide sync sysdig` writes ([RFC 0028](rfcs/0028-sysdig-live-tenant-corrections.md)).

## workspace 1.6

- The deployment-state directory no longer lists Defender for Endpoint, which is removed; `microsoft_defender` keeps no shard ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)).

## workspace 1.5

- The production deploy job runs `opentide deploy --strategy RELEASE`. opentide 0.17.0 removed deployment plans (`--plan`); the job and its requirements are unchanged.

## workspace 1.4

- `objective.1.1.schema.json` and `objective.1.1.template.yaml` beside the 1.0 artifacts ([RFC 0011](rfcs/0011-signal-reuse.md)).

## workspace 1.3

- An object instance is a YAML file placed directly in its family directory; a file in a subfolder is not an instance and MUST NOT be deployed or shared ([specifications#16](https://github.com/opentidehq/specifications/pull/16), [opentide#312](https://github.com/opentidehq/opentide/issues/312)).

## workspace 1.2

- The production deploy job queues without dropping runs: GitHub Actions has no `concurrency` group, because GitHub cancels a pending run and its commit's diff would never deploy ([specifications#43](https://github.com/opentidehq/specifications/issues/43)).

## workspace 1.1

- `.opentide/states/deployment/` holds committed deployment-state shards ([RFC 0010](rfcs/0010-deployment-external-ids.md)). `.opentide/states/sharing.jsonl` stays a gitignored cache, and `.opentide/states/` is never ignored as a whole.
- The production deploy job (`deploy_production`) serialises, overlays the default branch's deployment state before deploying, and writes it back whenever the deploy started. Staging, pull-request, and merge-request jobs cannot create on Defender for Endpoint, SentinelOne, or CrowdStrike.

## workspace 1.0

- CI stage `share`, written only when setup selects it: `opentide share push --changed` on a push to the default branch ([RFC 0006](rfcs/0006-sharing-ci.md)).
- Client sharing file `sharing.toml`, plus one generated ledger, `.opentide/states/sharing.jsonl`. `preview` writes no files.
- Initial normative spec bootstrapped from opentide `paths.toml`.

## configuration 1.2

- `drift.toml` joins the overridable files, and the pipeline's drift options of `opentide setup ci --drift` are specified ([RFC 0024](rfcs/0024-drift-detection.md)).

## configuration 1.1

- A platform file's `[[modifiers]]` follow the new [modifiers](specs/modifiers.md) spec ([RFC 0026](rfcs/0026-typed-tenant-modifiers.md)).

## modifiers 1.0

- New spec for tenant `[[modifiers]]` ([RFC 0026](rfcs/0026-typed-tenant-modifiers.md), breaking for configuration, no `schema_id` change).
  - A guard, `conditions` (`status`, `tenants`, `flags`, or `default` alone).
  - Typed `set`, `fill`, `prefix`, `suffix` and `unset` tables, whose TOML paths resolve against the block's model.
  - The protected fields `status`, `enabled`, `flags`, `tenants` and `schema`.
  - File order for edits and for modifiers.
  - Per-tenant validation, and the codes `modifier_legacy_syntax`, `modifier_invalid` and `modifier_invalid_block`.
  - The 1.2.0 `modifications` table and its `prefix::`, `suffix::`, `NONE` and `NULL` markers are refused.
  - Written after the implementation ([opentide#2677](https://github.com/opentidehq/opentide/pull/2677)).

## configuration 1.0

- `sharing.toml` is overridable. Its top-level arrays of tables (`[[misp]]`) merge by `name`; every other array still replaces. `sharing/` is not a configuration location.
- Initial normative spec bootstrapped from opentide `core/files.py`.

## vocabulary format 1.0

- `removed` excludes a key from contracts at or above its revision. The key table said "at or below", contradicting Contract resolution (`removed > M.m`); the rule itself is unchanged. Document the `source`, `source_version` and `source_fetched_at` provenance keys that generated vocabularies carry.
- Staged vocabularies state one prefixing rule: a field bound to a staged vocabulary declares `tide.vocab.scoped` and authors `<stage>::<key>`. Records that a key name may itself contain `::`, and that resolution is therefore raw-first; and that scoping triggers no contract revision under RFC 0003.
- Initial normative spec bootstrapped from opentide `vocabulary.schema.json`.

## vocabulary catalog 1.0

- `malapi.vocab.toml` (MalAPI.io, by mrd0x) is removed for licensing reasons: it carries no licence we can find and its source site is down. No object schema has a `malapi` field and no pin names it. opentide 1.0 drops it too ([opentide#1753](https://github.com/opentidehq/opentide/issues/1753)).
- `stakeholders.vocab.toml` is retired. No object schema has a `stakeholders` field and no pin names it, so nothing read it; its keys also carried one organisation's text.
- `alert_severity` is named "Alert Severity" (was "MDR Alert Severity") and its description no longer names an MDR. Display text only: the field, the keys and their versions are unchanged, so `alert_severity::1.0` is unaffected.
- `att&ck` restored to ATT&CK 19.2 at `1.1` and refreshed to ATT&CK 20.0 at `1.2` ([opentide#568](https://github.com/opentidehq/opentide/issues/568)). The canonical copy was ATT&CK v17 with no key at `1.1` while every technique pin named `att&ck::1.1`, so T1685–T1690, T1059.013 and the other v18/v19 techniques were rejected. `1.1` adds 60 keys (the set opentide 0.9.0–0.12.1 shipped) and `1.2` adds 19 (T1696–T1701 and sub-techniques, T1685.007, T1608.007, T1476, T0869.001/.002). 27 IDs that ATT&CK revoked or deprecated (T1562 and its sub-techniques, T1070.001/.002, T1656, T1672, eleven ICS techniques) get `removed = "2.0"`, so they still resolve under every `att&ck::1.x` pin. Live keys use the v19 tactics `Stealth` (TA0005, formerly Defense Evasion) and `Defense Impairment` (TA0112); RFC 0007's tactic table follows, and maps the legacy `Defense Evasion` stage of removed keys to `Stealth`. Six techniques take MITRE's renames (for example T1211 "Exploitation for Stealth"). Enterprise sub-technique names keep the `Parent: Sub` form. The header gains `source = "mitre-attack"` and `source_version = "20.0"`.
- The `att&ck` header `stages` list is the ATT&CK 20.0 enterprise matrix: `Stealth` and `Defense Impairment` replace `Defense Evasion`, and the `Priviledge Escalation` typo is fixed. Generated schema docs render only a key's stages that the header lists, so live keys staged `Stealth`, `Defense Impairment` or `Privilege Escalation` lost those stages. Key data is unchanged.
- `att&ck.groups` adds 41 groups at `1.1` and 2 at `1.2`; `mitigations` adds 1 at `1.1`; `datasources` adds 4 at `1.1`. No schema pins these vocabularies.
- `scripts/validate.py` rejects a pin `field::M.m` that no key of `field` is introduced or removed at, so a pin can no longer name an empty minor. A removal-only major (`att&ck::2.0`) stays pinnable.
- `responders.vocab.toml` is retired. It shipped with `keys = []` while `response.responders` was pinned to it, so every authored value failed validation and no instance could fix it (vocabularies are not locally extensible). The alert handling team is per-organisation configuration: the field is free text defaulted from `[deployment] default_responders` (opentide#507).
- Initial catalog of 36 bundled vocabularies copied from opentide.

## deployment 1.9

- Narrowed deploys: a deploy narrowed to the objects a drift fix names, a Falco definition entry by its key and a rule's policy membership on one tenant, beside `--uuid` and `--file` ([RFC 0024](rfcs/0024-drift-detection.md)). Additive.

## deployment 1.8

- The Sysdig Falco macros and lists deployed and retired are the `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml`.

## deployment 1.7

- Retiring Falco definitions: in a full run (with `RELEASE`, not narrowed), an append that leaves `sysdig-falco.toml` for a tenant is deleted after the rules; a narrowed run writes only the entries its selected rules name, transitively, and deletes nothing; retiring a base drops its appends' state entries; a base is only reported retirable, and deleted on `deploy --retire-definitions`, which needs a `RELEASE` run that is not narrowed.

## deployment 1.6

- `--prune` retires a deleted `microsoft_defender` rule by its rule id, `opentide-` and the uuid ([platform-microsoft-defender 1.2](specs/platforms/microsoft-defender-1.0.md#rule-id), [opentide#1886](https://github.com/opentidehq/opentide/issues/1886)).

## deployment 1.5

- Defender for Endpoint is removed. `microsoft_defender` addresses the Defender rule by `metadata.uuid`: no binding is needed to create, update, disable, or delete, and `--prune` retires a deleted rule by uuid ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)).

## deployment 1.4

- Retiring deleted rules: `opentide deploy` reports rules whose file was deleted (a warning and the `--json` `retirable` array) and sends nothing for them; `--prune` on a run that includes `RELEASE` deletes them from the tenants they reached, by the recorded id on platforms that keep ids and from the run's diff on Sentinel, Splunk, Elastic and HarfangLab. Carbon Black Cloud reports it cannot. Nothing is retired while an object file fails to load, a UUID is still in the workspace, or an `--all` run reads no rule ([opentide#1713](https://github.com/opentidehq/opentide/issues/1713), [opentide#1849](https://github.com/opentidehq/opentide/pull/1849)).

## deployment 1.3

- `UNIVERSAL` is listed as a status `strategy`: the rule is deployed to both staging/preview and production targets. opentide already accepted it; the strategy table did not list it. Additive, no bundled status uses it.
- The `deployment_state_unpersisted` row names a CI run by its strategies (any run but a `RELEASE` run on a push) instead of a deployment plan.

## deployment 1.2

- `opentide deploy` selects only the rule files placed directly in the configured rules directory ([specifications#16](https://github.com/opentidehq/specifications/pull/16)).

## deployment 1.1

- Update, disablement, and deletion on Defender for Endpoint, SentinelOne, and CrowdStrike use the tenant binding in deployment state. A create needs a destination that is not ignored and a run that can persist state. `DISABLEMENT` and `DELETION` without a binding report `external_id_missing` as a warning ([RFC 0010](rfcs/0010-deployment-external-ids.md)).

## deployment 1.0

- Initial normative spec bootstrapped from opentide `deployment.toml`.

## deployment-state 1.17

- `opentide drift` is a read-only consumer of bindings and of the Sysdig Falco state files; a missing binding is `not_deployed`; `drift fix` writes state only through the deploy it runs ([RFC 0024](rfcs/0024-drift-detection.md)).

## deployment-state 1.16

- Sysdig Falco definitions state: `.opentide/states/sysdig-falco/<tenant>.json` (`sysdig.falco.state::1.0`), the Sysdig ids of a tenant's macro and list entries keyed by (kind, name, append), with `schemas/sysdig.falco.state.1.0.schema.json` and fixtures under `fixtures/deployment/sysdig-falco/`.

## deployment-state 1.15

- A Sysdig binding records `tuning: true` for a tuning and `replaces_tuning: true` while a replacement retires one, so a delete, a prune, or a retire leaves no policy without a `GET` of the rule ([specifications#148](https://github.com/opentidehq/specifications/issues/148)). Absent means false; `false`, and a tuning with policies, fail `deployment_state_shape`. The shard-format row for `sysdig` names `name` and `replaces_name`. The shard JSON Schema's `sysdigTenants` gains both keys; schema id unchanged. New valid fixture `fixtures/deployment/valid/00000000-0000-4000-8003-000000000012.json`; new invalid fixtures `sysdig-tuning-false.json` and `sysdig-tuning-policies.json`.

## deployment-state 1.14

- A Sysdig binding is only the object form `{id, name, policies, replaces?, replaces_name?}`: a bare decimal string, the form sysdig-1.0 described, fails `deployment_state_shape` and is no longer read as name and policies unknown. Sysdig deploy had no users, so no shard holds one. The shard JSON Schema's `sysdigTenants` drops its `decimalId` branch; schema id unchanged. New invalid fixture `fixtures/deployment/invalid/sysdig-bare-id.json`.

## deployment-state 1.13

- A Sysdig binding is `{id, name, policies, replaces?, replaces_name?}`: the rule id, its deployed name, the policy ids deploy recorded, and the rule a replacement is retiring with its name. The bare id sysdig-1.0 wrote still reads, as name and policies unknown ([RFC 0028](rfcs/0028-sysdig-live-tenant-corrections.md)). The shard JSON Schema gains `sysdigTenants`.

## deployment-state 1.12

- `datadog` is state-backed: the Datadog detection rule id, verbatim, under `platforms.datadog.<tenant>` ([RFC 0022](rfcs/0022-datadog-cloud-siem-platform.md)). The shard JSON Schema maps `datadog` to `verbatimTenants`. Schema id unchanged.

## deployment-state 1.11

- The Microsoft Defender detection-rule `id` is `opentide-` and `metadata.uuid` ([platform-microsoft-defender 1.2](specs/platforms/microsoft-defender-1.0.md#rule-id), [opentide#1886](https://github.com/opentidehq/opentide/issues/1886)). Still no shard. Schema id unchanged.

## deployment-state 1.10

- `defender_for_endpoint` is removed from the state-backed platforms and from the shard: a `defender_for_endpoint` entry now fails `deployment_state_platform`, and `migrate-state` stores only SentinelOne and CrowdStrike ids. `microsoft_defender` keeps no shard. The shard JSON Schema drops the key; schema id unchanged. Fixtures that used a Defender binding use SentinelOne; `leading-zero-defender-id.json` is now `leading-zero-sentinel-one-id.json` ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)).

## deployment-state 1.9

- CI requirement 8: the production job `opentide setup ci` generates passes `--prune` on its `RELEASE` dry run and deploy, retiring rules whose file the push deleted; `setup ci --no-prune` opts out, recorded in the generated header and kept across regenerations ([opentide#1855](https://github.com/opentidehq/opentide/pull/1855)). Schema id unchanged.

## deployment-state 1.8

- Orphan shards are no longer only removed by hand: `opentide deploy --prune` on a `RELEASE` run deletes the remote rule and then the binding, as for `DELETION`; without `--prune`, `deploy` reports them as retirable. Schema id unchanged.

## deployment-state 1.7

- `google_secops` is state-backed: the Google SecOps rule id, `ru_` and a lower-case UUID, under `platforms.google_secops.<tenant>` ([RFC 0019](rfcs/0019-google-secops-yara-l.md)). The shard JSON Schema gains `$defs/secopsRuleTenants`; schema id unchanged. New invalid fixtures `google-secops-bare-uuid.json` and `google-secops-revision-id.json`.

## deployment-state 1.6

- `exabeam` is state-backed: the Exabeam correlation rule id, a lower-case canonical UUID, under `platforms.exabeam.<tenant>` ([RFC 0018](rfcs/0018-exabeam-platform.md)). The shard JSON Schema gains `$defs/uuidTenants`; schema id unchanged. New invalid fixtures `exabeam-bad-id.json` and `exabeam-uppercase-id.json`.

## deployment-state 1.5

- `graylog` is state-backed: the Graylog event definition id, 24 lower-case hex digits, under `platforms.graylog.<tenant>` ([RFC 0017](rfcs/0017-graylog-platform.md)). The shard JSON Schema maps `graylog` to `$defs/objectIdTenants`; schema id unchanged. New invalid fixture `graylog-bad-id.json`.

## deployment-state 1.4

- `bitdefender` is state-backed: the GravityZone custom rule id, 24 lower-case hex digits, under `platforms.bitdefender.<tenant>` ([RFC 0016](rfcs/0016-bitdefender-gravityzone-platform.md)). The shard JSON Schema gains `$defs/objectIdTenants`; schema id unchanged. New invalid fixtures `bitdefender-bad-id.json` and `bitdefender-uppercase-id.json`.

## deployment-state 1.3

- `sysdig` is a state-backed platform: the Sysdig rule id is a canonical decimal string under `platforms.sysdig.<tenant>`. `schemas/deployment.state.1.0.schema.json` accepts the `sysdig` key; `schema_id` stays `deployment.state::1.0` ([RFC 0014](rfcs/0014-sysdig-falco-platform.md)).

## deployment-state 1.2

- A run that cannot persist state is any CI run but a release run on a push: a deploy whose run strategies include `RELEASE`, outside a pull or merge request pipeline. It was defined by the deployment plan (`PRODUCTION`), which opentide 0.17.0 removed. The generated jobs behave as before; the shard schema `deployment.state::1.0` is unchanged.

## deployment-state 1.1

- CI requirement 1: GitHub Actions MUST NOT put the production job in a `concurrency` group. GitHub cancels an older pending run even with `cancel-in-progress: false`, and the cancelled commit's diff-scoped deploy would be lost silently. Overlapping runs are bounded by the overlay and replay requirements, which report `deployment_state_conflict` ([specifications#43](https://github.com/opentidehq/specifications/issues/43)). The shard schema `deployment.state::1.0` is unchanged.

## deployment-state 1.0

- Committed per-rule vendor-id shards (`deployment.state::1.0`) at `.opentide/states/deployment/<uuid>.json` for Defender for Endpoint, SentinelOne, and CrowdStrike, with a lowercase canonical filename, string ids, and a canonical writer form ([RFC 0010](rfcs/0010-deployment-external-ids.md)).
- Mandatory migration (`opentide deploy migrate-state`): state-backed bindings move to shards; legacy keys on every other platform are removed as `external_id_unused`.
- Fail-closed deployment: `external_id_in_rule` on every path; `deployment_state_ignored` and `deployment_state_unpersisted` refuse creates before the vendor call; `external_id_missing` is a warning.
- CI persistence: serialised production jobs, default-branch state overlay, write-back on failure, cancellation, and timeout, per-tenant conflict replay (`deployment_state_conflict`), and a `refs/opentide/deployment-state/<commit>` side ref on every terminal failure.
- The complete diagnostic catalogue and exit semantics. JSON Schema `schemas/deployment.state.1.0.schema.json` and fixtures under `fixtures/deployment/`.

## metaschema-keywords 1.4

- `schemas/pins/falco.toml` is removed with the withdrawn `falco::1.0` family.

## metaschema-keywords 1.3

- `schemas/pins/falco.toml` pins `falco::1.0` (draft, [RFC 0029](rfcs/0029-falco-definitions.md)): `metadata.tlp` at `tlp::1.0`, as the other objects pin it. `scripts/validate.py` requires it beside the three object pin files. opentide carries the same file (opentidehq/opentide#3493).

## metaschema-keywords 1.2

- `signal` model vocabulary for `objective::1.1` `reuse` ([RFC 0011](rfcs/0011-signal-reuse.md)). The `objective` vocabulary bound to `detection_model` keeps listing every objective and every signal defined under one.

## metaschema-keywords 1.0

- Initial normative spec bootstrapped from opentide `generation/schema_pipeline.py`.

## platforms 1.16

- A `drift` column in the capability matrix, `yes` or `no` per platform. Every row is `no`: no read-back has merged yet; Sentinel, Elastic and Datadog are in progress ([RFC 0024](rfcs/0024-drift-detection.md)).

## platforms 1.15

- Sysdig moves to `platform::sysdig::1.1`; a block that declares `platform::sysdig::1.0` is read under 1.1 ([RFC 0028](rfcs/0028-sysdig-live-tenant-corrections.md)).

## platforms 1.14

- Modifiers are specified for every platform in [modifiers](specs/modifiers.md) ([RFC 0026](rfcs/0026-typed-tenant-modifiers.md)). A modifier's `flags` condition matches on any platform. The shared routing fields cannot be edited by a modifier.

## platforms 1.13

- Datadog Cloud SIEM joins the matrix as the fourteenth platform ([specs/platforms/datadog-1.0.md](specs/platforms/datadog-1.0.md), [RFC 0022](rfcs/0022-datadog-cloud-siem-platform.md)), as opentide 1.2.0 shipped it: `log_detection` rules through the v2 Security Monitoring API, live validation of the whole rule, offline checks of the Datadog search syntax, and the rule id in deployment state.

## platforms 1.12

- The Microsoft Defender detection-rule id is `opentide-` and `metadata.uuid` ([platform-microsoft-defender 1.2](specs/platforms/microsoft-defender-1.0.md#rule-id), [opentide#1886](https://github.com/opentidehq/opentide/issues/1886)). Still no stored id.

## platforms 1.11

- Microsoft Defender (`microsoft_defender`) replaces Microsoft Defender for Endpoint (`defender_for_endpoint`), which is removed. It is a KQL custom detection on the Microsoft Graph beta API, in the `--live` allowlist, addressed by `metadata.uuid` with no stored id ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)).

## platforms 1.10

- Google Security Operations joins the matrix as the thirteenth platform ([specs/platforms/google-secops-1.0.md](specs/platforms/google-secops-1.0.md), [RFC 0019](rfcs/0019-google-secops-yara-l.md)): YARA-L 2.0 rules through the Chronicle API v1. It is in the `--live` allowlist (`verifyRuleText`), and the analysis engine checks YARA-L offline. The rule id lives in deployment state.

## platforms 1.9

- Exabeam New-Scale SIEM joins the matrix as the twelfth platform ([specs/platforms/exabeam-1.0.md](specs/platforms/exabeam-1.0.md), [RFC 0018](rfcs/0018-exabeam-platform.md)): correlation rules through the Correlation Rules API; in the `--live` allowlist for each sequence filter, through Exabeam Search; the rule UUID lives in deployment state.

## platforms 1.8

- Graylog joins the matrix as the eleventh platform ([specs/platforms/graylog-1.0.md](specs/platforms/graylog-1.0.md), [RFC 0017](rfcs/0017-graylog-platform.md)): native event definitions on Graylog 6.3 to 7.2. It is in the `--live` allowlist through `POST /api/search/validate`, and its event definition id lives in deployment state.

## platforms 1.7

- The query-validation allowlist is the `--live` (tenant) allowlist. Without `--live`, `validate query` checks offline with the analysis engine, YARA and Falco included ([validation 1.9](specs/validation.md#query-validation)).

## platforms 1.6

- Bitdefender GravityZone joins the matrix as the tenth platform ([specs/platforms/bitdefender-1.0.md](specs/platforms/bitdefender-1.0.md), [RFC 0016](rfcs/0016-bitdefender-gravityzone-platform.md)): custom detection and YARA detection rules through the GravityZone Public API. It is excluded from query validation (`supported: false`); `opentide validate` checks the block offline. The rule id lives in deployment state.

## platforms 1.5

- YARA is a language spec ([specs/languages/yara-1.0.md](specs/languages/yara-1.0.md), [RFC 0015](rfcs/0015-yara-language.md)). HarfangLab YARA is checked offline by `opentide validate`; `validate query` stays `supported: false`. The HarfangLab static-validation bar: at most one of `sigma` and `yara` (`harfanglab_rule_kind`).

## platforms 1.4

- Sysdig Secure joins the matrix as the ninth platform ([specs/platforms/sysdig-1.0.md](specs/platforms/sysdig-1.0.md), [RFC 0014](rfcs/0014-sysdig-falco-platform.md)): Falco rules deployed through the Sysdig Secure API. It is excluded from query validation (`supported: false`); `opentide validate` checks the Falco condition offline.

## platforms 1.3

- A block's omitted `tenants` means every tenant the run reaches, not the deployment plan's selection; opentide 0.17.0 removed deployment plans. Field tables unchanged.

## platforms 1.2

- Elastic Security (`elastic`) joins the capability matrix as the eighth platform ([RFC 0007](rfcs/0007-elastic-security-platform.md), [specifications#17](https://github.com/opentidehq/specifications/issues/17)). It deploys, and it validates queries live only, through Kibana rule preview plus Elasticsearch checks, for KQL, Lucene, EQL, and ES|QL. It is in the query-validation allowlist, its static-validation bar is `type`, `status`, `query` (except `machine_learning`), and the type object, and it joins the `Nowhere` rows of the external-id table. Its generated-schema `pattern` rejects the canonical `platform::elastic::1.0`, like Splunk's and Carbon Black's.
- `validate query` is a tenant check on every platform in the query-validation allowlist: `--live`, and without it the command refuses. `crowdstrike` and `harfanglab` still report `supported: false`.

## platforms 1.1

- Platform blocks carry no external ids. `rule_id`, `rule_id_bundle`, and the `rule_id::<tenant>` loader alias are removed from every block and fail `external_id_in_rule`. Defender for Endpoint, SentinelOne, and CrowdStrike ids live in deployment state ([RFC 0010](rfcs/0010-deployment-external-ids.md)). Elastic ([RFC 0007](rfcs/0007-elastic-security-platform.md)) addresses rules by `metadata.uuid` and never stores an external id. Platform `schema_id`s stay `::1.0`.

## platforms 1.0

- Field tables mark every key `yes` or `optional` for static validation. Exclusion `query` is required (an empty string is accepted). Sentinel, SentinelOne, CrowdStrike, and HarfangLab loaders drop unmapped keys; Defender, Splunk, and Carbon Black reject an unknown key at the block root. The Splunk loader drops unknown keys inside `scheduling`. Generated JSON Schema defaults `schema` to the legacy identifier, and the Splunk and Carbon Black overlays reject the canonical `platform::<identifier>::1.0` with a legacy `pattern`.
- Per-platform field contracts for the seven bundled blocks (`platform::<identifier>::1.0`). Static validation, registry load, and deploy are specified separately. Generated JSON Schema is not the field contract.
- Initial capability matrix for seven bundled platforms.

## platform-sentinel 1.3

- `template.version` is described as the version of the alert-rule template the rule follows (Microsoft's `templateVersion`); it only restated the field name ([opentide#2313](https://github.com/opentidehq/opentide/issues/2313)). Editorial: no version bump.
- `alert.techniques` and `alert.tactics` are sent when the block sets them; otherwise the rule's objective's techniques are sent, and the tactics are those of the techniques sent. The two lists are never merged, and an empty list counts as unset. They used to be replaced by the objective's ([opentide#1810](https://github.com/opentidehq/opentide/pull/1810)).
- A resolved id newer than ATT&CK v18 is sent as the v18 id it replaced (`T1685.002` sends `T1562.008`), a sub-technique with none as its v18 parent or its newer parent's v18 replacement; an id with no v18 equivalent is left out. Deploy warns for each id it maps or leaves out ([opentide#1801](https://github.com/opentidehq/opentide/pull/1801)). Schema id unchanged.

## platform-sentinel 1.2

- `alert.techniques` MUST hold ATT&CK v18 technique or sub-technique ids, the version Microsoft Sentinel is aligned to: the techniques and sub-techniques of the ATT&CK 18.1 Enterprise, Mobile, and ICS matrices that are neither revoked nor deprecated (18.0 has the same ids). The list is Sentinel's own, defined by MITRE's 18.1 STIX data; the `att&ck` vocabulary, which follows the current ATT&CK release, does not constrain the field. An id a later release added fails static validation, even when it replaced a v18 id (`T1685` replaced `T1562`, `T1562.001`, `T1562.006`). The field accepted any string before. Narrowing a value set is not a structural change, so the schema id stays `platform::sentinel::1.0`.
- Deploy sends parent technique ids in the Sentinel `techniques` property and sub-technique ids in `subTechniques`, because `techniques` takes `T####` ids only ([opentide#686](https://github.com/opentidehq/opentide/issues/686)). A resolved sub-technique newer than v18 is left out of `subTechniques`; its parent is still sent.

## platform-sentinel 1.1

- `tactics`: Stealth, Defense Impairment (ATT&CK v19), and the ICS Evasion tactic deploy as `DefenseEvasion`. A stage with no Sentinel tactic is dropped ([opentide#568](https://github.com/opentidehq/opentide/issues/568)).
- Durations (`scheduling.frequency`, `scheduling.lookback`, `alert.suppression`, `grouping.alert.grouping_lookback`): ISO 8601 stays the documented form, and shorthand, single-unit or compound (`30m`, `1h10m`, `1d2h`, `2m30s`), is accepted and converted to ISO 8601 at deploy, with the shorthand grammar of `platform::elastic::1.0` ([opentide#564](https://github.com/opentidehq/opentide/pull/564) and the opentide 0.16.0 follow-up, which makes shorthand case-sensitive and adds seconds). Schema id unchanged.

## platform-sentinel 1.0

- `platform::sentinel::1.0`. KQL analytics rule: `query`, `scheduling`, `alert`, plus grouping, entities, exclusions, template, and trigger. `grouping` is required at deploy and optional at validation.

## platform-defender-for-endpoint 1.4

- **Removed.** opentide 1.0 does not have this platform; `configurations.defender_for_endpoint` is an unknown key. The spec is kept as a record with `status: deprecated` and defines no behaviour; its fixture is removed ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)).

## platform-defender-for-endpoint 1.3

- `alert.category` removed. Microsoft Graph deprecated it on the custom detection alert template (use the MITRE tactics) and removed it on 2026-10-01. Static validation rejects the key as unknown, deploy no longer sends it, and `generate extract` no longer writes it; every `alert` field is now optional. Removed without a deprecation period ([opentide#1704](https://github.com/opentidehq/opentide/issues/1704), [opentide#1850](https://github.com/opentidehq/opentide/pull/1850)). Schema id unchanged.

## platform-defender-for-endpoint 1.2

- `alert.techniques` is sent as the alert's `mitreTechniques` when set, and the rule's objective's Enterprise ATT&CK techniques otherwise (an empty list counts as unset); deploy used to send an empty list ([opentide#1801](https://github.com/opentidehq/opentide/pull/1801), [opentide#1810](https://github.com/opentidehq/opentide/pull/1810)). Schema id unchanged.

## platform-defender-for-endpoint 1.1

- `rule_id` removed. The Defender rule id is read from and written to deployment state; `DISABLEMENT` and `DELETION` without a binding report `external_id_missing` ([RFC 0010](rfcs/0010-deployment-external-ids.md)). Schema id unchanged.

## platform-defender-for-endpoint 1.0

- `platform::defender_for_endpoint::1.0`. KQL custom detection: `query`, `alert.category`, `impacted_entities`, `scheduling` (`NRT`, `1H`, `3H`, `12H`, `24H`), response actions, and exclusions. Registry load requires `scope`.

## platform-microsoft-defender 1.7

- An update sends `recommendedActions: ""` when `alert.recommendation` is unset, so a recommendation removed from the block is cleared on the tenant; a create still omits it ([opentide#3573](https://github.com/opentidehq/opentide/issues/3573), [RFC 0024](rfcs/0024-drift-detection.md) §11.2). The minimal update golden gains the member. Schema id unchanged.

## platform-microsoft-defender 1.6

- The limits Graph enforces when a rule is enabled, from write probes of benign disabled rules on a production tenant on 2026-12-11 ([opentide#3500](https://github.com/opentidehq/opentide/issues/3500)). Graph checks most of them at enable, not at create: a rule is created (`201`) and fails at its first enable (`400`).
- `microsoft_defender_entity_identifier` (error) now means a mapping sets more than four fields. Graph: "Entity 'Machine' must be mapped with between 1 and 4 identifiers, but has 5." (`'User'` for accounts), observed for 5, 6 and 7. The rule that a `registry_values` mapping sets `key` is dropped: `valueNameColumn` alone was created and enabled (`201`, `200`) on 2026-12-11, unlike [opentide#1884](https://github.com/opentidehq/opentide/issues/1884). The Entity identifiers section and its evidence are updated.
- `microsoft_defender_custom_details_limit` and `microsoft_defender_placeholder_limit` move from Advisories to Constraints, errors, with the same conditions (more than 20 custom details, or names past 4096 bytes; more than three distinct `{{Column}}` columns in `alert.title` or `alert.description`). Graph at create with 21 details: "customDetails cannot contain more than 20 entries (received 21)."; 20 was accepted at create and enable. At enable: "Dynamic properties in alertTitle and alertDescription must not exceed 3 fields."
- `microsoft_defender_lookback` adds an upper bound: an error over 30 days (43,200 minutes). Graph: "Lookback must be between 5 and 43200 minutes, must be greater than or equal to the frequency …".
- `microsoft_defender_xdr_schedule` is retired and never reported. `PT2H`, `PT6H` and `P2D` were accepted and enabled as `period: Custom`, and `PT1H` with `P7D` was stored as sent. The `schedule` section says so.
- Invalid fixtures: `rule-microsoft-defender-registry-key.yaml` is removed; `rule-microsoft-defender-entity-identifiers.yaml`, `rule-microsoft-defender-custom-details-limit.yaml`, `rule-microsoft-defender-placeholder-limit.yaml`, and `rule-microsoft-defender-lookback-max.yaml` are added. The complete block (fixture, spec and RFC examples) and its create golden split the `hosts` and `accounts` mappings in two, because one mapping of all their fields sets more than four; every key is still set once. Other valid fixtures and goldens, and the schema id, are unchanged.

## platform-microsoft-defender 1.5

- `opentide deploy --dry-run` reads each Microsoft Defender rule when the tenant's credentials are set ([opentide#3437](https://github.com/opentidehq/opentide/issues/3437)). It signs in and sends `GET {base}/{id}`, never a write, then reports per rule and tenant what a real run would do: `create` on a `404`, `unchanged` when the stored rule is the body, and `update` (or `disable`) with the paths that differ (`changed`) otherwise. A `DISABLEMENT` the tenant lacks is `absent`. The comparison is the Stored rule comparison deploy uses. `--json` gives `outcome` and `changed` on each `changes[]` row; the plan text adds `changes <changed>` to the rule's row.
- Without credentials a dry run still makes no call. A read that fails (sign-in, connection, or any answer but `200` or `404`) does not fail the dry run: the new warning `microsoft_defender_rule_unread` names the tenant, the rule and Graph's answer, and the rule's plan stays as it was.
- New section Dry run under Deploy. No block or request body change. Schema id unchanged.

## platform-microsoft-defender 1.4

- The Request body says which form an update takes ([#129](https://github.com/opentidehq/specifications/issues/129)). Since [opentide#1891](https://github.com/opentidehq/opentide/issues/1891), an update sends an explicit value for every property a key of the block can remove, so a `PATCH` resets what the block no longer sets: `[]` for every unset entity kind and automated action, `customDetails: {}`, `organizationalScope.deviceGroups: []`, and, for a query that reads a Defender XDR table, the lookback Defender applies to the frequency (`PT4H` at `PT1H`). A create still omits them. New subsection, Unset keys.
- `rule-microsoft-defender.update.api.json`, `rule-microsoft-defender-minimal.update.api.json`, and `rule-microsoft-defender.disable.api.json` carry these values, and equal what opentide sends. The stored rule comparison is unchanged: a member the stored rule lacks matches an empty value sent. Block and schema id unchanged.

## platform-microsoft-defender 1.3

- Deploy reads the stored rule before it writes ([opentide#3404](https://github.com/opentidehq/opentide/issues/3404)). It sends `GET {base}/{id}` first. A rule the tenant already holds as the body has it is not written and is reported `unchanged`. A write names the paths that differed (`changed` on `microsoft_defender_rule_updated`), so a change someone made on the tenant is visible before the deploy replaces it. A `404` on the `GET` leads to the create, as a `404` on the `PATCH` did. The new Stored rule comparison section says what is compared: durations by their seconds (`P1D` is `PT24H`), and the members Graph writes itself are ignored. New fixture `rule-microsoft-defender.get.api.json`, the update golden as Graph stores it.
- New section, Properties the beta docs do not list: `detectionRule.contentProvenance`, which a tenant returns and the Graph beta reference does not document ([opentide#3426](https://github.com/opentidehq/opentide/issues/3426)). Deploy never sends it, and the comparison ignores it.
- [RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md) amended. No block or request body change. Schema id unchanged.

## platform-microsoft-defender 1.2

- The Defender rule id is `opentide-` and the lowercase canonical `metadata.uuid` (`opentide-8f3c4a7e-…`): Graph refuses a rule id that begins with a digit, which most uuids do ([opentide#1886](https://github.com/opentidehq/opentide/issues/1886)). Every request that names a rule uses it; a rule under any other id (opentide 1.0.0's bare uuid) is not addressed. The goldens' URL and create `id` change. Still no deployment state.
- Deploy failure `microsoft_defender_rule_conflict`: a create Graph answers `409` while no rule has the id, because another rule holds the display name or the alert title (Graph keeps them reserved for a disabled rule too).
- New constraint `microsoft_defender_entity_identifier` (error, on `entities.<kind>.<N>`): a `registry_values` mapping sets `key` (Graph identifier `RegKey`, sent as `keyColumn`). Graph refuses such a mapping when it creates or enables a rule ([opentide#1884](https://github.com/opentidehq/opentide/issues/1884)). The new Entity identifiers table gives every kind's required fields, their evidence, and the impacted-asset identifiers of `hosts` and `accounts`. New invalid fixture `rule-microsoft-defender-registry-key.yaml`.
- New advisories (warnings): `microsoft_defender_impacted_asset_identifier`, a `hosts` or `accounts` mapping with no strong identifier ([opentide#1884](https://github.com/opentidehq/opentide/issues/1884)); `microsoft_defender_custom_details_limit` and `microsoft_defender_placeholder_limit`, the limits Microsoft's custom detection docs state ([opentide#1890](https://github.com/opentidehq/opentide/issues/1890)). `opentide validate --strict` reports them without failing.
- Query checks of the block against its query's inferred output ([opentide#1885](https://github.com/opentidehq/opentide/issues/1885)): `microsoft_defender_column_not_in_output` and `microsoft_defender_required_columns` (errors), `microsoft_defender_column_type` (warning), `microsoft_defender_unprojected_output` (note); and, from `opentide lint`, `microsoft_defender_nrt_query` and `microsoft_defender_xdr_schedule` (warnings: Microsoft's documented NRT conditions, and the fixed frequencies and lookbacks of a rule on Defender XDR data, [opentide#1890](https://github.com/opentidehq/opentide/issues/1890)).
- `alertTemplate.eventGroupingKind` and `detectionAction.incidentConfiguration` are always sent, as `alertPerEvent` and `isExcludedFromIncidentCorrelation: false` when `alert.grouping` or `incident` is unset: Graph's update keeps what the request leaves out, so a removed key used to stay on the tenant ([opentide#1891](https://github.com/opentidehq/opentide/issues/1891), [#112](https://github.com/opentidehq/specifications/issues/112)). The other removable keys are still omitted. New fixture `microsoft-defender-minimal.yaml` and its update golden.
- [RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md) amended to match. Schema id unchanged.

## platform-microsoft-defender 1.1

- Tenant setup written down: `tenant_id`, `client_id`, `client_secret` (a `$ENV` reference), and `ssl`; an unknown setup key fails configuration load. The app registration needs the Graph application permissions `CustomDetection.ReadWrite.All` (deploy) and `ThreatHunting.Read.All` (`--live`, `opentide query`). Sign-in, the tenant check, errors and retries (a `PATCH` or `POST` is never resent after a transient answer), the plan, dry run, and `--json` rows, and a minimal example. No block or request change ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md), revised). Schema id unchanged.

## platform-microsoft-defender 1.0

- New platform `microsoft_defender` (Microsoft Defender), schema `platform::microsoft_defender::1.0` ([specs/platforms/microsoft-defender-1.0.md](specs/platforms/microsoft-defender-1.0.md), [RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)). Its contract is the Microsoft Graph **beta** custom detection API, and it models every writable beta property. The properties it does not model are listed with their reason (set by deploy, read-only, deprecated), and a test checks the list against a snapshot of the beta docs. The keys:
  - `schedule`: an ISO 8601 frequency (`NRT`, `<n>H`, `<n>D`) and a beta lookback.
  - `alert`: tactics derived from techniques through the `att&ck` vocabulary, with no explicit tactics key; `custom_details`; beta `grouping`.
  - `entities`: seventeen entity kinds, columns sent verbatim. `actions`: sixteen automated actions.
  - `scope.device_groups`, beta `incident`, and `status` from the deployment status.
- Constraints are those the Graph docs state (enum values, lookback ≥ frequency, no lookback with NRT), plus opentide shape rules the spec marks. Codes use the `microsoft_defender_` prefix.
- The rule id is `metadata.uuid`: `PATCH`, then `POST` on 404. No deployment state.
- Fixtures: `fixtures/platforms/microsoft-defender.yaml`, the complete block `microsoft-defender-complete.yaml` (also in the spec's Examples), request-body goldens, the beta property snapshot under `fixtures/platforms/microsoft-defender/`, and four invalid fixtures.

## platform-splunk 1.2

- A saved search the tenant holds disabled, under any strategy but `DISABLEMENT`, is not unchanged: the update sends `disabled = false` ([opentide#3577](https://github.com/opentidehq/opentide/issues/3577), [RFC 0024](rfcs/0024-drift-detection.md) §11.2). Schema id unchanged.

## platform-splunk 1.1

- Optional `actions.allowed`: the tenant's enabled actions this rule may trigger (unset: all, `[]`: none). Modifiers edit the block as on every platform. Splunk's `savedsearches.conf` overlay, its gap-filling defaults and `allowed_actions` are removed: use `advanced."<key>"`, `fill` and `actions.allowed` ([RFC 0026](rfcs/0026-typed-tenant-modifiers.md)). `schema_id` stays `platform::splunk::1.0`.

## platform-splunk 1.0

- `platform::splunk::1.0`. SPL saved search with scheduling, trigger, notable, risk, and email. `splunk::2.x` flat keys normalise onto this layout for both validate and deploy.

## platform-sentinel-one 1.1

- `rule_id_bundle` removed. The STAR rule id is read from and written to deployment state; `DISABLEMENT` and `DELETION` without a binding report `external_id_missing` ([RFC 0010](rfcs/0010-deployment-external-ids.md)). Schema id unchanged.

## platform-sentinel-one 1.0

- `platform::sentinel_one::1.0`. STAR rule: `Single Event` or `Correlation`, optional response and details.

## platform-carbon-black-cloud 1.2

- The block table names its model (`CarbonBlackConfig`), so opentide's `spec-fields` check reads it. `organizations` has no `organization` alias: opentide refuses that key.

## platform-carbon-black-cloud 1.1

- `rule_id_bundle` removed. Legacy external-id keys fail `external_id_in_rule`; migration removes them as `external_id_unused`. Identity is unchanged: `metadata.uuid` for the IOC, the title for the report ([RFC 0010](rfcs/0010-deployment-external-ids.md)). Schema id unchanged.

## platform-carbon-black-cloud 1.0

- `platform::carbon_black_cloud::1.0`. Lucene IOC on an existing watchlist report. Severity comes from `response.alert_severity`.

## platform-crowdstrike 1.2

- An update sends `tactic` and `technique` as `""` when the block leaves them out, so a value removed from the block is cleared on the tenant; a create still leaves them out ([opentide#3576](https://github.com/opentidehq/opentide/issues/3576), [RFC 0024](rfcs/0024-drift-detection.md) §11.2). Schema id unchanged.

## platform-crowdstrike 1.1

- `rule_id_bundle` removed. The Falcon rule id is read from and written to deployment state; `DISABLEMENT` and `DELETION` without a binding report `external_id_missing` ([RFC 0010](rfcs/0010-deployment-external-ids.md)). `DISABLEMENT` sends `inactive` and every other deployed strategy `active`; the note recording the reversed mapping is removed. Schema id unchanged.

## platform-crowdstrike 1.0

- `platform::crowdstrike::1.0`. Correlation rule: filter `query`, `details.trigger` (`verbose` or `summary`), `details.outcome` (`detection` or `incident`), and `schedule`. No query validator.

## platform-harfanglab 1.7

- The write addresses, stated: both kinds are `PUT` and `DELETE` at `<endpoint><uuid>/`, and a `PUT` answered 404 is a `POST` with the uuid as `id`, so a YARA file is created under the id its update and delete use ([opentide#3574](https://github.com/opentidehq/opentide/issues/3574), [RFC 0024](rfcs/0024-drift-detection.md) §11.2). Schema id unchanged.

## platform-harfanglab 1.6

- A HarfangLab tenant takes both kinds of rule. The block's `sigma` or `yara` key selects the endpoint for create, update, and delete; the tenant `type` setting (`Sigma` or `YARA`) is removed, and an implementation MUST NOT skip or fail a rule because of a tenant setting about its kind. Schema id unchanged.

## platform-harfanglab 1.5

- YARA profile: `yara_x_syntax: refused` replaces dialect `libyara4`. YARA-X-only syntax is `yara_x_only_syntax` until a live deploy confirms HarfangLab takes it; every other YARA error is YARA-X's ([RFC 0020](rfcs/0020-yara-x-reference-language.md)). `harfanglab_yara_import` follows the new module set. Schema id unchanged.

## platform-harfanglab 1.4

- `opentide validate query` checks YARA offline, `.yar` and `.yara` files included; `--live` stays `supported: false`. Schema id unchanged.

## platform-harfanglab 1.3

- The decomposed form is checked exactly as deploy assembles it, with every diagnostic mapped to an authored field and none dropped. `harfanglab_yara_rule_name` also covers a derived name over 128 characters. `harfanglab_yara_context` accepts any comma-joined list of `file`, `memory`, `file.pe`, `file.elf`, `file.macho` (what the decomposed form writes, e.g. `file.pe,memory`), applies to the decomposed form, and covers a non-string `context`. Schema id unchanged.

## platform-harfanglab 1.2

- `yara.signature` (`YaraSignature`): a whole YARA text, deployed as the YaraFile `content` verbatim, beside the decomposed form. A block is one kind: `sigma` and `yara` together fail `harfanglab_rule_kind`, which replaces "deploy MUST publish `sigma`". Constraint codes `harfanglab_yara_form`, `harfanglab_yara_section_header`, `harfanglab_yara_import`, and `harfanglab_yara_rule_name`; the HarfangLab YARA profile and the `harfanglab_yara_context` advisory ([RFC 0015](rfcs/0015-yara-language.md)). The YARA deployer is otherwise unchanged. Schema id unchanged. New fixtures `fixtures/platforms/harfanglab-yara-signature.yaml` and four invalid fixtures.

## platform-harfanglab 1.1

- `rule_id_bundle` removed. Legacy external-id keys fail `external_id_in_rule`; migration removes them as `external_id_unused`. Identity stays `metadata.uuid` ([RFC 0010](rfcs/0010-deployment-external-ids.md)). Schema id unchanged.

## platform-harfanglab 1.0

- `platform::harfanglab::1.0`. Sigma or YARA rule. Identity is `metadata.uuid`. No query validator. Deploy requires one of `sigma` or `yara`; validation does not.

## platform-elastic 1.3

- A block's `actions` or `exceptions` table owns its fields: deploy no longer copies them back from the tenant, so a value the table no longer sends is dropped by the `PUT`, and the rule is not unchanged while the tenant holds it ([opentide#3575](https://github.com/opentidehq/opentide/issues/3575), [RFC 0024](rfcs/0024-drift-detection.md) §11.2). Without the table they stay preserved. Schema id unchanged.

## platform-elastic 1.2

- The marker tag that opens a compiled rule's `tags` is `opentide`, lower case, as the product is spelt everywhere else (was `OpenTide`). Tenant and block tags follow it as before. A rule deployed under 1.1 or earlier keeps `OpenTide` until its next update replaces it, and Kibana matches tags case-sensitively, so a listing by tag filters on both while such rules remain. RFC 0007's examples follow. Schema id unchanged.

## platform-elastic 1.1

- Optional tenant setup key `version`: the lowest stack version among the deployments a tenant reaches, a string `MAJOR.MINOR` (`"8.19"`, `"9.5"`) or `"serverless"`. Static validation and editors MAY use the lowest declared version across a rule's target tenants to report syntax that version lacks; a tenant without it counts as the Kibana 8.19 floor. Deploy MUST NOT read the version from the cluster, which a least-privilege key may not see. Validation MAY skip `esql_metadata_id` when the lowest version is 9.4 or later. The compiled body is unchanged ([specifications#59](https://github.com/opentidehq/specifications/issues/59)).
- Advisories carry stable codes, one per condition: `lookback_zero`, `lookback_long`, `threshold_lookback`, `esql_metadata_id`, `eql_maxspan_window`, `eql_maxspan_lookback`, `risk_band`, and `technique_not_enterprise`. The EQL `maxspan` advisory is split into `eql_maxspan_window` and `eql_maxspan_lookback`, and `threshold_lookback` is separate from `lookback_long`; opentide's log events merged each pair. A non-aggregating ES|QL query has no `STATS` step; `INLINE STATS` keeps rows and does not count. Kibana 9.4 and later add `METADATA _id` themselves, so `esql_metadata_id` matters for 8.19 through 9.3 ([specifications#57](https://github.com/opentidehq/specifications/issues/57)). Schema id unchanged.

## platform-elastic 1.0

- The ATT&CK tactic table follows `att&ck::1.2` (ATT&CK 20.0): TA0005 is `Stealth` and `Defense Impairment` is TA0112, as in RFC 0007. Removed keys still staged `Defense Evasion` map to `Stealth` through a legacy-stage table. With the old `Defense Evasion` row, techniques staged only in the v19 tactics emitted no `threat` entry ([opentide#568](https://github.com/opentidehq/opentide/issues/568)).
- `platform::elastic::1.0` ([RFC 0007](rfcs/0007-elastic-security-platform.md), [specifications#17](https://github.com/opentidehq/specifications/issues/17)). Elastic Security detection rule through the Kibana detection engine API: seven rule types (`query`, `eql`, `esql`, `threshold`, `new_terms`, `threat_match`, `machine_learning`), grouped author blocks for scheduling, severity, risk, suppression, guides, exceptions, overrides, and actions, and fourteen constraint codes. `status` is required on the block. Identity is `metadata.uuid` as the Kibana `rule_id`; nothing is stored.
- Durations are single-unit shorthand (`5m`), compound shorthand (`1h10m`, `1d2h`, `2m30s`; units in `d`, `h`, `m`, `s` order, each at most once, lower case), or ISO 8601, all equivalent; Kibana receives a single-unit value ([opentide#564](https://github.com/opentidehq/opentide/pull/564)).
- `kill-process` and `suspend-process` without `field` compile to `config: {field: process.entity_id, overwrite: true}`, because Kibana rejects them without `config` ([opentide#562](https://github.com/opentidehq/opentide/pull/562)).
- Live query validation through Kibana rule preview, and the Elasticsearch checks (ES|QL pre-flight, aggregation, timestamp, and indicator match fields) before every deploy. No offline check.
- Fixtures `fixtures/valid/rule-elastic-1.0.yaml`, `fixtures/invalid/rule-elastic-esql-index.yaml`, and `fixtures/platforms/elastic.yaml`.

## platform-sysdig 1.17

- Drift: the kinds `sysdig_policy_membership`, `sysdig_policy_name` and `rule`, with their key, in sync, read, and reverse mapping ([RFC 0024](rfcs/0024-drift-detection.md)).

## platform-sysdig 1.16

- The organisation's Falco macros and lists are the top-level `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml`, beside the tenants (sysdig-falco-1.0 draft rev. 3, opentidehq/opentide#3560). A separate `platforms/sysdig-falco.toml` (1.13 to 1.15) is refused with `sysdig_falco_file_moved` and never read.

## platform-sysdig 1.15

- Plan, dry run, and `--json`: a rule row's `policies` gains `unresolved`, the tenant's listed policies a dry run cannot resolve without a snapshot. They are resolved by type at deploy and never counted as joins (opentidehq/opentide#3548).

## platform-sysdig 1.14

- Deploy of the organisation's Falco definitions, the entries of `sysdig-falco.toml` (RFC 0029, rows (a) and (f); opentidehq/opentide#3457): Falco macros and lists are written only as such entries; per tenant, entries created or updated go before any rule write, and appends that left the file after every rule delete; a failed entry holds back the rules that name it.

## platform-sysdig 1.13

- Resolution through the organisation's Falco definitions, `sysdig-falco.toml` (RFC 0029 rewritten, rows (b), (c), (e); opentidehq/opentide#3493): for each tenant the rule deploys to (the block's `tenants`, else every Sysdig tenant, with or without a snapshot), block, then the file's enabled entries for the tenant (bases with their one append), then the tenant's snapshot or, without one, the bundled defaults. A name the file defines for other tenants only, which no step defines for a tenant the rule deploys to, is `sysdig_falco_not_deployed`, an error. An append alone defines no name. The snapshot's `macros.json` and `lists.json` gain `entries` (each entry's own text), so a name's text counts each entry once.

## platform-sysdig 1.12

- **Breaking (configuration).** Tenant `policies` is a flat list, one `[[tenants.setup.policies]]` table per policy with `id` (required), `name` and `description` (labels). A rule whose block sets no `policies` joins the listed policies whose type on the tenant is the type its source joins; none is `sysdig_policy_required` (deploy before any write; offline when the tenant lists no policy, and from a snapshot for the type matching). `sysdig_policy_type_mismatch` is for a block's own `policies` only. The table keyed by policy type fails with `sysdig_tenant_policies`, with no migration. Amends RFC 0028 §8. A listed policy the tenant lacks or Sysdig manages is reported once per tenant, never per rule; new invalid fixture `tenant-policies-keyed.toml`.

## platform-sysdig 1.11

- The snapshot's `macros.json` and `lists.json` record per name `ids`, `appends`, and `managed` (RFC 0029, row (d); opentidehq/opentide#3513). An older snapshot reads them as empty.

## platform-sysdig 1.10

- The exception `comps` row says a modified operator is Falco only: Sysdig refuses it (`falco_modifier_unsupported`), as 1.9 requires (opentidehq/opentide#3499).

## platform-sysdig 1.9

- Corrected from EU3, 11 December 2026:
  - `falco_modifier_unsupported` covers every source. `= anyof (...)` was refused with `unexpected token after 'anyof'` on the Linux agent 14.8.2 (`syscall`, `k8s_audit`) and on falcocloud 0.1.5 (`okta`, `awscloudtrail`) (opentidehq/opentide#3499).
  - `evt.around[N]` takes only `=` (`falco_operator_type`).
  - New Field validation section. An unserved field is `falco_unknown_field`, an error, with two exceptions that are warnings: under `azure_platformlogs`, which Sysdig does not validate, and in an `awscloudtrail` output, which Sysdig does not validate (opentidehq/opentide#3498).
- Delete and prune drops the branch for a binding without `replaces_name`, which deployment state refuses.

## platform-sysdig 1.8

- The binding records `tuning` and `replaces_tuning` ([deployment-state 1.15](specs/deployment-state.md)): delete, prune, and a replacement's retire read whether the rule is a tuning from state, never from the tenant. A block that becomes a tuning, or stops being one, is a replacement ([specifications#148](https://github.com/opentidehq/specifications/issues/148)).

## platform-sysdig 1.7

- With a committed tenant snapshot, a bare macro or list name (and `append_to_rule`) resolves against the block and the snapshot only: the bundled Falco defaults are no longer consulted, since a default the tenant does not serve cannot be used on it. An unknown name stays `falco_unknown_macro`, `falco_unknown_list`, or `falco_unknown_rule`, an error that now names each tenant whose snapshot lacks it. Without a snapshot, unchanged. [falco-1.0](specs/objects/falco-1.0.md) (draft) resolves the same way (opentidehq/opentide#3493).

## platform-sysdig 1.6

- `falco_bare_list_operand`, an engine error: under `source: k8s_audit`, `in`, `intersects`, or `pmatch` followed by a bare word or list name instead of a list in parentheses. libsinsp accepts `ka.verb in create`, but Sysdig's `k8s_audit` validator refuses it at deploy; the other sources tested on EU3 accept it (opentidehq/opentide#3494). Additive; schema id unchanged.

## platform-sysdig 1.5

- `sysdig_policy_disabled`, a warning, when a block's policy or a tenant setup's default policy is not enabled on the tenant. Deploy's preflight and `opentide doctor --live` report it and still deploy (the rule joins the policy and runs once it is enabled); validation and the editor report it from the snapshot's `enabled`. Additive; schema id unchanged.

## platform-sysdig 1.4

- No migration path and no compatibility with sysdig-1.0's policy names or its bare-id binding: Sysdig deploy had no users. `sysdig_policy_name` is removed. A policy given by name on a block, like any item that is not a positive integer, fails with `sysdig_policy_id`, and the author replaces it with the policy id from the Sysdig console or API; a tenant's 1.0 list of names fails with `sysdig_tenant_policies`. `opentide migrate` is no longer part of the platform, and [sysdig-1.0](specs/platforms/sysdig-1.0.md)'s deprecation notice no longer names it. A Sysdig binding in deployment state is only the object form ([deployment-state 1.14](specs/deployment-state.md#sysdig-bindings)). A `platform::sysdig::1.0` block is still read under 1.1. `fixtures/invalid/rule-sysdig-policy-name.yaml` now expects `sysdig_policy_id`.

## platform-sysdig 1.3

- `platform::sysdig::1.1` in [specs/platforms/sysdig-1.1.md](specs/platforms/sysdig-1.1.md), corrected from a live Sysdig Secure SaaS tenant (EU3, 10 December 2026) ([RFC 0028](rfcs/0028-sysdig-live-tenant-corrections.md), [#132](https://github.com/opentidehq/specifications/issues/132)). Breaking: a `platform::sysdig::1.0` block is read under 1.1, and policy names, the tenant's list of policy names, `aws_cloudtrail`, and a rule with no policy are refused, each with a hint to run `opentide migrate`. Block `policies` are Sysdig policy ids; the tenant's `policies` is a table keyed by policy type of `{ id, name }` entries, `name` a label (`sysdig_policy_renamed` when it differs). A new rule needs a policy (`sysdig_policy_required`), and Sysdig-managed policies are never joined (`sysdig_policy_managed`). A closed source registry of eleven sources with their policy type and field reference: `aws_cloudtrail` fails `sysdig_source_unknown` with the fix-it `awscloudtrail` (replacing `sysdig_source`), `observation` fails `sysdig_source_managed_only`. Deploy reconciles policy membership against the policy ids deployment state records, replaces a renamed rule, leaves every holding policy before a delete or prune, runs a preflight (policy exists, type fits, not managed, name free), reads each policy before and after its `PUT`, checks every rule `PUT`'s answer (`200` without a higher `version`, or `409`), retries `429` on every method, and reports `sysdig_deploy_partial`. Engine codes `falco_unknown_macro`, `falco_unknown_list`, `falco_modifier_unsupported`, `falco_unknown_event`. `opentide sync sysdig` writes a committed tenant snapshot for offline policy, name, macro, and list checks. Fixtures: the complete and minimal blocks, the tenant, a policy as read, the create, update, and join goldens, and five invalid fixtures. Review fixes: the write check and unchanged-rule compare normalise Sysdig's answer (`source` absent is `syscall`, priority case, trailing white space, tags as a set); a replacement never leaves a detection in zero policies; `DISABLEMENT` leaves recorded and desired policies; delete and prune retire `replaces` first; failure handling and error bodies on the Datadog model (`sysdig_create_unconfirmed`, `sysdig_rule_invalid`, `sysdig_tenant_unauthorized`, `sysdig_tenant_unreachable`, `sysdig_request_failed`, `sysdig_forward_failed`); batched agent updates are a MAY; the binding records the rule's name.
- The rule comparison always compares `details.exceptions` and `details.minimumEngineVersion`, absent meaning `[]` and unset: the sentence "a key the body leaves out is not compared" let a block that dropped its last exception be judged unchanged and never sent, so the tenant kept an exception that suppresses alerts. Only keys a body's kind never sends (a tuning's `output`, `priority`, `source`) are left out. Correction; no schema change.
- Source registry corrected against the tenant's field lists: `awscloudtrail` serves no `aws.` field (the ten `aws.` fields are served only for the refused `aws_cloudtrail`), and its 96 entries are 94 distinct names; `k8s_audit` serves `ka.` and no `k8s.` field. Correction; no schema change.
- `opentide sync sysdig` writes `meta.json` only when another snapshot file changed: a re-sync of an unchanged tenant writes nothing (it said `taken` changed on every sync, which made each scheduled sync commit a diff). Clarification; no schema change.
- `meta.json` is also written when its `tenant` or `url` no longer matches the tenant's setup (a changed URL left the old one recorded), and `url` never records a user, password, query, or fragment: the snapshot is committed, and a URL can carry credentials. Clarification; no schema change.

## platform-sysdig 1.2

- [specs/platforms/sysdig-1.0.md](specs/platforms/sysdig-1.0.md) is deprecated; its policy-membership requirement points to 1.1's reconcile.

## platform-sysdig 1.1

- `--live` is `supported: false`; without `--live`, `validate query` checks the Falco condition offline. Schema id unchanged.

## platform-sysdig 1.0

- Initial field contract for `platform::sysdig::1.0` ([RFC 0014](rfcs/0014-sysdig-falco-platform.md), [specifications#8](https://github.com/opentidehq/specifications/issues/8)): a Falco condition with exceptions and private macros and lists, expanded at deploy; or a tuning of an existing rule (`append_to_rule`). Derived name, `desc`, `priority`, tags, and output. Deployed through the Sysdig Secure API only. The Falco language, exception rules, and list expansion follow libsinsp and Falco's rule loader exactly. Nine constraint codes and one advisory, `sysdig_list_self_reference`; list definition order follows Falco (a list may name a later list). Fixtures under `fixtures/platforms/sysdig/` (the API bodies) and `fixtures/valid/rule-sysdig-*.yaml`.

## platform-datadog 1.2

- Third-party, sequence, and scheduled rules, and rule references, measured on a live Cloud SIEM organisation ([RFC 0031](rfcs/0031-datadog-third-party-sequence-scheduled-rules.md), [opentide#3414](https://github.com/opentidehq/opentide/issues/3414)). New methods `third_party` (root queries with `query` and `group_by`, `detection.signal_title`, `detection.default_severity`, `detection.default_notify`, and cases on a `query`, compiled to `thirdPartyRuleOptions` and `thirdPartyCases` with the queries and cases Datadog derives from them) and `sequence` (`detection.steps` with a `condition` over queries, a `window`, and, after the first, `within`, compiled to `sequenceDetectionOptions` with a chain of transitions; case conditions name steps). New block keys `schedule` (`rrule`, `timezone`, `start`) and `calculated_fields`, the latter only with a schedule. `queries[].rules` on a `from: signals` query names other opentide rules by UUID; deploy resolves each to its Datadog id from deployment state, deploys the named rules first, and refuses before any request when one has no id on the tenant. `hardcoded` and `signal_correlation` are refused, as Datadog refuses to create them. New constraints `datadog_third_party`, `datadog_sequence`, `datadog_schedule`, `datadog_calculated_field`, and `datadog_rule_reference` (also a workspace and a deploy code). An update of a rule without a schedule sends `schedulingOptions: null` and `calculatedFields: []`; the drift compare covers `thirdPartyCases`, `schedulingOptions`, and `calculatedFields`. A create with no answer, or a `5xx`, is now looked for by its `opentide_uuid` tag among the organisation's custom rules before it is resent at most once ([opentide#3433](https://github.com/opentidehq/opentide/issues/3433)): one match records that id in deployment state (`datadog_create_confirmed`), several fail the rule (`datadog_rule_duplicated`); deploy may send up to four rules of a tenant at once, with results and deployment-state writes in plan order ([opentide#3415](https://github.com/opentidehq/opentide/issues/3415)). `--live` checks a rule's `system: datadog` hunts on Logs Search after the rule, on the tenants it reaches, each labelled `hunt <n>` ([opentide#3416](https://github.com/opentidehq/opentide/issues/3416)). Schema id unchanged. Four valid fixtures with five goldens, five invalid fixtures; the `datadog_method_unsupported` fixture is now `rule-datadog-method-hardcoded.yaml`.

## platform-datadog 1.1

- Corrected to what a live Cloud SIEM organisation accepts, refuses, and stores ([RFC 0027](rfcs/0027-datadog-live-tenant-corrections.md), [#127](https://github.com/opentidehq/specifications/issues/127)). Tags keep their case. Conditions take parentheses, a query on the right of a comparison, and one upper-case `THEN`; `threshold` numbers are whole, `anomaly` percentiles are `0.95`, `0.99`, `0.995`, or `0.999`, an `anomaly` case may have no condition, a `new_value` case has none, and every query is used by some condition. `new_value` has no window and sends `evaluationWindow: 0`, and its query may be named; the `anomaly` window is `30m`, the one Datadog stores. New keys `queries[].location`, `detection.learning_threshold`, and `detection.baseline_user_locations`. `datadog_window_order` also orders `keep_alive` and `max_duration`, and the new constraint `datadog_case_name` names every case of a block with several. A stale `version` is `409`; deploy reads Datadog's three error bodies; the drift compare fills in Datadog's method defaults and skips the anomaly window; `--live` checks a `.datadog` file on Logs Search. Schema id unchanged. Three valid fixtures with create goldens; the tag fixture is now `rule-datadog-tag.yaml`.

## platform-datadog 1.0

- Initial field contract ([RFC 0022](rfcs/0022-datadog-cloud-siem-platform.md)), written to the behaviour opentide 1.2.0 shipped: one `log_detection` rule per block; `threshold`, `new_value`, `anomaly`, and `impossible_travel`; queries with a measure, cases with a condition grammar, the `detection` and `signal` groups; derived name, severity, message, and tags; preview without notifications; validation before every write, updates only on drift with the rule's `version`; the rule id in deployment state; `--live` through the validation endpoint and Logs Search. Ten constraint codes with one invalid fixture each; a fixture tenant and request goldens under `fixtures/platforms/datadog/`, the create goldens equal to opentide 1.2.0's dry run.

## language-datadog 1.1

- Settled by the tenant probes of [opentide#1918](https://github.com/opentidehq/opentide/issues/1918) ([RFC 0027](rfcs/0027-datadog-live-tenant-corrections.md)): AND binds tighter than OR in rules and Logs Search; `&&`, `||`, and `!` are operators; `<` and `>` inside a term are literal. Profiles follow their API: `datadog_full_text_in_rule` and `datadog_unescaped_colon` become errors (but a value group of `tags`), and an open range bound is an error under `search`. New codes: `datadog_comparison_without_colon` (error), `datadog_duration_in_rule`, `datadog_cidr_as_value`, `datadog_slash_regex`, and `datadog_or_free_text` (warnings), for forms Datadog accepts and never matches. 21 codes, one invalid fixture each.

## language-datadog 1.0

- New language spec, [specs/languages/datadog-1.0.md](specs/languages/datadog-1.0.md) ([RFC 0022](rfcs/0022-datadog-cloud-siem-platform.md)), recording what opentide 1.2.0 implements: the Datadog search syntax (language id `datadog`, `.datadog` files), its grammar with AND binding tighter than OR (unverified on Cloud SIEM, [opentide#1918](https://github.com/opentidehq/opentide/issues/1918)), `rule` and `search` profiles, 16 stable `datadog_*` diagnostics (5 errors, `datadog_range` also a warning for mixed brackets; 10 warnings; the hint `datadog_unknown_attribute`), highlighting on the existing HighlightSpec captures, and the attribute, source and template-variable catalogues, none of which makes a finding. Conformance queries under `fixtures/languages/datadog/`, checked by `scripts/test_language_datadog.py`.

## platform-google-secops 1.4

- The block table names its model (`GoogleSecopsConfig`), so opentide's `spec-fields` check reads it. The `severity`, `priority`, `alerting`, and `run_frequency` descriptions state their defaults, as the Default column does.

## platform-google-secops 1.3

- A derived rule name that is a YARA-L keyword gets the prefix `r_` (a rule named `Any` is `r_any`).

## platform-google-secops 1.2

- Conformance review against Google's API reference and detection pages. `DISABLEMENT` disables a rule even when its verify or text update fails. A create is never resent after a 5xx (`google_secops_create_unconfirmed`); 429 backs off with `Retry-After`, then `RetryInfo`, then 5, 15, 60 seconds. Credentials are applied with their quota project; a token failure stops the tenant. No `runFrequency` is sent unless the block names one (Google cannot revert a rule moved off a legacy schedule). The schedule is compared as Google stores it, and cleared when removed. An archived rule is unarchived before its text is updated. The rule `scope` is compared and updated on its own. A refused delete falls back to archive on any 4xx but 401, 403, 404, 429. New warnings `google_secops_rule_execution_limited` and `google_secops_rule_compilation_failed`. A Not managed list, the regional `rep` endpoint, and corrected reasons for not resending text and for the `$risk_score` default. Schema id unchanged.

## platform-google-secops 1.1

- The derived meta no longer has `tactic`. Google documents a comma-separated list for `technique` only (its MITRE ATT&CK coverage matrix reads it and places each technique under its tactics), and its community rules carry one `tactic` value at most. `tactic` is no longer reserved, so a block may set one in `meta`. Goldens regenerated; schema id unchanged.

## platform-google-secops 1.0

- Initial field contract for `platform::google_secops::1.0` ([RFC 0019](rfcs/0019-google-secops-yara-l.md)): the rule's YARA-L sections as keys (`events`, `outcome`, `condition`, `setup`, `export` as text; `match` and `options` as YAML objects), assembled into a rule with a derived name and meta (author, description, severity, priority, ATT&CK `tactic` and `technique`, `opentide_uuid`, `opentide_version`); `severity`, `priority`, `alerting`, `run_frequency`, `schedule`, and extra `meta`; six constraint codes and three advisories. Deploy uses the Chronicle API v1 (`verifyRuleText`, `rules`, `rules/{rule}/deployment`): `PREVIEW` runs without alerting, `RELEASE` alerts, `DELETION` archives by default and never forces a delete. Live validation with `verifyRuleText`; `opentide query` through `udmSearch`. Goldens under `fixtures/platforms/google-secops/` (assembled `.yaral` text and request bodies), derived by `scripts/test_platform_google_secops.py`.

## language-yara-l 1.1

- Conformance review against Google's YARA-L pages (765 code blocks) and its 410 community rules. Search: multi-stage stages and roots that read earlier stages need no `events`, `cross join`, at most four stages; sliding windows; tumbling windows up to 30 days without joins; `w` and `mo` bound-checked; grouped fields, `raw`, and top-level maps; `meta` optional; the `window.*` functions. Both profiles: keywords case-insensitive in any mix. Rules: every `metrics.*` function with named arguments and `filter:`. Search: `math.round` with one argument. `yaral_string_escape` is a warning (Google's own rules use undocumented escapes); `yaral_nesting_depth` is removed. New errors `yaral_export_value` and `yaral_window_bound`; `yaral_outcome_aggregation` covers non-match placeholders, and `any`/`all` on a Struct map is `yaral_type`. A list of the compile errors only `verifyRuleText` checks.

## language-yara-l 1.0

- Initial language spec for YARA-L 2.0 ([specs/languages/yara-l-1.0.md](specs/languages/yara-l-1.0.md), [RFC 0019](rfcs/0019-google-secops-yara-l.md)): the `YaraLRule` and `YaraLSearch` text forms and the `YaraLSections` block form (`YaraLMatch`, `YaraLOptions`); `rule` and `search` profiles; sections (including `setup` and `export`), lexical structure, expressions, window bounds, outcome and condition rules, and limits from Google's pages; UDM and function catalogues; 28 error and 4 warning codes; a HighlightSpec mapping that adds no capture.

## language-yara 1.6

- **YARA-X 1.x is the reference language** ([RFC 0020](rfcs/0020-yara-x-reference-language.md), [specifications#93](https://github.com/opentidehq/specifications/issues/93); implementation [opentide#1225](https://github.com/opentidehq/opentide/issues/1225)), replacing libyara 4.5. Breaking for content; no schema id changes, so the spec is revised in place.
- What libyara compiled and YARA-X refuses is an error under the code of what is wrong: an unknown regexp escape or a `{` outside a repetition (`yara_regexp`), `base64` on a string under 3 bytes (`yara_string_modifier`), a string index below 1 (`yara_number_out_of_range`), `[0-0]` or a jump bound past 2^32 − 1 (`yara_hex_string`), a repeated rule modifier and a rule wildcard in `of` (`yara_parse_error`), a rule named like an imported module (`yara_rule_identifier_conflict`), `entrypoint` (`yara_undefined_identifier`, with `yara_entrypoint_deprecated`), and a module boolean used as a number (`yara_type`).
- What YARA-X compiles and libyara refused is valid: identifiers have no length limit, and the profiles do not emulate libyara's limits.
- YARA-X-only syntax (`with`, digit separators, float meta, `"""` strings, booleans in `of` tuples, hex and octal jump bounds, `.len()`, …) is part of the language. Each profile's `yara_x_syntax` (`refused` for both) replaces its `dialect`; new error `yara_x_only_syntax` reports that syntax under a refusing profile.
- `yara_x_incompatible` is retired (new Retired codes table). `yara_rule_identifier_conflict` no longer covers rule wildcards, which are a parse error.
- Modules: YARA-X's default module set less `vt` (`console`, `crx`, `cuckoo`, `dex`, `dotnet`, `elf`, `hash`, `lnk`, `macho`, `math`, `pe`, `string`, `time`, `zip`), with YARA-X's members and types. `import "magic"` and `import "vt"` are `yara_unknown_module`; `msi`, `olecf`, and `vba` are experimental in YARA-X and unknown. A module boolean compared `== 1` is `yara_suspicious_expression`; an ordering, `!=`, or arithmetic on it is `yara_type` ([opentide#1438](https://github.com/opentidehq/opentide/pull/1438)).
- Matching differences (`xor` with `fullword`, `base64`) are informative.

## language-yara 1.5

- `yara_rule_identifier_conflict` also covers a rule whose name matches a rule wildcard an earlier condition uses (libyara: "matches previously used wildcard rule set"). No code added or removed.

## language-yara 1.4

- `opentide validate query` checks YARA offline (signatures, and `.yar`/`.yara` files under the platform's profile); `--live` stays `supported: false` and never claims a tenant check. No code added or removed.

## language-yara 1.3

- Clarification from the third implementation review: the 128-character limit covers every identifier except string identifiers (`$`, `#`, `@`, `!`), including `for` and `with` variables, which libyara refuses past 128 characters. No code added or removed.

## language-yara 1.2

- Clarifications from the second implementation review: the 128-character limit applies to rule names, rule tags, and meta keys, not string identifiers (libyara and YARA-X accept longer `$` identifiers); `yara_suspicious_expression`'s non-boolean condition follows YARA-X's `non_bool_expr`, so `pe.is_dll()` and other members YARA-X types as boolean do not warn. No code added or removed.

## language-yara 1.1

- Clarifications from the first implementation review, checked against libyara 4.5.4 and YARA-X 1.23: identifiers are at most 128 characters (`yara_parse_error`); an `import` must come before the rule that uses the module (`yara_module_not_imported`); a rule named like an imported module is `yara_x_incompatible`, and `yara_rule_identifier_conflict` covers keywords only; `yara_x_incompatible` messages say what YARA-X refuses; `yara_slow_pattern` names libyara's own warnings. No code added or removed.

## language-yara 1.0

- First language spec, [specs/languages/yara-1.0.md](specs/languages/yara-1.0.md) ([RFC 0015](rfcs/0015-yara-language.md)): `YaraSignature`, the libyara 4.5 dialect with YARA-X as warnings, stable `yara_*` diagnostics, and the `bitdefender` and `harfanglab` profiles. Answers the YARA questions of [specifications#68](https://github.com/opentidehq/specifications/issues/68).

## platform-exabeam 1.0

- Prose only: Defender for Endpoint, now removed, is no longer cited as state-backed ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)).
- Initial field contract ([RFC 0018](rfcs/0018-exabeam-platform.md)): sequences with any-match or threshold conditions, correlation, suppression, delay, schedule, and outcomes; derived name, description (with ATT&CK), and severity; whole-body `PUT`; the rule UUID in deployment state; `--live` filter checks and hunts through Search. Fixtures, a fixture tenant, and request goldens under `fixtures/platforms/exabeam/`.

## language-exabeam 1.1

- New catalogue warning `exabeam_unknown_value`: a literal compared with `activity_type`, `subject`, or `outcome` that the CIM does not list ([language-server#248](https://github.com/opentidehq/language-server/pull/248)). Additive; no error added. The hunt example and the Exabeam fixtures (`fixtures/languages/exabeam/`, `fixtures/valid/rule-exabeam-sequence-1.0.yaml`, `fixtures/platforms/exabeam/`) used `activity_type:"network-connection"`, which the CIM lacks; they now use `network-session`, and the highlight golden is regenerated with `scripts/exabeam_language.py`.

## language-exabeam 1.0

- First language spec for a SIEM search language, [specs/languages/exabeam-1.0.md](specs/languages/exabeam-1.0.md) ([RFC 0018](rfcs/0018-exabeam-platform.md)): the Exabeam Query Language (language id `exabeam`, never `eql`, which is Elastic EQL), its filter and advanced grammars, `rule` and `search` profiles, the CIM field catalogue, highlighting on the existing HighlightSpec captures, and stable `exabeam_*` diagnostics. Conformance queries and highlight goldens under `fixtures/languages/exabeam/`, checked by `scripts/exabeam_language.py`.

## platform-graylog 1.1

- Clarifications from the engine's oracle run against Graylog 7.2.2 and 6.3.5. Graylog refuses `\b` and `\B` (`graylog_regex_unsupported`). `graylog_regex_quote` is a paired quote; an unpaired one does not parse (`lucene_regexp`). New `graylog_open_range` (error): Graylog's validator refuses an open range bound, so deploy cannot save it. `_exists_:source` matches every message, since the validator refuses `*` and `*:*`. The failure table names `graylog_tenant_unreachable`, `graylog_request_failed`, and a create answered 2xx without an `id` (`graylog_create_unconfirmed`). A condition nests at most 32 deep. `@` is a regex operator: `/.*@contoso\.com/` also matches `alicecontoso.com` (Graylog 7.2.2 and 6.3.5). `graylog_regex_unsupported` names every `(?…)` group, `(?:…)` included, which Graylog accepts and matches nothing with. A `DISABLEMENT` skips the pre-save query check, so a rule stays disableable after Graylog starts refusing its query. The fixture checker's condition parser requires commas between arguments. Schema id unchanged.

## platform-graylog 1.0

- Initial field contract ([RFC 0017](rfcs/0017-graylog-platform.md)): one `aggregation-v1` event definition per block. The query is in Graylog's search syntax, with an optional aggregation (`group_by` and a condition grammar compiled to Graylog's series and condition tree). Also streams, schedule, event fields (a bare field name, a template, `{template}`, or `{lookup}`), notifications, summary, and remediation. String-or-list fields. Graylog 6.3, 7.0, 7.1, and 7.2, with each request built for the detected version; the event definition id in deployment state; `--live` through `/api/search/validate`. Fixtures, a fixture tenant, and per-version request goldens under `fixtures/platforms/graylog/`.

## platform-bitdefender 1.5

- YARA profile: `yara_x_syntax: refused` replaces dialect `libyara4`. YARA-X-only syntax is `yara_x_only_syntax` until a live deploy confirms GravityZone takes it; every other YARA error is YARA-X's, and the profile does not emulate libyara's limits ([RFC 0020](rfcs/0020-yara-x-reference-language.md)). Schema id unchanged.

## platform-bitdefender 1.4

- `targets`, block and tenant default: exactly one of `endpoint_tags` and `companies` when present, a non-empty list with no blank alias (`bitdefender_targets_shape`). A tenant `targets` that breaks it fails configuration load and never means the whole company. Schema id unchanged.

## platform-bitdefender 1.3

- `--live` is `supported: false`; without `--live`, `validate query` checks YARA offline. Schema id unchanged.

## platform-bitdefender 1.2

- `detection` as a criterion field is `bitdefender_criterion_field` (error) on every target; the alert filter is written as `alert`. Aligns opentide and the language server. Schema id unchanged.

## platform-bitdefender 1.1

- Clarifications from the first implementation review, checked against Bitdefender's criteria page: the `connection` row lists its XDR fields; `File.CertificateSignedStatus`, `Connection.Protocol`, and `Registry.DataType` take `is` only; value types per relation (no booleans); one `field_path` per code so opentide and the editor agree; the `HKLU` hint for `HKEY_USERS` keys without a SID. Schema id unchanged. The fixture checker follows.

## platform-bitdefender 1.0

- Initial field contract ([RFC 0016](rfcs/0016-bitdefender-gravityzone-platform.md)): `detection` (GravityZone Basic criteria) and `yara` (`YaraSignature` plus `on_access`) kinds; severity, tags, targets, and automatic actions; derived name, description, severity, and tags; whole-payload updates; the GravityZone id in deployment state; no exclusion rules. Fixtures, a fixture tenant, and JSON-RPC goldens under `fixtures/platforms/bitdefender/`.

## sharing 1.3

- `--changed` and the production release name the production deploy by its run strategy (`opentide deploy --strategy RELEASE` on a push) instead of `--plan PRODUCTION`, which opentide 0.17.0 removed. The commit range is unchanged.

## sharing 1.2

- `rule_statuses` matches the statuses of a rule's enabled platform blocks (`configurations.<platform>` with `enabled: true`), which deploy uses and promotion rewrites. The root `status` is matched only when no enabled block has one ([opentide#583](https://github.com/opentidehq/opentide/issues/583)).

## sharing 1.1

- `.opentide/states/` holds sharing's regenerable cache and deployment's committed shards. A future subsystem states whether its state is a cache or an authoritative record and whether it is committed ([RFC 0010](rfcs/0010-deployment-external-ids.md)). Ledger fields are unchanged.

## sharing 1.0

- Production CI stage ([RFC 0006](rfcs/0006-sharing-ci.md)). `opentide setup` and `opentide setup ci` offer a sharing stage, default off (`--sharing` / `--no-sharing`, wizard checkbox "Sharing on the default branch"). When selected, the stage runs `opentide share push --changed` on a push to the default branch and does not run on a pull request or merge request. `--changed` uses the `deploy --plan PRODUCTION` diff across threat, objective, and rule files.
- Sharing system ([RFC 0005](rfcs/0005-sharing-system.md)). One `sharing.toml` whose top level holds only integration arrays (`[[misp]]`; `[[opencti]]` reserved for a later connector). Each block carries its own selection and `max_tlp`; there are no global keys. Current share state is `.opentide/states/sharing.jsonl`, one line per object and destination, with a `state` of `synced` or `retracted`.

## sharing-misp 1.0

- `objective::1.1` `opentide-relation` values include the owner of each `reuse` binding ([RFC 0011](rfcs/0011-signal-reuse.md)).
- MISP connector `sharing::misp::1.0`. Document transport via upstream `opentide` template version 5.
- Minimal `[[misp]]` block: required `name`, `url`, `api_key`, and `max_tlp`; optional `enabled`, `object_types`, `rule_statuses`, `organisation_uuid`, `publish`, `verify_ssl`.
- Publishing organisation from the block override, otherwise `metadata.organisation.uuid`. An object with neither fails. No fallback to the API key's organisation.
- Distribution derived from `metadata.tlp`. `max_tlp = "red"` shares TLP:RED. No sharing groups, file mode, title prefix, or extra tags in 1.0.
- `content_hash` is the SHA-256 of the verbatim UTF-8 object document, lowercase hex.

## validation 1.27

- In `full` scope, validation reads `.opentide/states/sysdig-falco/*.json` against `sysdig.falco.state::1.0` (`deployment_state_shape`).

## validation 1.26

- The `falco::1.0` invalid fixtures are removed with the family; the Falco definitions file's codes are configuration errors, with TOML fixtures under `fixtures/platforms/sysdig-falco/`.

## validation 1.25

- The `falco::1.0` invalid fixtures are listed with their checker codes.

## validation 1.24

- Datadog 1.2 ([RFC 0031](rfcs/0031-datadog-third-party-sequence-scheduled-rules.md)): the fixture checker applies `datadog_third_party`, `datadog_sequence`, `datadog_schedule`, `datadog_calculated_field`, and the block form of `datadog_rule_reference`, with one invalid fixture each, and the `datadog_method_unsupported` fixture is renamed `rule-datadog-method-hardcoded.yaml`.

## validation 1.23

- `microsoft_defender_custom_details_limit` and `microsoft_defender_placeholder_limit` leave the platform advisories: they are Microsoft Defender constraint codes, errors ([microsoft-defender-1.0](specs/platforms/microsoft-defender-1.0.md#constraints) 1.6). `microsoft_defender_xdr_schedule` is retired and never reported. The invalid-fixture table drops `rule-microsoft-defender-registry-key.yaml` and lists `rule-microsoft-defender-entity-identifiers.yaml`, `-custom-details-limit.yaml`, `-placeholder-limit.yaml`, and `-lookback-max.yaml`.

## validation 1.22

- The deployment-state 1.15 fixtures are listed: `sysdig-tuning-false.json`, `sysdig-tuning-policies.json`, and the valid tuning shard `00000000-0000-4000-8003-000000000012.json`. Each valid shard must be in writer form.

## validation 1.21

- The fixture checker reports a Sysdig policy given by name as `sysdig_policy_id`; `sysdig_policy_name` is removed (platform-sysdig 1.4). The Sysdig deployment-state fixtures `sysdig-policy-name.json` and `sysdig-bare-id.json` are listed.

## validation 1.20

- The fixture checker applies the Sysdig 1.1 constraints `sysdig_source_unknown`, `sysdig_source_managed_only`, `sysdig_policy_name`, `sysdig_policy_id`, and `sysdig_policy_required`, with one invalid fixture each ([RFC 0028](rfcs/0028-sysdig-live-tenant-corrections.md)).

## validation 1.19

- Datadog 1.1 ([RFC 0027](rfcs/0027-datadog-live-tenant-corrections.md)): the Datadog search syntax's new codes and changed severities, `datadog_condition_mixed` judged per group, and the tag fixture renamed `rule-datadog-tag.yaml`.

## validation 1.18

- Datadog Cloud SIEM: `datadog` joins the `--live` allowlist; advisories `datadog_condition_mixed` and `datadog_message_template`; the Datadog search syntax diagnostics ([RFC 0022](rfcs/0022-datadog-cloud-siem-platform.md)). The fixture checker applies the Datadog constraint codes.

## validation 1.17

- Microsoft Defender advisories `microsoft_defender_impacted_asset_identifier`, `microsoft_defender_custom_details_limit`, and `microsoft_defender_placeholder_limit`, and the checks of a Defender block against its query's output ([platform-microsoft-defender 1.2](specs/platforms/microsoft-defender-1.0.md#query-checks)). The fixture checker applies `microsoft_defender_entity_identifier`.

## validation 1.16

- `microsoft_defender` replaces `defender_for_endpoint` in the `--live` allowlist. Advisory `microsoft_defender_no_entities`. The fixture checker applies the Microsoft Defender constraint codes; four invalid fixtures. `leading-zero-defender-id.json` is now `leading-zero-sentinel-one-id.json` ([RFC 0021](rfcs/0021-defender-graph-beta-detection-rules.md)).

## validation 1.15

- YARA is YARA-X 1.x ([RFC 0020](rfcs/0020-yara-x-reference-language.md)): `yara_x_only_syntax` joins the YARA errors, and `yara_x_incompatible` leaves the warnings, retired. The fixture checker applies `yara_unknown_module` to `yara.signature`; new fixture `fixtures/invalid/rule-yara-unknown-module.yaml`.

## validation 1.14

- `exabeam_unknown_value` joins the Exabeam Query Language warnings (language-exabeam 1.1, [language-server#248](https://github.com/opentidehq/language-server/pull/248)).

## validation 1.13

- `google_secops` joins the `--live` allowlist: `verifyRuleText` compiles the assembled rule and creates nothing ([RFC 0019](rfcs/0019-google-secops-yara-l.md)). YARA-L (`.yaral`) is checked offline, and the `yaral_*` codes join language diagnostics. Advisories `google_secops_risk_score_missing`, `google_secops_rule_id_literal`, and `google_secops_live_frequency_unavailable`. The fixture checker applies five Google SecOps constraint codes and seven YARA-L codes; six invalid rule fixtures.

## validation 1.12

- `exabeam` joins the `--live` allowlist for its filters, through Exabeam Search, and is checked offline against the Exabeam Query Language. Advisories `exabeam_outcome_silent` and `exabeam_correlation_window`; the language's diagnostics. The fixture checker applies the Exabeam constraint codes ([RFC 0018](rfcs/0018-exabeam-platform.md)).

## validation 1.11

- `graylog_open_range` joins the Graylog dialect errors ([graylog-1.1](specs/platforms/graylog-1.0.md#query-diagnostics)).

## validation 1.10

- `graylog` is in the `--live` allowlist through `POST /api/search/validate`, and Graylog queries (Lucene, Graylog dialect) are checked offline ([RFC 0017](rfcs/0017-graylog-platform.md)). Advisories `graylog_overlapping_window`, `graylog_all_streams`, and `graylog_title_duplicate`; Graylog dialect codes `graylog_leading_wildcard`, `graylog_regex_unsupported`, `graylog_regex_operator`, `graylog_regex_quote`, `graylog_double_backslash`, and `graylog_analyzed_field`. The fixture checker applies nine Graylog constraint codes; four new invalid fixtures.

## validation 1.9

- Query validation matches `opentide validate query` as it ships (since opentide 0.19): offline by default with the analysis engine (the `queries` check on its own, plus query files), and `--live` as the tenant check with its allowlist. `crowdstrike`, `harfanglab`, `sysdig`, and `bitdefender` stay `supported: false` for `--live`. Replaces "no offline mode on any platform", which the implementation had outgrown.

## validation 1.8

- `harfanglab_yara_context` accepts any comma-joined list of `file`, `memory`, `file.pe`, `file.elf`, `file.macho`.

## validation 1.7

- `bitdefender` is excluded from query validation and checked offline. Advisories `bitdefender_registry_full_hive`, `bitdefender_contains_no_wildcard`, `bitdefender_severity_collapsed`. The fixture checker applies eleven Bitdefender constraint codes ([RFC 0016](rfcs/0016-bitdefender-gravityzone-platform.md)).

## validation 1.6

- [Language diagnostics](specs/validation.md#language-diagnostics): a language spec's errors fail validation and its warnings are reported like advisories; the YARA codes ([RFC 0015](rfcs/0015-yara-language.md)). Advisory `harfanglab_yara_context`. The fixture checker applies `harfanglab_rule_kind`, `harfanglab_yara_form`, `harfanglab_yara_section_header`, and the YARA codes that need no parser.

## validation 1.5

- `sysdig` is excluded from query validation (`supported: false`); its Falco condition is checked offline by `opentide validate` ([specs/platforms/sysdig-1.0.md](specs/platforms/sysdig-1.0.md#query-validation)). `validate query` has no offline mode on any platform. The fixture checker applies seven Sysdig constraint codes to `configurations.sysdig` blocks.

## validation 1.4

- Fixture checker code `search_language`: `response.procedure.searches[].language` set with a system other than `elastic`, or with a value other than `kuery`, `lucene`, `eql`, or `esql` ([specifications#58](https://github.com/opentidehq/specifications/issues/58)).
- Platform advisories: the eight Elastic advisory codes are warnings, reported under the same code by the CLI and editors ([specifications#57](https://github.com/opentidehq/specifications/issues/57)).

## validation 1.3

- `elastic` joins query validation, live only: Kibana rule preview plus the Elasticsearch checks. The command is `opentide validate query --platform <id> --live` on every platform in the query-validation allowlist; without `--live` it refuses and never reports a pass ([RFC 0007](rfcs/0007-elastic-security-platform.md)).
- The fixture checker applies three Elastic constraint codes (`language`, `esql_source`, `suppression_shape`) to `configurations.elastic` blocks; `fixtures/invalid/rule-elastic-esql-index.yaml` reports all three and is registered under `esql_source`.

## validation 1.2

- Checker codes for `objective::1.1` bindings: `signal_entry_mixed`, `invalid_uuid` on `reuse`, `binding_requires_1_1` ([RFC 0011](rfcs/0011-signal-reuse.md)).

## validation 1.1

- `external_id_in_rule` for a legacy external-id key at the root of any platform block, replacing the generic unknown-key error. Full-workspace validation checks every deployment-state shard, orphans included. Every `--file` target must match an object ([RFC 0010](rfcs/0010-deployment-external-ids.md)).
- Fixture checker `scripts/deployment_state_fixtures.py` and codes for `fixtures/deployment/`.

## validation 1.0

- Fixture checker codes `invalid_reviewed` and `reviewed_not_in_schema` for `metadata.reviewed` ([RFC 0008](rfcs/0008-rule-reviewed-date.md)).
- `sharing-config` checker codes and fixtures for `[[misp]]` blocks, including the merge-by-`name` fixture.
- Document specifications-repo fixture checker codes for `threat::1.0` list and `ThreatActor` encoding ([#11](https://github.com/opentidehq/specifications/issues/11), [#12](https://github.com/opentidehq/specifications/issues/12)).
- Initial normative spec bootstrapped from opentide validation pipeline.
