# SentinelOne drift fixtures: provenance

**Every file here is synthetic. None is a recorded tenant answer.** SentinelOne's Management Console
API reference is served behind a sign-in, and no repository cassette records a read of
`GET /web/api/v2.1/cloud-detection/rules`.

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `70f2bac1e76e2501d309f8ef69046e3b59bd001b` (`development`), `crates/opentide-connectors/tests/fixtures/drift/sentinel_one/`. The only change is in `expected/`: each file is rewritten to the `state` form of [drift 1.6](../../../specs/drift.md#fixtures) (`state` replaces `in_sync`; `differences` is non-empty exactly when `state` is `drifted`). No case is added or changed.

- `compiled.json`, `compiled/*.json` (their `description` ends in the marker line `opentide: <uuid>`, [platform spec 1.6](../../../specs/platforms/sentinel-one-1.0.md#pull-request-staging); the held files carry it too): the `{data, filter}` body `opentide deploy --dry-run` compiles
  for a rule (`opentide_compile::sentinel_one::body`), written by hand in that shape.
  `compiled.json` is a single-event rule on a site; `compiled/no-cool-off.json` sets no cool-off;
  `compiled/disable.json` is a DISABLEMENT (`status: Disabled`); `compiled/correlation.json` is a
  correlation rule.
- `held/*.json`: what a console holds, one item of the `data` array of the read, written by hand from
  the members the deploy sends plus the members `sentinel_one::SELF_WRITTEN` and the scope ids
  (`accountId`, `siteId`, `groupId`) name. Their values are invented, and so are `tags` and
  `coolOffSetting` (the singular, which is no member, [#3599](https://github.com/opentidehq/opentide/issues/3599)),
  which stand for "a member added on the tenant"; no vendor document or recording shows the console
  answering them. Ids are near 1.9e18 on purpose: `ids_as_numbers` holds them as JSON numbers.
- `expected/*.json`: the verdict and differences the read-back gives each case today, each checked by
  hand against the case, and held by `tests/drift_parity.rs`.
- A rule the tenant does not hold has no `held/` file: the fixtures describe a rule that is there.
  Its states (`missing`, even when expected disabled; `not_reached`; `unreadable`) are held by
  `tests/sentinel_one_drift.rs` and the unit tests of `sentinel_one::held_rule`.

A recorded answer (a real `GET /web/api/v2.1/cloud-detection/rules?ids=`) replaces a synthetic one
only when it is added here with its origin named in this file. See the platform spec's **Unverified** list.

The reverse fixtures in `reverse/` are synthetic too, copied from opentide `crates/opentide-compile/tests/fixtures/drift/sentinel_one/reverse/` at commit `71e1961c31ed947073ef578691924520da53b921`.

Variants: `single_event`. In `single_event` the block is a single-event rule (without a variant, it is a correlation rule with sub-queries, written at `index`).

The query text of `reverse/query_single_event.json` and `reverse/sub_query.json` is S1QL 2.0 here (`event.type = ...`, `contains:anycase`), where the copied files held S1QL 1.0 (`EventType = ...`, `ContainsCIS`): the queries are opaque to the read-back, and the platform spec names S1QL 2.0 as the language of the rule queries ([sentinel-one-1.0](../../../specs/platforms/sentinel-one-1.0.md) 1.5, [RFC 0035](../../../rfcs/0035-sentinelone-s1ql-language.md)). opentide's copy follows.
