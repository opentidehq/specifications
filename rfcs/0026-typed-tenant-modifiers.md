# RFC 0026: Typed tenant modifiers

- **RFC:** 0026
- **Title:** Typed tenant modifiers: explicit edit tables checked against the block's model
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-10
- **Accepted:** 2026-12-10, by the owner. This RFC is retroactive: the implementation, [opentide#2677](https://github.com/opentidehq/opentide/pull/2677), merged on 2026-12-09, before any spec covered modifiers. It records the decision that change made. The normative text is:
  - [specs/modifiers.md](../specs/modifiers.md) 1.0 (new);
  - [specs/platforms/splunk-1.0.md](../specs/platforms/splunk-1.0.md) 1.1;
  - [specs/configuration.md](../specs/configuration.md) 1.1;
  - [specs/platforms/index.md](../specs/platforms/index.md) 1.14.
- **Issue:** [#125](https://github.com/opentidehq/specifications/issues/125)
- **Implementation:** opentidehq/opentide [#2672](https://github.com/opentidehq/opentide/issues/2672) (issue) and [#2677](https://github.com/opentidehq/opentide/pull/2677) (PR); the design notes are in opentide's `docs/internal/modifiers.md`.

## Summary

A platform file's `[[modifiers]]` change a rule's block per tenant. They used to be one `modifications` table of dotted keys whose values carried operators in band: `prefix::`, `suffix::`, and the magic strings `NONE` and `NULL`. Splunk also had a second engine, with its own condition and precedence rules.

This RFC replaces that with five explicit tables:
- `set`;
- `fill`, which writes only where the block has no value;
- `prefix` and `suffix`;
- `unset`.

Their paths are TOML's own nesting, resolved against the platform block's model when the file is read. One reader and one engine serve every platform. The legacy form is refused with `modifier_legacy_syntax`, whose message gives the rewrite. There is no migration command. `validate` also checks each rule as each tenant receives it, after its modifiers (`modifier_invalid_block`).

## Motivation

No spec defined modifiers. The only normative text was two sentences on Splunk's overlay. The behaviour was what opentide's port of the Python engine did, and it was unsound. Each of these defects was reproduced on opentide `development` at `d2ee102`:

- **D0. Splunk applied modifiers whose conditions did not all hold.** `tenants` and `flags` overwrote the `status` result, so a `STAGING` and `core` modifier also applied to a `PRODUCTION` rule on `core`.
- **D1–D3. Any `::` in a value was an operator.** An ES|QL `x::long` cast was sent as `long`. A suffix whose text contained `::` was cut short.
- **D4. `NONE` and `NULL` were magic strings.** The literal words could not be written.
- **D5, D16. Unknown fields were dropped silently.** Three of the fourteen bundled template examples (CrowdStrike, SentinelOne, HarfangLab) edited fields that do not exist.
- **D7, D8. `prefix` on a non-string or a mapping replaced it.** It turned `5` into `"P5"` and a table into a string, so the rule failed only later, during the deploy.
- **D10, D11, D12.** Two spellings of one path collided. A dead `default` beside another condition was accepted. A misspelt status or tenant never matched, with no error.
- **D13. A modifier could rewrite `status`, `enabled`, `tenants` and `schema`.** These are the fields that route and gate the rule, and they were changed after its conditions were read.
- **D14. Nothing checked the modified block before the deploy sent it.**
- **D15. Two engines read one table with two meanings.**

Everyone who deploys with modifiers is affected: a modifier could silently do nothing, do something else, or send a broken query.

## Detailed design

The normative text is [specs/modifiers.md](../specs/modifiers.md). In summary:

1. **Guard.** `conditions` takes `status`, `tenants` and `flags` as non-empty lists, and all of them must hold. `default = true` stands alone. A status must be one `deployment.toml` defines, and a tenant one of the file's `[[tenants]]`.
2. **Operations.**
   - `set`: writes the value.
   - `fill`: writes only where the field is absent or `null`. It replaces Splunk's "default modifiers fill gaps", and every platform has it.
   - `prefix` and `suffix`: free text only.
   - `unset`: written `<field> = true`, on optional fields only.
3. **Paths.** TOML's own dotted keys, resolved once against the block model's schema, through mappings and map fields such as Splunk's `advanced`. Each of these is `modifier_invalid`:
   - an unknown field, with the message listing the fields there;
   - a wrong type or a value outside the field's choices;
   - two edits of one field;
   - an empty table;
   - an edit of `status`, `enabled`, `flags`, `tenants` or `schema`.
4. **Order.** Edits and modifiers apply in file order. Guards are read on the block as written.
5. **One reader, one engine.** `validate`, the language server, deploy, its dry run and `validate query --live` all read through the same function and report the same faults. A deploy refuses to run while any modifier it reads is wrong.
6. **Per-tenant validation.** `validate` runs the block model over each (rule, tenant) block after modifiers. A fault that appears only there is `modifier_invalid_block`, naming the tenant and the modifiers applied.
7. **Splunk.**
   - The overlay of flat `savedsearches.conf` keys is removed.
   - A key that no block field sets is a path under the existing `advanced` map: `advanced."alert.expires"`.
   - `allowed_actions` becomes the new optional block field `actions.allowed`: the actions of the tenant's `actions_enabled` this rule may trigger. Unset means every one, and `[]` means none.

   [specs/platforms/splunk-1.0.md](../specs/platforms/splunk-1.0.md) moves to 1.1. The `schema_id` stays `platform::splunk::1.0`, because the field is additive and optional.
8. **Legacy form.** A `modifications` table is `modifier_legacy_syntax`, and nothing in it is applied. Under the typed tables, `prefix::`, `NONE` and `NULL` are plain text. The rewrite table is in the spec.

Affected specs:
- `specs/modifiers.md` (new);
- `specs/platforms/splunk-1.0.md`;
- `specs/configuration.md`;
- `specs/platforms/index.md`.

The other impacts:
- **`schema_id`:** none changes.
- **Fixtures:** `fixtures/platforms/splunk.yaml` gains `actions.allowed`. Modifiers live in TOML configuration, which the fixture checker does not read, so the spec's examples carry them.
- **Vocabularies:** none.

## Drawbacks

- **Breaking for every workspace that uses modifiers.** Nothing deploys until the file is rewritten. Few workspaces use modifiers, and the refusal names the rewrite.
- **No migration command.** The rewrite needs choices the legacy form never recorded:
  - whether a Splunk key fills a gap or overrides;
  - whether it belongs to a block field or to `advanced`.

  So the author writes it once.
- **This RFC follows its implementation.** The spec process was skipped for opentide#2677, and this RFC records the decision after the fact.

## Alternatives

- **Keep `modifications` and parse its strings strictly.** Rejected: the ambiguity becomes permanent spec, because a literal `NONE` or a value that starts with `prefix::` can never be written.
- **Add `opentide migrate modifiers`.** Rejected for the reason under Drawbacks: the tool would have to guess the choices above.
- **Keep Splunk's own overlay beside the generic engine.** Rejected: two meanings for one table were the cause of D0 and D15.

## Unresolved questions

- None block the spec. opentide leaves follow-up work on the engine, not on the contract: a deploy-plan benchmark budget, and adding the engine as a Verus proof target, since a closed set of operations on resolved paths has an exact spec.

## References

- [opentide#2672](https://github.com/opentidehq/opentide/issues/2672), "Modifiers: one typed engine, no in-band string operators"
- [opentide#2677](https://github.com/opentidehq/opentide/pull/2677), the implementation (breaking)
- [opentide#2587](https://github.com/opentidehq/opentide/issues/2587), the Verus epic, which set the legacy engine aside
- opentide `docs/usage/configuration.md#modifiers` (user docs) and `docs/internal/modifiers.md` (defects D0–D16 and the design)
