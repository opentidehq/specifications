# CrowdStrike drift fixtures: provenance

**Every file here is synthetic. None is a recorded tenant answer.**

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `70f2bac1e76e2501d309f8ef69046e3b59bd001b` (`development`), `crates/opentide-connectors/tests/fixtures/drift/crowdstrike/`. The only change is in `expected/`: each file is rewritten to the `state` form of [drift 1.6](../../../specs/drift.md#fixtures) (`state` replaces `in_sync`; `differences` is non-empty exactly when `state` is `drifted`). No case is added or changed.

- `compiled.json`, `compiled/*.json`: the body `opentide deploy --dry-run` compiles for a rule
  (`opentide_compile::crowdstrike`), written by hand in that shape. `compiled.json` is an update, a
  one-rule list with the id; `compiled/create-form.json` is a create, the rule alone;
  `compiled/no-tactic.json` is a rule whose block sets no tactic or technique;
  `compiled/disable.json` is a DISABLEMENT (`status: inactive`).
- `held/*.json`: what a tenant holds, written by hand from the members the deploy sends plus the
  server-written members `crowdstrike::WRITTEN_BY_FALCON` names (`id`, `rule_id`, `created_on`,
  `last_updated_on`, `version`, `user_id`, `user_uuid`). The values of those members, and members
  such as `assigned_to` and `search.sample`, are invented to stand for "a member added on the
  tenant"; no vendor document or recording shows Falcon answering them.
- `expected/*.json`: the verdict and differences the read-back gives each case today, each checked
  by hand against the case, and held by `tests/drift_parity.rs`.

A recorded answer (a real `GET /correlation-rules/entities/rules/v1?ids=`) replaces a synthetic
one only when it is added here with its origin named in this file. See the platform spec's **Unverified** list.

The reverse fixtures in `reverse/` are synthetic too, copied from opentide `crates/opentide-compile/tests/fixtures/drift/crowdstrike/reverse/` at commit `71e1961c31ed947073ef578691924520da53b921`.
