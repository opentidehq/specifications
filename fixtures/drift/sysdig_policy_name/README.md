# Sysdig policy name drift fixtures: provenance

**Every file here is synthetic. None is a recorded tenant answer.**

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `70f2bac1e76e2501d309f8ef69046e3b59bd001b` (`development`), `crates/opentide-connectors/tests/fixtures/drift/sysdig_policy_name/`. The only change is in `expected/`: each file is rewritten to the `state` form of [drift 1.6](../../../specs/drift.md#fixtures) (`state` replaces `in_sync`; `differences` is non-empty exactly when `state` is `drifted`). No case is added or changed.

- `compiled.json`, `compiled/*.json`: the request `opentide drift` builds for a policy of
  `tenants.setup.policies` that has a `name` label (`sysdig::kinds::policy_name_request`): its id
  (`policy`) and the `label`.
- `held/<case>.json`: what `GET /api/v2/policies/{id}` answers, or `null` when the tenant answers
  `404` naming the policy. Written from the members the deploy reads (`id`, `name`, `type`,
  `enabled`, `version`); the values are invented.
- `expected/<case>.json`: the state and differences the read-back gives each case today, each
  checked by hand and held by `tests/drift_parity.rs`, beside `sysdig::policy_renamed`, the check
  behind the deploy's `sysdig_policy_renamed` warning.

A recorded answer replaces a synthetic one only when it is added here with its origin named in this
file. See the platform spec's **Unverified** list.
