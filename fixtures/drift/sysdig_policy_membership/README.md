# Sysdig policy membership drift fixtures: provenance

**Every file here is synthetic. None is a recorded tenant answer.**

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `70f2bac1e76e2501d309f8ef69046e3b59bd001b` (`development`), `crates/opentide-connectors/tests/fixtures/drift/sysdig_policy_membership/`. The only change is in `expected/`: each file is rewritten to the `state` form of [drift 1.5](../../../specs/drift.md#fixtures) (`state` replaces `in_sync`; `differences` is non-empty exactly when `state` is `drifted`). No case is added or changed.

- `compiled.json`: what `opentide drift` expects of one rule on one tenant
  (`sysdig::kinds::membership_request`, after the desired policies are resolved): the rule's `uuid`
  and `rule` name, the `desired` policies (the block's own, or the tenant's policies of the type its
  source joins), the policies deployment state `recorded` for it, and whether it is `disabled`.
  A case's `input` overlays members of it.
- `held/<case>.json`: `{"policies": [...]}`, the tenant's policies: each is the answer of
  `GET /api/v2/policies/{id}` (and its entry of `GET /api/v2/policies`), with `ruleNames`, which the
  deploy reads and writes. A desired or recorded policy that is not listed answers `404` naming it.
  The members other than `id` and `ruleNames` are invented.
- `expected/<case>.json`: one finding per policy desired or recorded, and one information note for
  each other policy that holds the rule (`sysdig_policy_unrecorded`, never drift), each checked by
  hand against the case and held by `tests/drift_parity.rs`.

A recorded answer replaces a synthetic one only when it is added here with its origin named in this
file. See the platform spec's **Unverified** list.
