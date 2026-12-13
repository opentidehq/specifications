# Sysdig drift fixtures: provenance

**Every file here is synthetic. None is a recorded tenant answer.**

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `70f2bac1e76e2501d309f8ef69046e3b59bd001b` (`development`), `crates/opentide-connectors/tests/fixtures/drift/sysdig/`. The only change is in `expected/`: each file is rewritten to the `state` form of [drift 1.6](../../../specs/drift.md#fixtures) (`state` replaces `in_sync`; `differences` is non-empty exactly when `state` is `drifted`). No case is added or changed.

- `compiled.json`, `compiled/*.json`: the body `opentide deploy --dry-run` compiles for a rule
  (`opentide_compile::sysdig::api_body`), written by hand in that shape. `compiled.json` is a
  Falco rule; `compiled/tuning.json` a tuning (`details.append: true`, no output, priority or
  source); `compiled/with-exceptions.json` a rule with an exception; `compiled/informational.json`
  a rule whose priority is `INFORMATIONAL`.
- `held/<case>.json`: what the tenant holds, `{"rule", "policies", "recorded"}`:
  - `rule`: `GET /api/secure/rules/{id}`, or `null` when the tenant answers `404` naming the rule.
    Written from the members the deploy sends plus members the connector already reads or skips
    (`id`, `version`, `origin`, `details.description`, a condition's `components`,
    `details.minimumEngineVersion`). Their values, and the form `info` for `INFORMATIONAL`, a
    lower-case priority, an absent `source` and the `comps` of an exception, are invented to stand
    for "a read-form quirk" from what the unchanged check accepts (`sysdig::changed`); no vendor
    document or recording shows Sysdig answering them.
  - `policies`: `GET /api/v2/policies`, each with `ruleNames` (the member the deploy reads and
    writes).
  - `recorded`: the policy ids deployment state records for the rule (not a tenant answer).
- `cases.json`: per case, optionally `"compiled": "<name>"`, `"disabled": true` (a DISABLEMENT) and
  `"expect": "absent"` (a DELETION).
- `expected/<case>.json`: the state, the verdict and the differences the read-back gives each
  case today, each checked by hand against the case, and held by `tests/drift_parity.rs`.

A recorded answer (a real `GET /api/secure/rules/{id}`) replaces a synthetic one only when it is
added here with its origin named in this file. See the platform spec's **Unverified** list.

The reverse fixtures in `reverse/` are synthetic too, copied from opentide `crates/opentide-compile/tests/fixtures/drift/sysdig/reverse/` at commit `71e1961c31ed947073ef578691924520da53b921`.

Variants: `block_priority`. In `block_priority` the platform block sets its own `priority` (without a variant, the rule's shared level is written).
