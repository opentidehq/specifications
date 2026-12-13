# splunk drift fixtures: provenance

**Every file here is synthetic. None is a recorded tenant answer.**

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `70f2bac1e76e2501d309f8ef69046e3b59bd001b` (`development`), `crates/opentide-connectors/tests/fixtures/drift/splunk/`. The only change is in `expected/`: each file is rewritten to the `state` form of [drift 1.6](../../../specs/drift.md#fixtures) (`state` replaces `in_sync`; `differences` is non-empty exactly when `state` is `drifted`). No case is added or changed.

- `compiled.json`, `compiled/<name>.json`: the expected body, and the others `cases.json` maps.
- `held/<case>.json`: the body the tenant holds, written by hand from the members the deploy reads.
- `expected/<case>.json`: the state and differences the read-back gives each case, checked by hand against the case.

A recorded answer replaces a synthetic one only when it is added here with its origin named in this file.

The reverse fixtures in `reverse/` are synthetic too, copied from opentide `crates/opentide-compile/tests/fixtures/drift/splunk/reverse/` at commit `71e1961c31ed947073ef578691924520da53b921`.

Variants: `own_severity`. In `own_severity` the platform block sets its own `trigger.severity` (without a variant, the rule's shared severity is written). `severity_as_a_float.json` holds `5.0`, an equivalent form the reverse mapping accepts; Splunk itself answers settings as text (`"5"`).
