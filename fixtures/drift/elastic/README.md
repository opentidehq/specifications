# elastic drift fixtures: provenance

**The files named `recorded_*` (and `compiled/recorded-*.json`) are recorded from Kibana 9.3.0, copied from opentide `crates/opentide-connectors/tests/fixtures/drift/elastic/` on `development` after opentide#3839. Every other file is synthetic.** The recording: a real Kibana and Elasticsearch 9.3.0 (Docker, security on, basic licence); `opentide deploy` created each rule, then `GET /api/detection_engine/rules?rule_id=` answered the held file, and the compiled body is the dry run's `api_request`. Ids and timestamps are redacted. `recorded_notify_action_params_changed`, `recorded_action_frequency_set_by_hand` and `recorded_notify_action_frequency_reset_to_default` are recorded answers edited by hand and stay `drifted`.

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `70f2bac1e76e2501d309f8ef69046e3b59bd001b` (`development`), `crates/opentide-connectors/tests/fixtures/drift/elastic/`. The only change is in `expected/`: each file is rewritten to the `state` form of [drift 1.6](../../../specs/drift.md#fixtures) (`state` replaces `in_sync`; `differences` is non-empty exactly when `state` is `drifted`). No case is added or changed.

- `compiled.json`, `compiled/<name>.json`: the expected body, and the others `cases.json` maps.
- `held/<case>.json`: the body the tenant holds, written by hand from the members the deploy reads.
- `expected/<case>.json`: the state and differences the read-back gives each case, checked by hand against the case.

A recorded answer replaces a synthetic one only when it is added here with its origin named in this file.

The reverse fixtures in `reverse/` are synthetic too, copied from opentide `crates/opentide-compile/tests/fixtures/drift/elastic/reverse/` at commit `71e1961c31ed947073ef578691924520da53b921`.

Variants: `own_risk`. In `own_risk` the platform block sets its own `risk` (without a variant, the block sets no `risk` and the score is derived from the alert level, so only a pair a level derives is written). The reverse fixtures for `severity` and `risk_score` are copied from opentide `crates/opentide-compile/tests/fixtures/drift/elastic/reverse/` after opentide#3841.
