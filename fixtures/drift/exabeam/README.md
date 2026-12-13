# Exabeam drift fixtures

**Every fixture here is synthetic. None is a recorded tenant answer.**

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `70f2bac1e76e2501d309f8ef69046e3b59bd001b` (`development`), `crates/opentide-connectors/tests/fixtures/drift/exabeam/`. The only change is in `expected/`: each file is rewritten to the `state` form of [drift 1.6](../../../specs/drift.md#fixtures) (`state` replaces `in_sync`; `differences` is non-empty exactly when `state` is `drifted`). No case is added or changed.

- `compiled.json` is the body of `tests/fixtures/exabeam/rule-exabeam-threshold-1.0.create.api.json`,
  which is itself the compiled output of the repository's own sample rule, not a tenant's.
- Each `held/<case>.json` is that body with the members of Exabeam's documented `RuleDetail`
  (`GET /correlation-rules/v2/rules/{ruleId}`, `correlation-get-rule-by-id`) added by hand, and
  then edited to make the case. The member names come from the vendor's OpenAPI definition;
  **the values are invented** (for example `type: "custom"`, the timestamps, `author`).
- No case was read from a live Exabeam tenant. How a real tenant fills `type`, how it answers
  members the body omitted (`scheduleConfig`, `delayConfig`, `email`) and what else it adds to a
  stored rule is unverified. `member_exabeam_documents_not` and `delay_config_left_out` hold
  the fail-safe reading for what is unknown: a member the body omits that the tenant holds, or a
  member the body sends that the tenant lacks, is drift, never in sync.

| Case | Class |
|------|-------|
| `as_exabeam_answers` | in sync: the documented server-written members |
| `number_in_another_form` | in sync: `30` and `30.0` |
| `empty_members_the_tenant_adds` | in sync: empty or `null` members the body omits |
| `delay_config_left_out`, `sent_false_the_tenant_lacks` | a sent member the tenant lacks (a `false` flag included) |
| `query_edited_by_hand`, `threshold_edited_by_hand` | field edited by hand |
| `disabled_by_hand` | disabled by hand |
| `auto_disabled`, `auto_disabled_while_still_enabled` | `autoDisabled: true`, drifted at `autoDisabled` |
| `schedule_added_on_the_tenant`, `member_exabeam_documents_not` | member added on the tenant |
| `email_recipients_edited` | the email recipients are never printed |
| `disabled_rule_held_disabled`, `disabled_rule_held_enabled`, `disabled_rule_stopped_by_exabeam` | a rule expected disabled |

A rule absent from the tenant has no held body; `tests/drift_readback.rs` covers it (`404`), and
`exabeam::audit_held`'s unit tests cover a disabled rule that is absent (in sync).

The reverse fixtures in `reverse/` are synthetic too, copied from opentide `crates/opentide-compile/tests/fixtures/drift/exabeam/reverse/` at commit `71e1961c31ed947073ef578691924520da53b921`.

Variants: `own_severity`. In `own_severity` the platform block sets its own `severity` (without a variant, the rule's shared severity is written).
