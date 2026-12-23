---
spec: modifiers
version: "1.3"
schema_id: null
status: normative
supersedes: null
---

# Tenant modifiers

## Summary

A platform configuration file (`.opentide/configurations/platforms/<platform>.toml`) may hold `[[modifiers]]`. A modifier changes a rule's platform block for the tenants a deploy sends it to, without editing the rule: for example, a lower severity in staging, a title prefix on a test tenant, or no Splunk actions for a noisy rule. Each modifier has a guard, `conditions`, and one or more typed tables of edits. Every edit is resolved and checked against the platform block's model when the configuration is read; nothing in a value is parsed for an operator.

This spec replaces the 1.2.0 `modifications` table and its in-band markers ([RFC 0026](../rfcs/0026-typed-tenant-modifiers.md)).

## Requirements

- An implementation MUST read `[[modifiers]]` with one reader, shared by `validate`, the language server, and every command that compiles or sends a rule (deploy, its dry run, and `validate query --live`).
- A modifier MUST have `conditions` and at least one edit.
- A modifier holding a `modifications` table (the 1.2.0 form, with its `prefix::`, `suffix::`, `NONE` and `NULL` markers) MUST be reported as `modifier_legacy_syntax`. The message MUST state the rewrite. Implementations MUST NOT read the legacy form, and MUST NOT deploy while a file holds it.
- Every other fault in a modifier MUST be reported as `modifier_invalid`. A deploy, its dry run, and `validate query --live` MUST refuse to run while a modifier the run reads has a fault.
- A value MUST be written as given. No string is an operator: the text `x::long` is that text, and `NONE` is the word NONE.
- An edit's path MUST resolve to a field of the platform block's model. Exception: a plugin platform with no model, whose paths are checked only for shape. The guard and the operations' rules still apply to it.
- A modifier MUST NOT edit `status`, `enabled`, `flags`, `tenants`, `schema`, or `exclusions`, nor `alert_severity` of a [`rule::2.0`](objects/rule-2.0.md#platform-block) block: a severity per tenant is an edit of the payload's own severity field. What a rule does not alert on is decided in the rule or in `exclusions.toml` ([exclusions](exclusions.md)), where it has an owner and an end.
- A modifier's paths are those of the platform's payload, which every rule revision shares, so one modifier applies to rules of every revision. A `rule::2.0` block has no `contributors`: an edit of it is `modifier_invalid_block` for such a rule.
- `validate` MUST check each rule's block as each tenant receives it, after that tenant's modifiers, and report what the block's model refuses there as `modifier_invalid_block`.

## Definition

### Shape

```toml
[[modifiers]]
name = "Staging"                     # optional
description = "Staging rules raise informational alerts"   # optional
[modifiers.conditions]
status = ["STAGING"]
[modifiers.set]
alert.severity = "Informational"
[modifiers.prefix]
alert.title = "[Staging] "
```

| Key | Type | Required | Description |
|-----|------|----------|-------------|
| `name` | string | optional | Named in findings. |
| `description` | string | optional | Free text. |
| `conditions` | [Guard](#guard-conditions) | yes | When the modifier applies. |
| `set`, `fill`, `prefix`, `suffix`, `unset` | table | at least one | The [operations](#operations). |

Any other key is `modifier_invalid`, except `modifications`, which is `modifier_legacy_syntax`.

### Guard (`conditions`)

| Condition | Type | Holds when |
|-----------|------|------------|
| `status` | non-empty list[string] | the block's status is in the list. Each item MUST be a status `deployment.toml` defines. |
| `tenants` | non-empty list[string] | the tenant is in the list. Each item MUST name one of the file's `[[tenants]]`. |
| `flags` | non-empty list[string] | the block's `flags` share at least one item with the list. |
| `schema` | non-empty list[string] | the block's [revision](versioning.md#platform-block-revisions) is in the list. Each item MUST be a live revision of the platform, written in full. Without this condition a modifier holds only for the platform's default revision. |
| `default` | `true` | always. MUST be the only condition, or stand beside `schema` alone. |

A modifier applies when every condition it gives holds. These are each `modifier_invalid`:

- an unknown status or tenant;
- an empty list;
- an unknown block revision;
- `default` beside a condition other than `schema`;
- `default = false`;
- an unknown condition key;
- a modifier with no `conditions`, or with an empty `conditions`.

**Two live revisions.** A path is resolved against the model of the revision the modifier holds for, so a modifier belongs to one: `conditions.schema` names it, and its absence means the default revision. A modifier written before a platform had a second revision therefore keeps its meaning and never reaches a block of the new one. A `schema` list with several revisions is allowed only when every path resolves, with its value, in each of them; otherwise it is `modifier_invalid`.

### Paths

An operation table's keys are paths into the block, written the way TOML nests them: `alert.title` is the `title` of the block's `alert`, and `advanced."dispatch.earliest_time"` is one key of Splunk's `advanced` map. A path resolves through the model's mapping fields to a field, or to a key of a map field. A repeated segment is just a segment.

The following are each `modifier_invalid`:

- **Unknown key.** A key the model does not define at that point. The message lists the fields there.
- **Repeated path.** Two edits in one modifier reaching one field, or a field and a field inside it.
- **Empty table.** An operation table with no entry.

### Operations

| Table | Target | Effect |
|-------|--------|--------|
| `set` | any field | Writes the value. A table value sets the nested fields it names. It never replaces the whole mapping. |
| `fill` | any field | Writes the value only where the block has none: the field is absent or `null`. An empty string is a value. |
| `prefix`, `suffix` | a free-text field | Adds the operand before or after the field's text. An absent or `null` field reads as empty. |
| `unset` | an optional field | Removes the field. Written `<path> = true`. |

These are each `modifier_invalid`:

- a `set` or `fill` value of the wrong type for its field, or outside the field's allowed values;
- a `prefix` or `suffix` on a field that is not free text, or with an operand that is not a string;
- an `unset` of a field the block requires;
- an `unset` value other than `true`.

### Order

Within a modifier, edits apply in the order the file gives them. Modifiers apply in file order, each to the block the ones before it left. Whether a modifier's guard holds is decided on the block before any modifier applies. The protected fields it reads cannot be edited.

### Per-tenant validation

`validate` reads each rule's block as each tenant of an enabled platform receives it: after the modifiers whose guards hold for that rule and tenant. It runs the block's model, field checks included, over that block. A `manual` tenant counts only when the block names it in `tenants`.

A fault the model reports on the modified block, but not on the block as written, is `modifier_invalid_block`. The finding names the tenant and the modifiers applied. An example is a `frequency` set by a modifier that is longer than the rule's own `lookback`. Tenants that receive the same modifiers MAY share one finding.

Deploy is not required to repeat this check.

### Codes

| Code | Severity | Trigger |
|------|----------|---------|
| `modifier_legacy_syntax` | error | A `modifications` table. Nothing in it is applied. The message gives the rewrite ([below](#rewriting-the-legacy-form)). A marker such as `prefix::` written under a typed table is plain text, not this code. |
| `modifier_invalid` | error | Any other fault in a modifier: guard, path, operation, type, protected field, empty table, no edit. |
| `modifier_invalid_block` | error | A block that is valid as written fails its model after a tenant's modifiers. |

### Rewriting the legacy form

| Before (through opentide 1.2.0) | Now |
|---------------------------------|-----|
| `[modifiers.modifications]` `alert.severity = "Low"` | `[modifiers.set]` `alert.severity = "Low"` |
| `alert.title = "prefix::[Staging] "` | `[modifiers.prefix]` `alert.title = "[Staging] "` |
| `name = "suffix:: (test)"` | `[modifiers.suffix]` `name = " (test)"` |
| `field = "NONE"`, or `null` | `[modifiers.unset]` `field = true` |
| Splunk: `"alert.expires" = "7d"` | `[modifiers.set]` `advanced."alert.expires" = "7d"`, or the field that sets that key: `scheduling.expires = "7d"` |
| Splunk: a `default = true` modifier, which filled keys the rule left unset | `[modifiers.fill]` on the same paths |
| Splunk: `allowed_actions = ["notable"]`, or `false` | `[modifiers.set]` `actions.allowed = ["notable"]`, or `[]` |

## Relationships

- [configuration.md](configuration.md): `platforms/*.toml`, the file that holds `[[modifiers]]` and `[[tenants]]`
- [deployment.md](deployment.md): the statuses `conditions.status` names
- [platforms/index.md](platforms/index.md): the shared block fields, including the protected `status`, `enabled`, `flags`, `tenants`, `schema` and `exclusions`
- [platforms/splunk-1.0.md](platforms/splunk-1.0.md): `advanced` and `actions.allowed`, the paths that replaced Splunk's own overlay
- [versioning.md](versioning.md#platform-block-revisions): the block revisions `conditions.schema` names
- [validation.md](validation.md): severities, and `validate`'s scope

## Defaults & overrides

A rule that no modifier's guard reaches is sent as written. A file with no `[[modifiers]]` changes nothing. Bundled platform templates ship their modifier examples commented out. Each example MUST be valid once uncommented.

## Examples

Sentinel, staging rules marked and quieter:

```toml
[[modifiers]]
name = "Staging"
[modifiers.conditions]
status = ["STAGING"]
[modifiers.set]
alert.severity = "Informational"
[modifiers.prefix]
alert.title = "[Staging] "
```

Splunk, defaults for every rule, and no actions in development:

```toml
[[modifiers]]
name = "Defaults"
[modifiers.conditions]
default = true
[modifiers.fill]
scheduling.expires = "2h"
advanced."request.ui_dispatch_app" = "SplunkEnterpriseSecuritySuite"

[[modifiers]]
name = "Development"
[modifiers.conditions]
status = ["DEVELOPMENT"]
[modifiers.set]
actions.allowed = []
trigger.severity = 1
```

Splunk, a modifier for `platform::splunk::2.0` blocks, which drops the Enterprise Security parts on a tenant that has none:

```toml
[[modifiers]]
name = "No Enterprise Security on core"
[modifiers.conditions]
schema = ["platform::splunk::2.0"]
tenants = ["core"]
[modifiers.unset]
actions.notable = true
actions.risk = true
enterprise_security = true
```

Each of these is `modifier_invalid`:

```toml
[[modifiers]]
conditions = { status = ["STAGNG"] }     # unknown status
[modifiers.set]
qeury = "x"                              # unknown field
status = "PRODUCTION"                    # protected field
```

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.2 | 2026-12-23 | `conditions.schema`: a modifier holds for one revision of a platform block, the default one when it names none, so existing files are unchanged. `default` may stand beside it ([RFC 0030](../rfcs/0030-splunk-2.0-saved-searches.md)). |
| 1.3 | 2026-12-23 | A modifier cannot edit `exclusions` ([exclusions](exclusions.md) 1.0, [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md)). An edit of it, possible before on Sentinel and Defender, is `modifier_invalid`. |
| 1.1 | 2026-12-23 | `alert_severity` of a [`rule::2.0`](objects/rule-2.0.md) block is protected; one modifier applies to rules of every revision ([RFC 0012](../rfcs/0012-rule-document-shape.md), [specifications#24](https://github.com/opentidehq/specifications/issues/24)). |
| 1.0 | 2026-12-10 | Initial spec ([RFC 0026](../rfcs/0026-typed-tenant-modifiers.md)), written after the implementation: [opentide#2677](https://github.com/opentidehq/opentide/pull/2677), merged 2026-12-09. |
