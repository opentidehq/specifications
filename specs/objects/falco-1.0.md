---
spec: falco
version: "1.0"
schema_id: falco::1.0
status: draft
supersedes: null
---

# Falco definition (`falco::1.0`)

## Summary

A Falco definition is an organisation's own Falco **macro** or **list**, kept as an opentide object and deployed to Sysdig Secure through `/api/secure/falco/macros` and `/api/secure/falco/lists`. It is either a definition of its own (a **base**) or an **append** to a definition that already exists, Sysdig's `user_known_*` and `user_expected_*` hooks included, which is how Sysdig recommends tuning its rules.

Rules name a definition as they name any macro or list. Unlike a rule block's own `macros` and `lists`, which deploy expands into the one rule that defines them ([sysdig-1.1](../platforms/sysdig-1.1.md#expansion)), a definition is deployed once, under its name, and every rule on the tenant sees it.

Sysdig assigns every definition entry an integer id, which deployment state keeps per tenant. Definitions deploy before the rules that use them, and a base is deleted only once nothing on the tenant names it.

This spec is a draft: it is the design of [RFC 0029](../../rfcs/0029-falco-definitions.md), and becomes normative with its implementation ([opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457)).

## Requirements

Static validation and registry load:

- A definition MUST declare `metadata.schema: falco::1.0`, carry the shared metadata ([metadata](../metadata.md)), a `name`, and a `description`.
- `falco` MUST hold exactly one of `macro` and `list`. A macro MUST have a non-blank `condition` and no `items`; a list MUST have `items` and no `condition` (`falco_definition_kind`).
- The macro or list name MUST match `^[A-Za-z_][A-Za-z0-9_]*$` and MUST NOT be a Falco operator or keyword (`falco_definition_name`).
- An appended macro's condition MUST start with `and` or `or` (`falco_append_condition`): Sysdig joins a name's entries with a single space, base first. An appended list MUST add at least one item.
- `configurations` MUST hold only `sysdig`, with only the keys `enabled`, `schema`, `status`, `tenants`, and `flags`; `status` is required (`falco_definition_platform`).
- Within a workspace, at most one base MAY define a name for a tenant, and a macro and a list MUST NOT share a name (`falco_definition_duplicate`). Workspace macros MUST NOT name each other in a cycle (`falco_definition_cycle`).
- A macro's condition SHOULD be checked by the analysis engine as a rule's is, with every catalogued source's fields allowed: a macro has no source of its own, and each rule that uses it is checked again on its own source.

Resolution:

- A bare name in a rule's condition, in a definition's condition, or in an exception value MUST be resolved in this order: the rule block's own `macros` and `lists`; then the workspace's definitions that deploy to the tenant; then the tenant's [snapshot](../platforms/sysdig-1.1.md#tenant-snapshot); then the bundled Falco defaults ([Resolution](#resolution)).
- A rule that names a workspace definition which does not deploy to the rule's tenant MUST fail with `sysdig_definition_not_deployed`.

Deploy:

- Definitions are state-backed: deploy MUST store each entry's Sysdig id under `platforms.sysdig.<tenant>` of the definition's shard ([Deployment state](#deployment-state)), and MUST NOT find an entry by listing or by name.
- Deploy MUST NOT create, update, or delete an entry Sysdig manages (`origin: Sysdig`). It MAY append to one.
- Within a tenant run, deploy MUST write definitions before the rules that name them, and MUST delete definitions after the rules that named them ([Ordering](#ordering)).
- Deploy MUST NOT delete a base while a rule, a definition, or another append on the tenant names it (`sysdig_definition_in_use`). An append is always deletable.
- Writes MUST follow sysdig-1.1's [write safety](../platforms/sysdig-1.1.md#write-safety): read just before a `PUT`, check the answer's `version`, retry `429`.

## Definition

### Object

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | A title for people; not the Falco name |
| `metadata` | object | yes | Shared metadata ([metadata](../metadata.md)); `schema` is `falco::1.0` |
| `description` | string | yes | Why the definition exists: the behaviour, the owner, the review date. Not sent to Sysdig |
| `falco` | object | yes | The definition ([`falco`](#falco)) |
| `configurations` | object | yes | `sysdig` only ([`configurations.sysdig`](#configurationssysdig)) |

Definitions live under `objects/falco/` (`paths.objects.falco`), one per file; [workspace](../workspace.md) gains the family when this spec is accepted.

### `falco`

| Field | Type | Required | Default | Sysdig property | Description |
|-------|------|----------|---------|-----------------|-------------|
| `macro` | string | one of `macro`, `list` | — | `name` (on `/api/secure/falco/macros`) | The macro's name |
| `list` | string | one of `macro`, `list` | — | `name` (on `/api/secure/falco/lists`) | The list's name |
| `append` | boolean | no | `false` | `append` | `true` adds this entry to the definition of that name; `false` defines it |
| `condition` | string | with `macro` | — | `condition.condition` | A Falco condition; with `append`, starting with `and` or `or`. Multiline in YAML; deploy joins lines with single spaces |
| `items` | list[string or number] | with `list` | — | `items.items` | The list's items, in order; with `append`, at least one |

A definition's condition is sent as written: names in it are not expanded, since they resolve on the tenant like the rule's. A list item that names another list stays a name, as Falco's loader resolves it.

### `configurations.sysdig`

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `status` | string | yes | — | Deployment status ([deployment](../deployment.md)). `DISABLEMENT` and `DELETION` both delete the entry (a definition has no disabled state) |
| `enabled` | boolean | no | `false` | As the shared key: when `true`, the block is active for deploy |
| `tenants` | list[string] | no | every Sysdig tenant | The tenants it deploys to |
| `flags` | list[string] | no | null | As the shared key |
| `schema` | string | no | null | Any Sysdig block schema; ignored |

### Constraints

| Code | Constraint |
|------|------------|
| `falco_definition_kind` | `falco` holds exactly one of `macro` and `list`; a macro has a non-blank `condition` and no `items`; a list has `items` (scalars) and no `condition`; an appended list adds at least one item; `append` is a boolean. |
| `falco_definition_name` | The name matches `^[A-Za-z_][A-Za-z0-9_]*$` and is not a Falco operator or keyword (`and`, `or`, `not`, `in`, `exists`, `val`, and the operators). |
| `falco_append_condition` | An appended macro's condition starts with `and` or `or`. The same code the engine reports for a rule tuning. |
| `falco_definition_platform` | `configurations` holds only `sysdig`; its keys are among `enabled`, `schema`, `status`, `tenants`, `flags`; `status` is set. |

Workspace checks, across objects:

| Code | Check |
|------|-------|
| `falco_definition_duplicate` | Two bases of one name deploy to a common tenant, or a macro and a list share a name. |
| `falco_definition_cycle` | Workspace macros name each other in a cycle, through bases or appends, so no order deploys them. |
| `sysdig_definition_not_deployed` | A rule names a workspace definition that does not deploy to the rule's tenant (its `tenants`, `enabled`, or status leaves that tenant out). |

### Resolution

| Order | Source | Holds |
|-------|--------|-------|
| 1 | The rule block's `macros` and `lists` | Private to the rule, expanded at deploy |
| 2 | The workspace's definitions that deploy to the tenant | Bases, and appends to any name |
| 3 | The tenant's snapshot (`macros.json`, `lists.json`) | Every definition the tenant serves, appends joined, ours included once deployed |
| 4 | The bundled Falco default macros and lists | Upstream Falco |

A name none of them defines is `falco_unknown_macro` or `falco_unknown_list`: an error with a snapshot, a warning without. A workspace base shadows a snapshot entry of the same name (the snapshot holds the last deployed copy). A workspace append resolves to the base wherever it is: a workspace base, else the snapshot, else the bundled defaults; an append whose base is in none of them is `sysdig_definition_base_missing`, a warning offline.

### Deploy to Sysdig

#### Requests

| Call | Method and path | Body |
|------|-----------------|------|
| Create a macro | `POST /api/secure/falco/macros` | `{"name", "append", "condition": {"condition"}}` |
| Create a list | `POST /api/secure/falco/lists` | `{"name", "append", "items": {"items"}}` |
| Read | `GET /api/secure/falco/macros/{id}` (lists likewise) | — |
| Update | `PUT /api/secure/falco/macros/{id}` (lists likewise) | the create body, with `id` and the `version` just read |
| Delete | `DELETE /api/secure/falco/macros/{id}` (lists likewise) | — |
| A name's entries | `GET /api/secure/falco/macros/groups?name=<name>` (lists likewise) | — (every entry of the name: a base, then appends, each with `id`, `origin`, `append`, `version`) |

Sysdig joins a name's entries as Falco does: the base first, then the appends by id, a macro's conditions with a single space, a list's items concatenated.

#### Preflight

Before any write for a definition on a tenant:

1. A **base**'s name is free: `groups?name=` holds no entry that is not an append, other than the one bound in state (`sysdig_definition_name_taken`). A Sysdig-managed base counts: opentide never redefines one.
2. An **append**'s base exists: `groups?name=` holds an entry that is not an append, or a workspace base of that name deploys to the tenant earlier in the same run (`sysdig_definition_base_missing`).
3. The entry bound in state, when there is one, is not Sysdig-managed (`sysdig_definition_managed`).

Management is judged live only, from each entry's `origin` (`Sysdig`) in the answers of `groups?name=` and `GET`. Offline checks use names alone: the snapshot's `macros.json` and `lists.json` record no `origin`, and need none, since any existing base makes a name taken, managed or not.

#### Ordering

Per tenant, in one run:

1. Definitions that are created or updated: lists, then macros; bases before appends of the same name; a macro after every workspace definition its condition names.
2. Rules, under sysdig-1.1's [lifecycle](../platforms/sysdig-1.1.md#lifecycle).
3. Definitions that are deleted (`DELETION`, `DISABLEMENT`, `--prune`, or a name change), in the reverse order, each after the [reference check](#references-and-delete).

A definition that fails leaves every rule that names it on that tenant undeployed for the run, with `sysdig_definition_failed` naming the definition.

#### Lifecycle

| Status strategy | Binding | Sysdig calls |
|-----------------|---------|--------------|
| `INERT` | any | none |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | Preflight; `POST`; the returned id is recorded |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | `GET` by id. A changed name or kind is a replacement: create the new entry, deploy the rules, then delete the old one under the reference check. Otherwise no `PUT` when unchanged; else `PUT` with the `version` read and the write check |
| `DISABLEMENT`, `DELETION` | present | Delete, under the reference check |
| `DISABLEMENT`, `DELETION` | none | `external_id_missing` (warning), no request |

A `GET` that answers `404` re-creates the entry (`sysdig_definition_recreated`, warning), or under `DISABLEMENT` and `DELETION` removes the binding. Unchanged means the same `name`, `append`, condition (trailing white space ignored), and items (in order).

#### References and delete

Before a base is deleted, deploy collects what names it on the tenant:

- every workspace rule that deploys to the tenant, by the engine's references of its condition and exception values after its block's own definitions are expanded;
- every other workspace definition that deploys to the tenant;
- the other entries of the name, from `groups?name=` read live just before the `DELETE` (appends someone else made);
- the tenant's other macros whose conditions name it, from the committed snapshot's `macros.json`.

The tenant's macro conditions come only from the snapshot (Sysdig serves a condition one name at a time), so a base delete MUST be refused when the tenant has no committed snapshot (`sysdig_definition_unverified`). A snapshot older than the tenant can miss a macro made since: that risk is accepted and stated in [RFC 0029](../../rfcs/0029-falco-definitions.md#drawbacks).

A base with any reference is kept, with `sysdig_definition_in_use` naming each referrer, and its binding stays. An append is deleted without the check: removing it narrows what the hook matches back to the base. A `DELETE` that answers `404` succeeds.

#### Deployment state

The binding under `platforms.sysdig.<tenant>` of the definition's shard is an object:

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `id` | string | yes | The entry's Sysdig id, a canonical decimal integer |
| `name` | string | yes | The macro or list name as deployed |
| `kind` | string | yes | `macro` or `list` |
| `append` | boolean | yes | Whether the entry is an append |

When this spec is accepted, [deployment-state](../deployment-state.md#sysdig-bindings) gains this binding beside the rule binding.

#### Write safety

As a rule's, by sysdig-1.1's [write safety](../platforms/sysdig-1.1.md#write-safety): a `PUT` carries the `version` just read, and its answer must carry a higher `version` and the body sent (`sysdig_definition_write_dropped`); a `409` is the same; a `429` is retried after `Retry-After`, else `X-RateLimit-Reset`, else 5 seconds, up to 3 retries.

#### Snapshot

`opentide sync sysdig` keeps writing what the tenant serves. Once deployed, a definition is in `macros.json` or `lists.json` like any other (an append joined into its base), so a deploy that changes definitions leaves the committed snapshot behind the tenant and `sync sysdig --check` reports `sysdig_snapshot_drift` until the next sync. Validation does not double-count: a workspace base shadows the snapshot's entry of that name, and a workspace append is not checked against the snapshot's joined text.

### Diagnostics

| Code | Level | When |
|------|-------|------|
| `falco_definition_duplicate` | error | Two bases of a name for one tenant, or a macro and a list of one name |
| `falco_definition_cycle` | error | Workspace macros that name each other in a cycle |
| `sysdig_definition_not_deployed` | error | A rule names a workspace definition that does not deploy to its tenant |
| `sysdig_definition_name_taken` | error (warning offline) | A base whose name the tenant already defines, Sysdig included |
| `sysdig_definition_base_missing` | error (warning offline) | An append with no base on the tenant or in the run |
| `sysdig_definition_managed` | error | The bound entry is Sysdig-managed |
| `sysdig_definition_in_use` | error | A base to delete that something on the tenant still names |
| `sysdig_definition_unverified` | error | A base to delete on a tenant with no committed snapshot to check its macros against |
| `sysdig_definition_failed` | error | A definition failed; the rules that name it are not deployed this run |
| `sysdig_definition_write_dropped` | error | A `PUT` answered without a higher `version` or the body sent, or `409` |
| `sysdig_definition_recreated` | warning | The bound entry was gone and was created again |

## Relationships

- [sysdig-1.1](../platforms/sysdig-1.1.md) — the rule block, the snapshot, write safety
- [deployment-state](../deployment-state.md) — the shard that holds the entry ids
- [workspace](../workspace.md) — the object families; `objects/falco/` joins them on acceptance
- [metadata](../metadata.md), [versioning](../versioning.md)
- [RFC 0029](../../rfcs/0029-falco-definitions.md) — design and alternatives

## Defaults & overrides

| Field | Default |
|-------|---------|
| `falco.append` | `false` |
| `configurations.sysdig.enabled` | `false` |
| `configurations.sysdig.tenants` | every Sysdig tenant |

## Examples

An append to Sysdig's hook for *Terminal shell in container*, which that rule excludes with `and not user_expected_terminal_shell_in_container_conditions` (the hook is `(never_true)` until appended to):

```yaml
name: CI runners may open terminal shells in build containers
metadata:
  uuid: 00000000-0000-4000-8003-000000000151
  schema: falco::1.0
  version: 1
  created: '2026-12-11'
  modified: '2026-12-11'
  tlp: clear
  author: Detection Engineering
description: |
  CI runners open an interactive shell in build containers on every job.
  Ticket SEC-1234, reviewed every quarter.
falco:
  macro: user_expected_terminal_shell_in_container_conditions
  append: true
  condition: >
    or (proc.pname in (ci_runners)
    and container.image.repository startswith registry.example.com/ci/)
configurations:
  sysdig:
    enabled: true
    schema: platform::sysdig::1.1
    status: PRODUCTION
    tenants: [sysdig-eu3]
    flags: [tuning]
```

Fixtures: [falco-macro-append-1.0.yaml](../../fixtures/valid/falco-macro-append-1.0.yaml), [falco-list-1.0.yaml](../../fixtures/valid/falco-list-1.0.yaml), [falco-macro-1.0.yaml](../../fixtures/valid/falco-macro-1.0.yaml); invalid [falco-two-kinds.yaml](../../fixtures/invalid/falco-two-kinds.yaml), [falco-append-condition.yaml](../../fixtures/invalid/falco-append-condition.yaml), [falco-definition-name.yaml](../../fixtures/invalid/falco-definition-name.yaml), [falco-platform.yaml](../../fixtures/invalid/falco-platform.yaml); requests [falco-list-1.0.create.api.json](../../fixtures/platforms/sysdig/falco-list-1.0.create.api.json), [falco-list-1.0.update.api.json](../../fixtures/platforms/sysdig/falco-list-1.0.update.api.json), [falco-macro-append-1.0.create.api.json](../../fixtures/platforms/sysdig/falco-macro-append-1.0.create.api.json).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-12-11 | Draft ([RFC 0029](../../rfcs/0029-falco-definitions.md), [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457)). |
