---
spec: falco
version: "1.0"
schema_id: falco::1.0
status: deprecated
supersedes: null
---

# Falco definition (`falco::1.0`)

## Summary

**Withdrawn before any release.** By the user's decision, an organisation's Falco macros and lists are Sysdig tenant configuration, `[[macros]]` and `[[lists]]` in `.opentide/configurations/platforms/sysdig-falco.toml`, specified by [sysdig-falco-1.0](../platforms/sysdig-falco-1.0.md). This object family is not implemented, nothing migrates, and the rest of this page is kept for the record only. Its fixtures and pin table are removed.

A Falco definition is an organisation's own Falco **macro** or **list**, kept as an opentide object and deployed to Sysdig Secure through `/api/secure/falco/macros` and `/api/secure/falco/lists`. It is either a definition of its own (a **base**) or an **append** to a definition that already exists, Sysdig's `user_known_*` and `user_expected_*` hooks included, which is how Sysdig recommends tuning its rules.

Rules name a definition as they name any macro or list. Unlike a rule block's own `macros` and `lists`, which deploy expands into the one rule that defines them ([sysdig-1.1](../platforms/sysdig-1.1.md#expansion)), a definition is deployed once, under its name, and every rule on the tenant sees it.

Sysdig assigns every definition entry an integer id, which deployment state keeps per tenant. Definitions deploy before the rules that name them. An append is deleted with its object; a base is never deleted automatically in 1.0: it is reported as retirable, and deleted only on request ([Retiring a base](#retiring-a-base)).

This spec is a draft: it is the design of [RFC 0029](../../rfcs/0029-falco-definitions.md), and becomes normative with its implementation ([opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457)). RFC 0029's affected-specs table lists what changes in other specs. The rows the definitions' model and workspace family need are applied, with their implementation (opentidehq/opentide#3513): workspace 1.8 (the family), validation 1.25 (the fixtures), sysdig-1.1 1.11 (row (d): the snapshot's per-name ids), and sysdig-1.1 1.12 (rows (b), (c), and (e): resolution through the workspace's definitions, and `sysdig_falco_not_deployed`). The deploy rows, sysdig-1.1 (a) and (f), deployment-state, and deployment, wait for the definitions' deploy.

## Requirements

Static validation and registry load:

- A definition MUST declare `metadata.schema: falco::1.0`, carry the shared metadata ([metadata](../metadata.md)), a `name`, and a `description`.
- `falco` MUST hold exactly one of `macro` and `list`. A macro MUST have a non-blank `condition` and no `items`; a list MUST have `items` and no `condition` (`falco_definition_kind`).
- The macro or list name MUST match `^[A-Za-z_][A-Za-z0-9_]*$` and MUST NOT be a Falco operator or keyword (`falco_definition_name`).
- An appended macro's condition MUST start with the word `and` or `or` (`falco_append_condition`, the code opentide's engine reports for a rule tuning): Sysdig joins a name's entries with a single space, base first. An appended list MUST add at least one item.
- `configurations` MUST hold only `sysdig`, with only the keys `enabled`, `status`, `tenants`, and `flags`; `status` is required (`falco_definition_platform`).
- Within a workspace, at most one base MAY define a name for a tenant, and a macro and a list MUST NOT share a name (`falco_definition_duplicate`). Workspace definitions MUST NOT name each other in a cycle (`falco_definition_cycle`).

Resolution:

- A bare name in a rule's condition, in a definition's condition, or in an exception value MUST be resolved in this order: the rule block's own `macros` and `lists`; then the workspace's definitions that deploy to the tenant; then the tenant's [snapshot](../platforms/sysdig-1.1.md#tenant-snapshot); then, only for a tenant without a committed snapshot, the bundled Falco defaults ([Resolution](#resolution)).
- A rule that names a workspace base which does not deploy to a tenant the rule reaches, where that tenant's snapshot (or, without one, the bundled Falco defaults) does not define the name either, MUST fail with `sysdig_falco_not_deployed` ([Resolution](#resolution)).

Deploy:

- Definitions are state-backed: deploy MUST store each entry's Sysdig id under `platforms.sysdig.<tenant>` of the definition's shard ([Deployment state](#deployment-state)), and MUST NOT find an entry by listing or by name, except to adopt one a person bound by hand ([Adoption](#adoption)).
- Deploy MUST NOT create, update, or delete an entry Sysdig manages (`origin` `Sysdig`). It MAY append to one.
- Within a tenant run, deploy MUST write definitions before the rules that name them ([Ordering](#ordering)).
- Deploy MUST NOT delete a base unless the run was asked to retire definitions and the base passes the [retire checks](#retiring-a-base). It MUST NOT delete a base on a tenant where a rule failed, was held back, or ended in `sysdig_deploy_partial` in the same run.
- A create that got no answer, or a `5xx`, MUST NOT be resent (`sysdig_create_unconfirmed`): a resent append would add a second, identical entry.
- Writes MUST follow the definition's [write safety](#write-safety): read the entry just before a `PUT`, and read it back after. Sysdig does not check a definition's `version` (the last writer wins), so deploy MUST NOT rely on Sysdig to refuse a conflicting write; it compares the `version` it recorded in the binding instead.
- A macro's condition MUST be checked offline by the analysis engine before deploy: Sysdig accepts a macro whose fields do not exist ([RFC 0029](../../rfcs/0029-falco-definitions.md), F14). A field that no catalogued source has is `falco_unknown_field`, an error. This is stricter than sysdig-1.1, where the [compile checks](../platforms/sysdig-1.1.md#compile-checks) of a rule block's own macros are a SHOULD: a rule's create is validated by Sysdig, a macro's is not (F14), so for a definition the engine is the only guard.

## Definition

### Object

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | A title for people; not the Falco name |
| `metadata` | object | yes | Shared metadata ([metadata](../metadata.md)); `schema` is `falco::1.0` |
| `description` | string | yes | Why the definition exists: the behaviour, the owner, the review date. Not sent to Sysdig |
| `falco` | object | yes | The definition ([`falco`](#falco)) |
| `configurations` | object | yes | `sysdig` only ([`configurations.sysdig`](#configurationssysdig)) |

Definitions live under `objects/falco-definitions/` (`paths.objects.falco`), one per file; [workspace](../workspace.md#core-object-families) 1.8 lists the family.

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
| `status` | string | yes | — | Deployment status ([deployment](../deployment.md)). A status whose strategy is `DISABLEMENT` or `DELETION` deletes an append, and makes a base retirable: a definition has no disabled state |
| `enabled` | boolean | no | `false` | As the shared key: when `true`, the block is active for deploy |
| `tenants` | list[string] | no | every Sysdig tenant | The tenants it deploys to |
| `flags` | list[string] | no | null | As the shared key |

### Constraints

| Code | Constraint |
|------|------------|
| `falco_definition_kind` | `falco` holds exactly one of `macro` and `list`; a macro has a non-blank `condition` and no `items`; a list has `items` (scalars) and no `condition`; an appended list adds at least one item; `append` is a boolean. |
| `falco_definition_name` | The name matches `^[A-Za-z_][A-Za-z0-9_]*$` and is not a Falco operator or keyword (`and`, `or`, `not`, `in`, `exists`, `val`, and the operators). |
| `falco_append_condition` | An appended macro's condition starts with the word `and` or `or`. |
| `falco_definition_platform` | `configurations` holds only `sysdig`; its keys are among `enabled`, `status`, `tenants`, `flags`; `status` is set. |

Workspace checks, across objects:

| Code | Check |
|------|-------|
| `falco_definition_duplicate` | Two bases of one name deploy to a common tenant, or a macro and a list share a name. |
| `falco_definition_cycle` | Workspace definitions name each other in a cycle (macros through their conditions, lists through their items), so no order deploys them. |
| `sysdig_falco_not_deployed` | A rule names a workspace base that does not deploy to a tenant the rule reaches (its `tenants`, `enabled`, or status leaves that tenant out), and no later [resolution](#resolution) step defines the name for that tenant. |

The `falco_definition_*` codes are the object's; the `sysdig_falco_*` codes are its deployment to Sysdig. sysdig-1.1's `sysdig_definition_name`, `sysdig_definition_duplicate`, and `sysdig_definition_order` stay the codes of a rule block's own `macros` and `lists`.

### Resolution

| Order | Source | Holds |
|-------|--------|-------|
| 1 | The rule block's `macros` and `lists` | Private to the rule, expanded at deploy |
| 2 | The workspace's bases that deploy to the tenant | The organisation's own names, each joined with the workspace appends to it that deploy to the tenant. An append alone defines no name |
| 3 | The tenant's snapshot (`macros.json`, `lists.json`) | Every name the tenant serves, with its entry ids, which of them append, and which Sysdig manages ([Snapshot](#snapshot)) |
| 4 | The bundled Falco default macros and lists, only for a tenant without a committed snapshot | Upstream Falco |

Resolution MUST run for each tenant the rule reaches, and a name is defined for a tenant at the first step that holds it. The tenants a rule reaches are those its block's `tenants` names, else every Sysdig tenant the workspace configures; a tenant without a committed snapshot is still reached, and resolves against step 4. With a snapshot, step 4 is skipped: a default the tenant does not serve cannot be used on it.

- **A base that does not deploy to the tenant** does not stop resolution: the name resolves for that tenant through steps 3 and 4 like any other name. It is `sysdig_falco_not_deployed`, an error naming each such tenant, only when a workspace base defines the name and no step defines it for a reached tenant.
- **An append alone defines no name.** A name whose only workspace definitions are appends resolves at the step that holds its base. When no step holds a base, the name is unknown in the rule (`falco_unknown_macro` or `falco_unknown_list`), and the append is `sysdig_falco_base_missing`.
- **A name none of the steps defines**, and no workspace base defines, is `falco_unknown_macro` or `falco_unknown_list`: an error with a snapshot, naming each reached tenant whose snapshot lacks it, and a warning without one.

A name's text, for hover and for the checks that read it, is its base's text followed by the workspace appends to it that deploy to the tenant, in the order of their workspace-relative file paths compared as byte strings: a macro's conditions joined with a single space, a list's items concatenated. A snapshot base already holds the appends deployed to it; a workspace append to it follows that text.

A workspace base shadows the snapshot's text for its name only when the snapshot's entries for that name are the base's own bound id and appends: the joined text then holds the last deployed copy. Otherwise a workspace base whose name the snapshot holds with another base is `sysdig_falco_name_taken`.

A workspace append resolves to its base in the workspace, then in the snapshot. Only without a snapshot does it fall back to the bundled Falco defaults, with a warning. An append whose base is in none of them is `sysdig_falco_base_missing`, a warning offline. The engine checks an append by parsing its base's text followed by the append's, as Sysdig joins them; with no base text (a bundled fallback), after the placeholder check `(never_true)`.

A macro's condition is checked with every catalogued source's fields allowed: a macro has no source of its own, and each rule that uses it is checked again on its own source.

### Deploy to Sysdig

#### Requests

| Call | Method and path | Body |
|------|-----------------|------|
| Create a macro | `POST /api/secure/falco/macros` | `{"name", "append", "condition": {"condition"}}` |
| Create a list | `POST /api/secure/falco/lists` | `{"name", "append", "items": {"items"}}` |
| Read | `GET /api/secure/falco/macros/{id}` (lists likewise) | — |
| Update | `PUT /api/secure/falco/macros/{id}` (lists likewise) | the create body, with `id` and the `version` just read |
| Delete | `DELETE /api/secure/falco/macros/{id}` (lists likewise) | — |
| A name's entries | `GET /api/secure/falco/macros/groups?name=<name>` (lists likewise) | — (every entry of the name, each with `id`, `origin`, `append`, `version`) |

These calls were probed on a tenant (RFC 0029, F10 to F16). A created entry answers `200` with its `id`, `version` 1, `origin` `Secure UI`, and `filename` `falco_rules_local.yaml`. An append is an entry of its own; `groups?name=` returns the base first, then the appends in id order. Sysdig is assumed to evaluate the entries as Falco joins them (the base, then the appends by id, a macro's conditions with a single space, a list's items concatenated): the storage order is observed, the evaluation order is not (RFC 0029, F2).

#### Preflight

Before any write for a definition on a tenant:

1. A **base**'s name is free: `groups?name=` holds no entry that is not an append, other than the one bound in state (`sysdig_falco_name_taken`). A Sysdig-managed base counts: opentide never redefines one.
2. An **append**'s base exists: `groups?name=` holds an entry that is not an append, or a workspace base of that name deploys to the tenant earlier in the same run (`sysdig_falco_base_missing`).
3. The entry bound in state, when there is one, is not Sysdig-managed (`sysdig_falco_managed`).

Management is judged from each entry's `origin` (`Sysdig`) in the answers of `groups?name=` and `GET`, and offline from the snapshot's `managed` ids.

#### Adoption

An entry that exists on the tenant and that no shard binds, such as a list made in the console, is adopted by writing its id into the definition's shard by hand, as `{id, name, kind, append}`. The next deploy reads it with `GET`, checks that its name, kind, and append flag match the object and that it is not Sysdig-managed (`sysdig_falco_managed`), and from then on updates it like any bound entry. Deploy never adopts an entry on its own.

#### Ordering

Per tenant, in one run:

1. Definitions that are created or updated: lists, then macros; bases before appends of the same name; a list after the workspace lists its items name; a macro after every workspace definition its condition names.
2. Rules, under sysdig-1.1's [lifecycle](../platforms/sysdig-1.1.md#lifecycle).
3. Appends that are deleted, and old entries of finished replacements. Then, only when asked, bases to retire ([Retiring a base](#retiring-a-base)).

A definition that fails holds back every rule that names it on that tenant for the run, with `sysdig_falco_failed` naming the definition.

#### Lifecycle

| Status strategy | Binding | Sysdig calls |
|-----------------|---------|--------------|
| `INERT` | any | none |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | Preflight; `POST`; the returned id is recorded |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | Finish a pending [replacement](#replacement) first. `GET` by id. A changed name or kind is a replacement. Otherwise no `PUT` when unchanged; else `PUT` with the `version` read and the write check |
| `DISABLEMENT`, `DELETION` | present | An append: `DELETE`, then remove the binding. A base: reported as retirable (`sysdig_falco_retirable`, warning); deleted only when the run retires definitions |
| `DISABLEMENT`, `DELETION` | none | `external_id_missing` (warning), no request |

A `GET` that answers `404` re-creates the entry (`sysdig_falco_recreated`, warning), or under `DISABLEMENT` and `DELETION` removes the binding. Unchanged means the same `name`, `append`, condition (trailing white space ignored), and items (in order). An orphan shard (its object deleted) is treated as `DELETION`, under `--prune`.

#### Write safety

Sysdig does not check a definition's `version`: a `PUT` with the current `version`, a stale one, or none is applied alike, and `version` rises with each write, so the last writer wins (RFC 0029, F13). The binding therefore records the entry's `version` as deploy last left it ([deployment state](#deployment-state)), and deploy:

1. reads the entry with `GET` just before its `PUT`; a `version` above the binding's means someone else wrote it since, and is reported with `sysdig_falco_changed` (warning) before deploy overwrites it with the workspace's content. A binding with no `version` (an adopted entry, or one written before this revision) gives no warning;
2. sends the `PUT` with the `version` it read (harmless, and correct should Sysdig start checking it);
3. reads the entry back: a `version` above the one the `PUT` answered, or content that differs from the body sent (compared as the [lifecycle](#lifecycle) judges unchanged), means someone else wrote it right after, and fails with `sysdig_falco_overwritten`;
4. records the read-back's `version` in the binding, as it does after a create;
5. retries a `429` after `Retry-After`, else `X-RateLimit-Reset`, else 5 seconds, up to 3 retries.

A definition's name cannot be changed by a `PUT` (F15): a rename is always a [replacement](#replacement).

#### Replacement

A changed name or kind is a replacement. The new entry is created and recorded with the old one as `replaces`, `replaces_name`, and `replaces_kind`; the rules deploy; then the old entry is deleted. An old append is deleted at once. An old base is retired only when the run retires definitions, and its `replaces` fields stay in the binding until it is. A binding that carries `replaces` makes the next deploy finish that delete first.

#### Retiring a base

Sysdig refuses to delete a macro that a rule names (`400`, `Undefined macro … used in filter`), but it deletes a list that a macro names inside a value list (`proc.name in (list)`): the name then likely reads as a literal value, and the macro silently changes meaning. Deleting a list base also deletes its appends (RFC 0029, F16; not probed for a macro, and assumed alike). And the tenant's rule conditions cannot be read in bulk. So in 1.0 a base is never deleted as a side effect of a status, a prune, or a replacement: it is reported as retirable, with its referrers when any are known, and deleted only when the run is asked to retire definitions (`deploy --retire-definitions`). Even then, deploy deletes a base only when all of these hold:

1. no rule of the run on that tenant failed, was held back, or ended in `sysdig_deploy_partial` (otherwise `sysdig_falco_retire_skipped`, warning);
2. the tenant has a committed snapshot (otherwise `sysdig_falco_unverified`);
3. no workspace rule or definition that deploys to the tenant names it, by the engine's references after block expansion, workspace appends to it included; no macro of the snapshot names it; for a list, no workspace or snapshot macro holds its name as a bare value in a value list (`in (name)`), which reads as a reference; and `groups?name=`, read live just before the `DELETE`, holds no append someone else made (otherwise `sysdig_falco_in_use`, naming each referrer).

A `DELETE` that answers `404` succeeds. Rules that only the console holds are not seen by these checks: retiring a base is the operator's decision.

#### Failure handling

As sysdig-1.1's [failure handling](../platforms/sysdig-1.1.md#failure-handling), with the definition's own codes where they differ:

- **Unconfirmed create.** A create with no answer, or a `5xx`, is not resent: `sysdig_create_unconfirmed`, naming the definition. Sysdig may have created it, and a resent append would duplicate it.
- **Refused.** A `400` on a write fails the definition with Sysdig's message, matched case-insensitively as a substring against the table below; any other `400` is `sysdig_falco_failed`.
- **Overwritten.** A read-back that shows a later write than deploy's `PUT`: `sysdig_falco_overwritten`.
- **Unauthorized, unreachable, rate limited, other answers.** `sysdig_tenant_unauthorized`, `sysdig_tenant_unreachable`, `sysdig_rate_limited`, and `sysdig_request_failed`, as for rules.

| Message | Meaning | Code |
|---------|---------|------|
| `could not find the parent` | an append whose base does not exist (observed for a macro; the list message is not probed) | `sysdig_falco_base_missing` |
| `without append flag` | a second base of a name (observed for a macro; the list message is not probed) | `sysdig_falco_name_taken` |
| `Undefined macro` | a `DELETE` that would leave a rule naming a missing macro | `sysdig_falco_in_use` |

A rename's refusal (F15) carries another append message, and falls to `sysdig_falco_failed`; deploy never sends one, since a rename is a [replacement](#replacement).

#### Deployment state

The binding under `platforms.sysdig.<tenant>` of the definition's shard is an object:

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `id` | string | yes | The entry's Sysdig id, a canonical decimal integer |
| `name` | string | yes | The macro or list name as deployed |
| `kind` | string | yes | `macro` or `list` |
| `append` | boolean | yes | Whether the entry is an append |
| `version` | integer | no | The entry's `version` as deploy last left it, from a create's answer or a read-back; absent on an adopted entry until its first write |
| `replaces` | string | no | The id of the entry a replacement is retiring |
| `replaces_name` | string | with `replaces` | That entry's name |
| `replaces_kind` | string | with `replaces` | That entry's kind |

#### Plan, dry run, and `--json`

A dry run sends nothing: it shows each definition's body, its place in the order, and, from state and the snapshot, whether it is created, updated, unchanged, replaced, deleted (an append), or retirable (a base). `deploy --json` adds, per definition and tenant, `action` (`create`, `update`, `unchanged`, `replace`, `delete`, `retirable`, `retire`), `kind`, `append`, and for a retirable base `referrers`.

#### Snapshot

sysdig-1.1's snapshot (1.11) records more per name in `macros.json` and `lists.json`, as `rules.json` does for rules: `ids` (every entry of the name), `appends` (the ids among them that append), and `managed` (the ids among them whose `origin` is `Sysdig`), beside the joined `condition` or `items`. The snapshot stays the tenant's truth: a deployed definition appears in it like any other, so a deploy that changes definitions leaves the committed snapshot behind and `sync sysdig --check` reports `sysdig_snapshot_drift` until the next sync.

### Diagnostics

| Code | Level | When |
|------|-------|------|
| `falco_definition_duplicate` | error | Two bases of a name for one tenant, or a macro and a list of one name |
| `falco_definition_cycle` | error | Workspace definitions that name each other in a cycle |
| `sysdig_falco_not_deployed` | error | A rule names a workspace base that does not deploy to a tenant it reaches, and that tenant's snapshot (or the bundled defaults, without one) lacks the name |
| `sysdig_falco_name_taken` | error (warning offline) | A base whose name the tenant already defines with another base, Sysdig's included |
| `sysdig_falco_base_missing` | error (warning offline) | An append with no base on the tenant or in the run |
| `sysdig_falco_managed` | error | The bound or adopted entry is Sysdig-managed |
| `sysdig_falco_failed` | error | A definition's write was refused; the rules that name it are held back this run |
| `sysdig_falco_overwritten` | error | A read-back after a `PUT` shows a later write: a higher `version` than the `PUT` answered, or other content |
| `sysdig_falco_changed` | warning | The entry's `version` on the tenant is above the binding's: someone wrote it since the last deploy; deploy overwrites it |
| `sysdig_falco_recreated` | warning | The bound entry was gone and was created again |
| `sysdig_falco_retirable` | warning | A base whose object asks for its deletion, kept until a run retires definitions |
| `sysdig_falco_retire_skipped` | warning | Retiring skipped: a rule of the run failed, was held back, or was partial on that tenant |
| `sysdig_falco_unverified` | error | A base to retire on a tenant with no committed snapshot |
| `sysdig_falco_in_use` | error | A base to retire that something still names |

## Relationships

- [sysdig-1.1](../platforms/sysdig-1.1.md) — the rule block, the snapshot, write safety, failure handling
- [deployment-state](../deployment-state.md) — the shard that holds the entry ids
- [deployment](../deployment.md) — statuses, `--prune`
- [validation](../validation.md) — the codes
- [workspace](../workspace.md) — the object families; `objects/falco-definitions/` is one since workspace 1.8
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
    status: PRODUCTION
    tenants: [sysdig-eu3]
    flags: [tuning]
```

Fixtures: [falco-macro-append-1.0.yaml](../../fixtures/valid/falco-macro-append-1.0.yaml), [falco-list-1.0.yaml](../../fixtures/valid/falco-list-1.0.yaml), [falco-macro-1.0.yaml](../../fixtures/valid/falco-macro-1.0.yaml); invalid [falco-two-kinds.yaml](../../fixtures/invalid/falco-two-kinds.yaml), [falco-append-condition.yaml](../../fixtures/invalid/falco-append-condition.yaml), [falco-definition-name.yaml](../../fixtures/invalid/falco-definition-name.yaml), [falco-platform-key.yaml](../../fixtures/invalid/falco-platform-key.yaml), [falco-platform-other.yaml](../../fixtures/invalid/falco-platform-other.yaml); requests [falco-list-1.0.create.api.json](../../fixtures/platforms/sysdig/falco-list-1.0.create.api.json), [falco-list-1.0.update.api.json](../../fixtures/platforms/sysdig/falco-list-1.0.update.api.json), [falco-macro-append-1.0.create.api.json](../../fixtures/platforms/sysdig/falco-macro-append-1.0.create.api.json).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 (deprecated) | 2026-12-11 | Withdrawn before any release, by the user's decision: Falco macros and lists are Sysdig configuration, `sysdig-falco.toml` ([sysdig-falco-1.0](../platforms/sysdig-falco-1.0.md), [RFC 0029](../../rfcs/0029-falco-definitions.md) rewritten). The family is removed from workspace (1.9), validation (1.26), and the metaschema pins (1.4); its fixtures are deleted. |
| 1.0 (draft rev. 5) | 2026-12-11 | Still draft. RFC 0029's rows (b), (c), and (e) are applied in sysdig-1.1 1.12, with their implementation (opentidehq/opentide#3493): rules resolve names through the workspace's definitions, and `sysdig_falco_not_deployed` is reported. A definition deploys to a tenant when it is enabled, its status's strategy is `PREVIEW`, `RELEASE`, or `UNIVERSAL`, and its `tenants` (default every tenant) include it. The deploy rows wait for the definitions' deploy. Resolution runs per reached tenant (the block's `tenants`, else every configured Sysdig tenant, with or without a snapshot); a base that does not deploy to a tenant leaves the name to that tenant's snapshot or defaults, and only a name no step defines there is `sysdig_falco_not_deployed`; an append alone defines no name; appends join after their base in file-path order. |
| 1.0 (draft rev. 4) | 2026-12-11 | Still draft. RFC 0029's rows that opentidehq/opentide#3513 implements are applied: workspace 1.8 (the family), validation 1.25 (the fixtures), and sysdig-1.1 1.11 (row (d), the snapshot's per-name `ids`, `appends`, and `managed`). Resolution through the workspace's definitions, rows (b), (c), and (e), follows with its implementation; the deploy rows wait for the definitions' deploy. |
| 1.0 (draft rev. 3) | 2026-12-11 | Still draft: with a committed snapshot, resolution skips the bundled Falco defaults, and an unknown name is an error naming the tenants that lack it (with [sysdig-1.1](../platforms/sysdig-1.1.md) 1.7). |
| 1.0 (draft rev. 2) | 2026-12-11 | Still draft: the write probes' findings (RFC 0029, F10 to F16). Sysdig does not check a definition's `version`, so the binding records it and write safety compares it before and after a `PUT` (`sysdig_falco_changed`, `sysdig_falco_overwritten` on read-back); names are immutable; Sysdig does not validate a macro's fields, so the engine's check is a MUST; three refusal messages are mapped; retiring a base is explained by F16. |
| 1.0 | 2026-12-11 | Draft ([RFC 0029](../../rfcs/0029-falco-definitions.md), [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457)). |
