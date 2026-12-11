# RFC 0029: Falco definitions, an organisation's macros and lists as opentide objects

- **RFC:** 0029
- **Title:** Falco definitions: an organisation's own Falco macros and lists, and its appends to Sysdig's hooks, as opentide objects
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-11
- **Spec:** [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md) 1.0 (`falco::1.0`, draft)
- **Issue:** [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457), part of [#3459](https://github.com/opentidehq/opentide/issues/3459)
- **Implementation:** [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457)
- **Related:** [RFC 0028](0028-sysdig-live-tenant-corrections.md) (sysdig-1.1, the snapshot and write safety), [RFC 0014](0014-sysdig-falco-platform.md) (why a rule's own macros and lists are expanded, not deployed), [RFC 0010](0010-deployment-external-ids.md) (deployment state)

## Summary

Sysdig tunes its rules through **macros**: each managed rule excludes a hook such as `user_expected_terminal_shell_in_container_conditions` with `and not`, and the hook is `(never_true)` until a customer **appends** to it. opentide cannot do that today. A rule block's own `macros` and `lists` are expanded into the one rule that defines them ([RFC 0014](0014-sysdig-falco-platform.md)), so nothing opentide deploys reaches a macro Sysdig's rules use, and an organisation that keeps its exclusions in Sysdig keeps them outside its repository.

This RFC adds an object family, the **Falco definition** (`falco::1.0`, in [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md)): one Falco macro or list, either defined by the organisation (a **base**) or appended to a definition that exists. Each is deployed to Sysdig through `/api/secure/falco/macros` or `/api/secure/falco/lists`, its entry id kept in deployment state per tenant. Definitions deploy before the rules that name them; a base is deleted only once nothing on the tenant names it; validation resolves the workspace's definitions before the tenant snapshot.

The change is additive: a new family, a new deploy step on Sysdig, and one more step in the resolution order. No existing object changes meaning. The spec is a draft until opentide implements it.

## Motivation

| Today | With `falco::1.0` |
|-------|-------------------|
| Tuning a Sysdig rule means copying it (a fork that stops receiving Sysdig's fixes) or an `append_to_rule` tuning per rule | One append to the hook the rule already excludes, in the repository, reviewed like a rule |
| A macro or list two opentide rules share is copied into both blocks, and expanded into both | One definition, deployed once, named by both rules |
| The tenant's own definitions (34 lists made in the console on the tenant this RFC records) live outside any repository | They can be written as definitions and deployed from the repository |
| Validation knows the tenant's names only through the snapshot | It also knows the workspace's, before they are deployed |

[RFC 0014](0014-sysdig-falco-platform.md) chose expansion so that two rules defining one name could not overwrite each other on the tenant. That reason stands for a rule's *private* definitions. A definition object answers it differently: the workspace owns the name once (`falco_definition_duplicate`), deploy owns the entry by id, and an append adds an entry of its own instead of rewriting anyone's.

Why a family, not a block key: a definition has no rule of its own, no severity, no ATT&CK mapping, and no detection model. It is reviewed, versioned, promoted, and retired on its own lifecycle, the way rules are, and its references run from rules to it. Every one of those is what opentide's object families give.

## Research

### Sources

| Label | Source | Date |
|-------|--------|------|
| `[live-read]` | The Sysdig Secure SaaS tenant of RFC 0028 (EU3), read with `GET` only | 2026-12-11 |
| `[live]` | The same tenant's rules API, probed in the RFC 0028 survey | 2026-12-10 |
| `[sync]` | opentide's snapshot reader (`crates/opentide-connectors/src/sysdig_catalog.rs`, [opentidehq/opentide#3473](https://github.com/opentidehq/opentide/pull/3473)) | 2026-12-11 |
| `[tf]` | Sysdig's Terraform provider (`draios/terraform-provider-sysdig`): the `sysdig_secure_macro` and `sysdig_secure_list` resources (`name`, `append`, `condition` or `items`) | as cited by RFC 0028 |

### Findings

| # | Finding | Label | Evidence |
|---|---------|-------|----------|
| F1 | A name can have several entries: a base and appends, each with its own id | `[sync]`, `[tf]` | `GET /api/secure/falco/macros/groups?name=` (lists likewise) returns every entry of the name |
| F2 | Sysdig joins a name's entries as Falco does: base first, appends by id, conditions with a single space, items concatenated | `[sync]` | The snapshot reader's `macro_of` and `list_of`, tested on `x` + `and a` + `and b` = `x and a and b` |
| F3 | An entry is `{id, name, origin, versionId, filename, append, version, createdOn, modifiedOn}` with `condition: {condition}` for a macro or `items: {items}` for a list | `[live-read]` | `groups?name=container`, `groups?name=shell_binaries` |
| F4 | Sysdig-managed entries are marked by `origin: Sysdig`; macros and lists carry no `templateId` or `isDefault` | `[live-read]` | All 905 macros are published by Sysdig; 351 of the 385 lists are Sysdig's and 34 were made in the console (`origin: Secure UI`) |
| F5 | Every name on the tenant has one entry today: nobody has appended yet | `[live-read]` | `ids` has length 1 for each of the 905 macro and 385 list summaries |
| F6 | Sysdig's rules expose tuning hooks: 38 `user_known_*` macros and the `user_expected_*` conditions, each `(never_true)` or `(k8s_audit_never_true)` until appended to | `[live-read]` | `user_known_package_manager_in_container`, `user_expected_terminal_shell_in_container_conditions` |
| F7 | *Terminal shell in container* excludes `user_expected_terminal_shell_in_container_conditions` with `and not` | `[live-read]` | Its condition, read with `GET /api/secure/rules/groups?name=` |
| F8 | Rule writes: a stale-`version` `PUT` answers `200` and is dropped; a `429` asks for a retry | `[live]` | RFC 0028, V2 and V20; definitions are assumed to behave the same until probed |

The write calls for definitions (`POST`, `PUT`, `DELETE` on `/api/secure/falco/macros` and `/api/secure/falco/lists`) are those of the Terraform provider and were not probed: this RFC made no write ([question 3](#unresolved-questions)).

## Detailed design

The normative text is [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md); where they differ, the spec wins.

### 1. Affected specs

| Spec | Version | Change |
|------|---------|--------|
| [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md) | new, 1.0, `falco::1.0`, draft | The family, its validation, its resolution, and its deployment to Sysdig |
| [specs/platforms/sysdig-1.1.md](../specs/platforms/sysdig-1.1.md) | unchanged now | On acceptance: the resolution order gains the workspace's definitions between a block's own and the snapshot; deploy runs the definition step around the rule step. The snapshot's `macros.json` and `lists.json` keep their shape: management is judged live only, from `origin`, so they need no `origin` or `managed` field |
| [specs/deployment-state.md](../specs/deployment-state.md) | unchanged now | On acceptance: the Sysdig binding of a definition, `{id, name, kind, append}` |
| [specs/workspace.md](../specs/workspace.md) | unchanged now | On acceptance: `objects/falco/` (`paths.objects.falco`) |
| Vocabularies | none | — |

### 2. Complete object

Every key the spec defines, equal to [falco-macro-append-1.0.yaml](../fixtures/valid/falco-macro-append-1.0.yaml) (a test):

```yaml
name: CI runners may open terminal shells in build containers   # a title for people
metadata:
  uuid: 00000000-0000-4000-8003-000000000151
  schema: falco::1.0                                               # the new family
  version: 1
  created: '2026-12-11'
  modified: '2026-12-11'
  tlp: clear
  author: Detection Engineering
description: |                                                     # why; never sent to Sysdig
  CI runners open an interactive shell in build containers on every job.
  Ticket SEC-1234, reviewed every quarter.
falco:
  macro: user_expected_terminal_shell_in_container_conditions      # Sysdig name; a macro (or `list:`)
  append: true                                                     # Sysdig append: add an entry to that name
  condition: >                                                     # Sysdig condition.condition, lines joined
    or (proc.pname in (ci_runners)
    and container.image.repository startswith registry.example.com/ci/)
configurations:
  sysdig:
    enabled: true
    schema: platform::sysdig::1.1                                  # accepted, ignored
    status: PRODUCTION                                             # required: the deploy strategy
    tenants: [sysdig-eu3]
    flags: [tuning]
```

`ci_runners` is a workspace list ([falco-list-1.0.yaml](../fixtures/valid/falco-list-1.0.yaml)): it is not expanded into the macro, since both are deployed and resolve on the tenant.

### 3. Minimal object

[falco-macro-1.0.yaml](../fixtures/valid/falco-macro-1.0.yaml), a base macro on every Sysdig tenant once enabled:

```yaml
name: Build containers
metadata:
  uuid: 00000000-0000-4000-8003-000000000152
  schema: falco::1.0
  version: 1
  created: '2026-12-11'
  modified: '2026-12-11'
  tlp: clear
description: |
  Containers built from the CI registry.
falco:
  macro: ci_build_container
  condition: container.image.repository startswith registry.example.com/ci/
configurations:
  sysdig:
    status: PRODUCTION
```

### 4. Fields

| Key | Type | Required | Default | Allowed values | Sysdig property | Notes |
|-----|------|----------|---------|----------------|-----------------|-------|
| `name` | string | yes | — | — | none | A title |
| `description` | string | yes | — | — | none | The reason, owner, review |
| `falco.macro` | string | one of `macro`, `list` | — | `^[A-Za-z_][A-Za-z0-9_]*$`, not a keyword | `name` | Kind: macro |
| `falco.list` | string | one of `macro`, `list` | — | as above | `name` | Kind: list |
| `falco.append` | boolean | no | `false` | — | `append` | Add an entry to an existing name |
| `falco.condition` | string | with `macro` | — | a Falco condition; with `append`, starting `and` or `or` | `condition.condition` | Sent as written, lines joined |
| `falco.items` | list | with `list` | — | strings or numbers; with `append`, at least one | `items.items` | In order |
| `configurations.sysdig.status` | string | yes | — | a status | none | `DISABLEMENT` deletes |
| `configurations.sysdig.enabled` | boolean | no | `false` | — | none | Shared |
| `configurations.sysdig.tenants` | list | no | every tenant | tenant names | none | Shared |
| `configurations.sysdig.flags` | list | no | null | — | none | Shared |
| `configurations.sysdig.schema` | string | no | null | — | none | Ignored |

**Settled: the kind's name and YAML shape** (open question 1 of the issue). One family, `falco`, because a macro and a list share everything but their payload; the key under `falco` names both the kind and the Falco name (`macro: <name>` or `list: <name>`), so a definition cannot be one kind with the other's payload.

### 5. Validation

| Code | Level | Where | Trigger | Failing example | Fixture |
|------|-------|-------|---------|-----------------|---------|
| `falco_definition_kind` | error | object | not exactly one of `macro` and `list`, or a payload of the other kind | `macro:` and `list:` together | [falco-two-kinds.yaml](../fixtures/invalid/falco-two-kinds.yaml) |
| `falco_definition_name` | error | object | a name that is not a Falco identifier, or a keyword | `list: ci-runners` | [falco-definition-name.yaml](../fixtures/invalid/falco-definition-name.yaml) |
| `falco_append_condition` | error | object | an appended condition that does not start with `and` or `or` | `append: true`, `condition: proc.pname = make` | [falco-append-condition.yaml](../fixtures/invalid/falco-append-condition.yaml) |
| `falco_definition_platform` | error | object | a platform other than `sysdig`, or a rule key under it | `configurations.sysdig.policies` | [falco-platform.yaml](../fixtures/invalid/falco-platform.yaml) |
| `falco_definition_duplicate` | error | workspace | two bases of a name for one tenant; a macro and a list of one name | two `macro: ci_build_container` bases | engine |
| `falco_definition_cycle` | error | workspace | macros that name each other in a cycle | `a` names `b`, `b` names `a` | engine |
| `sysdig_definition_not_deployed` | error | workspace with configuration | a rule names a workspace definition that does not deploy to its tenant | the list on `tenants: [a]`, the rule on `b` | engine |
| `falco_unknown_macro`, `falco_unknown_list` | error with a snapshot, warning without | engine | a name no step of the resolution defines | `and not my_hook` | engine |
| `sysdig_definition_name_taken` | error (warning offline) | preflight, snapshot | a base whose name the tenant defines, Sysdig included | `macro: container` | live |
| `sysdig_definition_base_missing` | error (warning offline) | preflight, snapshot | an append whose base is nowhere | `append: true` on an unknown name | live |
| `sysdig_definition_managed` | error | preflight | the bound entry is Sysdig's | a binding edited by hand | live |
| `sysdig_definition_in_use` | error | delete | a base something still names | a list a rule uses, set to `DELETION` | live |
| `sysdig_definition_unverified` | error | delete | a base delete on a tenant with no committed snapshot | `DELETION` before the first `sync sysdig` | live |
| `sysdig_definition_failed` | error | deploy | a definition failed; rules that name it wait | a `400` on create | live |
| `sysdig_definition_write_dropped` | error | deploy | a `PUT` not applied, or `409` | a concurrent console edit | live |
| `sysdig_definition_recreated` | warning | deploy | the bound entry was gone | an entry deleted in the console | live |

### 6. Resolution

| Order | Source |
|-------|--------|
| 1 | The rule block's own `macros` and `lists` (expanded at deploy) |
| 2 | The workspace's definitions that deploy to the tenant |
| 3 | The tenant snapshot's `macros.json` and `lists.json` |
| 4 | The bundled Falco defaults |

A workspace base shadows the snapshot's entry of its name, which is the last deployed copy. A workspace append resolves to its base wherever the base is. A macro's own condition is checked with every catalogued source's fields allowed; the rule that uses it is checked on its source.

### 7. Request

For [falco-list-1.0.yaml](../fixtures/valid/falco-list-1.0.yaml), the first deploy sends ([golden](../fixtures/platforms/sysdig/falco-list-1.0.create.api.json)):

```json
{
  "method": "POST",
  "path": "/api/secure/falco/lists",
  "body": {
    "name": "ci_runners",
    "append": false,
    "items": {
      "items": [
        "gitlab-runner",
        "buildkite-agent"
      ]
    }
  }
}
```

Then the complete object's append ([golden](../fixtures/platforms/sysdig/falco-macro-append-1.0.create.api.json)), after `groups?name=user_expected_terminal_shell_in_container_conditions` has shown its base:

```json
{
  "method": "POST",
  "path": "/api/secure/falco/macros",
  "body": {
    "name": "user_expected_terminal_shell_in_container_conditions",
    "append": true,
    "condition": {
      "condition": "or (proc.pname in (ci_runners) and container.image.repository startswith registry.example.com/ci/)"
    }
  }
}
```

A later change of the list's items reads the entry, then sends ([golden](../fixtures/platforms/sysdig/falco-list-1.0.update.api.json)):

```json
{
  "method": "PUT",
  "path": "/api/secure/falco/lists/7311",
  "body": {
    "id": 7311,
    "version": 2,
    "name": "ci_runners",
    "append": false,
    "items": {
      "items": [
        "gitlab-runner",
        "buildkite-agent"
      ]
    }
  }
}
```

### 8. Deploy order and lifecycle

**Settled: deploy ordering** (open question 3, first half). Per tenant, in one run:

1. definitions created or updated: lists, then macros; bases before appends of a name; a macro after every workspace definition it names;
2. rules, under sysdig-1.1's lifecycle;
3. definitions deleted, in reverse order, under the reference check.

A failed definition holds back every rule that names it on that tenant (`sysdig_definition_failed`): a rule that reaches Sysdig before its macro would fail Sysdig's server-side validation, or deploy against an old definition.

| Status strategy | Binding | Calls |
|-----------------|---------|-------|
| `INERT` | any | none |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | preflight; `POST`; record the id |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | `GET`; a renamed or re-kinded definition is replaced (new entry, rules, then the old entry deleted under the check); else no `PUT` when unchanged, otherwise `PUT` with the write check |
| `DISABLEMENT`, `DELETION` | present | delete under the reference check |
| `DISABLEMENT`, `DELETION` | none | `external_id_missing`, no request |

**Settled: an append targets its base by name only** (open question 2). Sysdig groups entries by name and an append carries no reference to a base id; preflight checks that the name has a base on the tenant, or will by the time the append is written.

### 9. References and delete

**Settled: prune by reference** (open question 3, second half). A base is deleted only when nothing on the tenant names it:

- the workspace's rules that deploy to the tenant, by the engine's references of their condition and exception values, after their block's own definitions are expanded;
- the workspace's other definitions on the tenant;
- the entries of `groups?name=` that someone else appended, read live just before the `DELETE`;
- the tenant's other macros whose conditions name it, from the committed snapshot (Sysdig serves a condition one name at a time, so a live re-read of all 905 would spend most of a rate-limit window).

Otherwise it is kept with `sysdig_definition_in_use`, naming the referrers, and the next deploy tries again. Without a committed snapshot, a base delete is refused (`sysdig_definition_unverified`). Management is never judged offline: preflight reads each entry's `origin` live. An append is always deletable: removing it only returns the hook to its base. Rules that only the console holds are seen through the snapshot's macros, not their conditions, which the snapshot does not keep ([question 2](#unresolved-questions)).

### 10. Deployment state

```json
{"id": "7311", "name": "ci_runners", "kind": "list", "append": false}
```

One binding per definition and tenant, in the definition's own shard (`.opentide/states/deployment/<uuid>.json`), beside the rule binding of sysdig-1.1. deployment-state gains it on acceptance.

### 11. The snapshot and `sync sysdig --check`

**Settled** (open question 4). The snapshot stays the tenant's truth: a deployed definition appears in `macros.json` or `lists.json` like any other, an append joined into its base. A deploy that changes definitions therefore leaves the committed snapshot behind, and `sync sysdig --check` reports `sysdig_snapshot_drift` until the next sync, as it would for any change on the tenant. A generated production job that deploys Sysdig definitions SHOULD run `sync sysdig` after the deploy and commit the snapshot with the state. Validation does not count a definition twice: a workspace base shadows its snapshot entry, and a workspace append is not checked against the snapshot's joined text.

### 12. Fixtures

| Fixture | Proves | Test |
|---------|--------|------|
| [falco-macro-append-1.0.yaml](../fixtures/valid/falco-macro-append-1.0.yaml) | Every key; equal to [§2](#2-complete-object) | `test_object_falco` |
| [falco-macro-1.0.yaml](../fixtures/valid/falco-macro-1.0.yaml) | The smallest object; equal to [§3](#3-minimal-object) | `test_object_falco` |
| [falco-list-1.0.yaml](../fixtures/valid/falco-list-1.0.yaml) | A base list | `test_object_falco` |
| `falco-two-kinds`, `falco-definition-name`, `falco-append-condition`, `falco-platform` | One code each, named on the first line | `test_object_falco` |
| `falco-list-1.0.{create,update}.api.json`, `falco-macro-append-1.0.create.api.json` | The requests of [§7](#7-request), derived from the fixtures | `test_object_falco` |

### 13. Upgrade

Additive: nothing to do. A team that keeps exclusions in rule blocks keeps them working; to move one to a hook, write a definition that appends to it and remove the exclusion from the block. A list or macro two rules copy can become one base definition both name.

## Drawbacks

- **Global names come back.** A definition is global on the tenant, which is what RFC 0014 avoided. The workspace owns each name once and the preflight refuses a name the tenant already defines, but a person can still create a clashing entry in the console between two deploys.
- **The reference check is as good as its inputs.** The name's own entries are re-read live before a delete, but the tenant's other macros come from the snapshot, which can be older than the tenant: a macro made since the last sync that names the base is missed. Console-made rules are seen only through those macros.
- **Another step in every Sysdig run.** Definitions add requests (one `groups?name=` per definition) to a tenant's shared 1,000-request window.
- **The snapshot drifts after every definition deploy** until it is synced again.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| Keep definitions inside rule blocks (today) | Cannot reach Sysdig's hooks; duplicates shared lists |
| Two families, `macro::1.0` and `list::1.0` | They share everything but the payload; two folders and two schemas for one concept |
| A workspace TOML of definitions | No metadata, no review history per definition, no status or promotion |
| An `append_to_macro` key on a rule block | Ties a tenant-wide tuning to one rule's lifecycle; deleting the rule would remove a hook others rely on |
| Rewriting Sysdig's hook (a `PUT` of its base) | Sysdig manages it (F4); its next template update would overwrite the change |
| Deleting a base whenever its object is deleted | Breaks every rule that still names it on the tenant |

## Unresolved questions

1. **Does Sysdig accept an append with no base?** *Position:* preflight refuses (`sysdig_definition_base_missing`), so opentide never sends one.
2. **Does Sysdig refuse to delete a macro or list a rule uses?** Rules refuse deletion while a policy holds them ([RFC 0028](0028-sysdig-live-tenant-corrections.md), V5); definitions were not probed. *Position:* the reference check runs first; a refusal is `sysdig_definition_in_use`.
3. **The write calls for definitions** are the Terraform provider's and were not probed: the body shape, `version` on `PUT`, and whether a stale `version` is dropped as for rules. *Position:* as for rules (F8).
4. **What Sysdig validates on a macro create.** A macro has no source; a rule create is validated against the agents (RFC 0028, V18). *Position:* a `400` is `sysdig_definition_failed`, with Sysdig's message.
5. **Do Sysdig template updates keep customer appends?** Appends are separate entries (F1), so they should survive. *Position:* a missing entry is re-created (`sysdig_definition_recreated`).
6. **Should the snapshot mark the entries opentide owns?** It would need entry ids in `macros.json` and `lists.json`. *Position:* not now; validation shadows by name instead.
7. **Other Falco platforms.** Falco OSS has no API; the family deploys to `sysdig` only. *Position:* `configurations` holds `sysdig` alone until another platform takes definitions.

## Test plan

- In this repository: `python -m unittest discover -s scripts -p 'test_*.py'` and `python scripts/validate.py`. `test_object_falco` holds the fixtures to their codes, derives each golden from its fixture, and checks that this RFC's complete and minimal objects equal the fixtures.
- In opentide: the object model and constraints; the workspace checks (duplicate, cycle, not deployed); the resolution order with and without a snapshot; deploy ordering, the reference check, and replacement against a recorded Sysdig double.
- Live, on a scratch tenant: create a base list and a base macro; append to a scratch base and to a Sysdig hook, and read `groups?name=` back (F2); `PUT` with a stale `version` (question 3); delete a list a rule uses (question 2); append to a name with no base (question 1); deploy *Terminal shell in container*'s hook append and confirm a CI shell no longer alerts.

## References

- [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457) and the epic [#3459](https://github.com/opentidehq/opentide/issues/3459).
- [RFC 0028](0028-sysdig-live-tenant-corrections.md) and [sysdig-1.1](../specs/platforms/sysdig-1.1.md): the snapshot, write safety, and the rule lifecycle this extends.
- [RFC 0014](0014-sysdig-falco-platform.md): the expansion of a rule's own definitions.
- Sysdig, [Terraform provider](https://github.com/draios/terraform-provider-sysdig): `sysdig_secure_macro`, `sysdig_secure_list`.
- Falco, [rules](https://github.com/falcosecurity/rules): macros, lists, and appends.
