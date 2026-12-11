# RFC 0029: Falco definitions, an organisation's macros and lists as opentide objects

- **RFC:** 0029
- **Title:** Falco definitions: an organisation's own Falco macros and lists, and its appends to Sysdig's hooks, as opentide objects
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-11
- **Spec:** [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md) 1.0 (`falco::1.0`, draft); on acceptance, amendments to [sysdig-1.1](../specs/platforms/sysdig-1.1.md) and four other specs ([§1](#1-affected-specs))
- **Issue:** [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457), part of [#3459](https://github.com/opentidehq/opentide/issues/3459)
- **Implementation:** not started; it will land in opentidehq/opentide once this RFC is accepted
- **Related:** [RFC 0028](0028-sysdig-live-tenant-corrections.md) (sysdig-1.1, the snapshot, write safety), [RFC 0014](0014-sysdig-falco-platform.md) (why a rule's own macros and lists are expanded, not deployed), [RFC 0010](0010-deployment-external-ids.md) (deployment state)

This is a platform RFC: it adds deploy calls and a lifecycle to the Sysdig platform, and amends [sysdig-1.1](../specs/platforms/sysdig-1.1.md) on acceptance. Its "block" is the `falco::1.0` object with its `configurations.sysdig` block.

## Summary

Sysdig tunes its rules through **macros**: each managed rule excludes a hook such as `user_expected_terminal_shell_in_container_conditions` with `and not`, and the hook is `(never_true)` until a customer **appends** to it. opentide cannot do that today. A rule block's own `macros` and `lists` are expanded into the one rule that defines them ([RFC 0014](0014-sysdig-falco-platform.md)), so nothing opentide deploys reaches a macro Sysdig's rules use, and an organisation that keeps its exclusions in Sysdig keeps them outside its repository.

This RFC adds an object family, the **Falco definition** (`falco::1.0`, in [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md)), for the platform `sysdig` (Sysdig Secure). Each object is one Falco macro or list: either defined by the organisation (a **base**) or appended to a definition that exists. It is deployed through `/api/secure/falco/macros` or `/api/secure/falco/lists`, never the Public API, with the Sysdig-assigned entry id kept in deployment state per tenant. Definitions deploy before the rules that name them. An append is deleted with its object; a base is never deleted automatically in 1.0, only retired on request. Validation resolves the workspace's definitions before the tenant snapshot.

The change is additive: a new family, a new deploy step on Sysdig, one more step in the resolution order, and three more fields per name in the snapshot. No existing object changes meaning. The spec is a draft until opentide implements it.

## Motivation

| Today | With `falco::1.0` |
|-------|-------------------|
| Tuning a Sysdig rule means copying it (a fork that stops receiving Sysdig's fixes) or an `append_to_rule` tuning per rule | One append to the hook the rule already excludes, in the repository, reviewed like a rule |
| A macro or list two opentide rules share is copied into both blocks, and expanded into both | One definition, deployed once, named by both rules |
| The tenant's own definitions (34 lists made in the console on the tenant this RFC records) live outside any repository | Each can be written as a definition and adopted by recording its id ([§9](#9-deploy-lifecycle)) |
| Validation knows the tenant's names only through the snapshot | It also knows the workspace's, before they are deployed |

[RFC 0014](0014-sysdig-falco-platform.md) chose expansion so that two rules defining one name could not overwrite each other on the tenant. That reason stands for a rule's *private* definitions. A definition object answers it differently: the workspace owns the name once (`falco_definition_duplicate`), deploy owns the entry by id, and an append adds an entry of its own instead of rewriting anyone's.

Why a family, not a block key: a definition has no rule of its own, no severity, no ATT&CK mapping, and no detection model. It is reviewed, versioned, promoted, and retired on its own lifecycle, and its references run from rules to it. Those are what opentide's object families give.

## Research

### Sources

| Label | Source | Date |
|-------|--------|------|
| `[live-read]` | The Sysdig Secure SaaS tenant of RFC 0028 (EU3), read with `GET` only | 2026-12-11 |
| `[live]` | The same tenant's rules API, probed in the RFC 0028 survey | 2026-12-10 |
| `[sync]` | opentide's snapshot reader (`crates/opentide-connectors/src/sysdig_catalog.rs`, [opentidehq/opentide#3473](https://github.com/opentidehq/opentide/pull/3473)) | 2026-12-11 |
| `[tf]` | Sysdig's Terraform provider (`draios/terraform-provider-sysdig`): the `sysdig_secure_macro` and `sysdig_secure_list` resources (`name`, `append`, `condition` or `items`) | as cited by RFC 0028 |

### Transport and authentication

As sysdig-1.1: the tenant's `url`, `Authorization: Bearer <api_token>`, the shared 1,000-request window with `X-Ratelimit-*` headers, and a refusal's `message` read as sysdig-1.1's [error bodies](../specs/platforms/sysdig-1.1.md#error-bodies) say. The token needs a role that can write custom macros and lists, as it already writes custom rules.

### Findings

| # | Finding | Label | Evidence |
|---|---------|-------|----------|
| F1 | A name can have several entries: a base and appends, each with its own id | `[sync]`, `[tf]` | `GET /api/secure/falco/macros/groups?name=` (lists likewise) returns every entry of the name |
| F2 | *Assumption:* Sysdig joins a name's entries as Falco does: base first, appends by id, conditions with a single space, items concatenated | `[sync]` | Only opentide's own reader joins them that way; no tenant has been seen with an append (F5). In the live test plan |
| F3 | An entry is `{id, name, origin, versionId, filename, append, version, createdOn, modifiedOn}` with `condition: {condition}` for a macro or `items: {items}` for a list | `[live-read]` | `groups?name=container`, `groups?name=shell_binaries` |
| F4 | Sysdig-managed entries are marked by `origin: Sysdig`; macros and lists carry no `templateId` or `isDefault` | `[live-read]` | All 905 macros are published by Sysdig; 351 of the 385 lists are Sysdig's and 34 were made in the console (`origin: Secure UI`) |
| F5 | Every name on the tenant has one entry today | `[live-read]` | `ids` has length 1 for each of the 905 macro and 385 list summaries |
| F6 | Sysdig's rules expose tuning hooks: 38 `user_known_*` macros and the `user_expected_*` conditions, each `(never_true)` or `(k8s_audit_never_true)` until appended to | `[live-read]` | `user_known_package_manager_in_container`, `user_expected_terminal_shell_in_container_conditions` |
| F7 | *Terminal shell in container* excludes `user_expected_terminal_shell_in_container_conditions` with `and not` | `[live-read]` | Its condition, read with `GET /api/secure/rules/groups?name=` |
| F8 | Rule writes: a stale-`version` `PUT` answers `200` and is dropped; a `429` asks for a retry | `[live]` | RFC 0028, V2 and V20; definitions are assumed to behave the same until probed |
| F9 | The snapshot's `macros.json` and `lists.json` hold a name and its joined text only: no ids, no origin | `[sync]` | The reader's `Macro` and `List` |

The write calls for definitions were not probed: this RFC made no write ([question 3](#unresolved-questions)).

### What is open

Whether Sysdig accepts an append with no base, whether it refuses to delete a definition in use, the write calls themselves, what it validates on a macro create, and whether template updates keep appends: [questions 1 to 5](#unresolved-questions).

## Detailed design

The normative text is [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md); where they differ, the spec wins.

### 1. Affected specs

| Spec | Version | Change |
|------|---------|--------|
| [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md) | new, 1.0, `falco::1.0`, draft | The family, its validation, its resolution, and its deployment to Sysdig |
| [specs/platforms/sysdig-1.1.md](../specs/platforms/sysdig-1.1.md) | on acceptance | (a) Requirements, Deploy: "It MUST NOT create, update, or delete a Falco macro or list on a tenant" gains "except as a `falco::1.0` definition"; (b) Requirements, the resolution bullet gains the workspace's definitions between a block's own and the snapshot; (c) Tenant snapshot: the "Bare macro or list name" row, likewise; (d) Tenant snapshot: `macros.json` and `lists.json` record per name `ids`, `appends`, and `managed` beside the joined text ([§10](#10-query-validation-and-the-snapshot)); (e) Diagnostics: the "When" of `falco_unknown_macro` and `falco_unknown_list` names the workspace step; (f) Lifecycle: the definition step runs before the rule step, and the delete step after it |
| [specs/deployment-state.md](../specs/deployment-state.md) | on acceptance | The Sysdig binding of a definition, `{id, name, kind, append, replaces?, replaces_name?, replaces_kind?}` |
| [specs/deployment.md](../specs/deployment.md) | on acceptance | Definitions under `--prune` and promotion; `deploy --retire-definitions` |
| [specs/validation.md](../specs/validation.md) | on acceptance | The `falco_definition_*` and `sysdig_falco_*` codes |
| [specs/workspace.md](../specs/workspace.md) | on acceptance | `objects/falco-definitions/` (`paths.objects.falco`) |
| opentide's snapshot reader | on acceptance | `Definition` reads `origin`, and `macros.json` and `lists.json` gain `ids`, `appends`, `managed` |
| Vocabularies | none | — |

### 2. Complete block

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
    status: PRODUCTION                                             # required: the deploy strategy
    tenants: [sysdig-eu3]
    flags: [tuning]
```

Its Sysdig block alone:

```yaml
configurations:
  sysdig:
    enabled: true
    status: PRODUCTION
    tenants: [sysdig-eu3]
    flags: [tuning]
```

`ci_runners` is a workspace list ([falco-list-1.0.yaml](../fixtures/valid/falco-list-1.0.yaml)): it is not expanded into the macro, since both are deployed and resolve on the tenant.

### 3. Minimal block

[falco-macro-1.0.yaml](../fixtures/valid/falco-macro-1.0.yaml), a base macro; it deploys once `enabled: true` is set:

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

Its Sysdig block alone:

```yaml
configurations:
  sysdig:
    status: PRODUCTION
```

### 4. Block fields

| Key | Type | Required | Default | Allowed values | Sysdig property | Notes |
|-----|------|----------|---------|----------------|-----------------|-------|
| `name` | string | yes | — | — | none | A title |
| `description` | string | yes | — | — | none | The reason, owner, review |
| `falco.macro` | string | one of `macro`, `list` | — | `^[A-Za-z_][A-Za-z0-9_]*$`, not a keyword | `name` | Kind: macro |
| `falco.list` | string | one of `macro`, `list` | — | as above | `name` | Kind: list |
| `falco.append` | boolean | no | `false` | — | `append` | Add an entry to an existing name |
| `falco.condition` | string | with `macro` | — | a Falco condition; with `append`, starting with the word `and` or `or` | `condition.condition` | Sent as written, lines joined |
| `falco.items` | list | with `list` | — | strings or numbers; with `append`, at least one | `items.items` | In order |
| `configurations.sysdig.status` | string | yes | — | a status | none | A `DISABLEMENT` or `DELETION` strategy deletes an append and makes a base retirable |
| `configurations.sysdig.enabled` | boolean | no | `false` | — | none | Shared |
| `configurations.sysdig.tenants` | list | no | every tenant | tenant names | none | Shared |
| `configurations.sysdig.flags` | list | no | null | — | none | Shared |

**Settled: the kind's name and YAML shape** (open question 1 of the issue). One family, `falco`, because a macro and a list share everything but their payload; the key under `falco` names both the kind and the Falco name (`macro: <name>` or `list: <name>`), so a definition cannot be one kind with the other's payload. The folder is `objects/falco-definitions/`, plural like the others.

### 5. Validation

`falco_append_condition` is the code opentide's engine already reports for a rule tuning that does not start with `and` or `or`. The `falco_definition_*` codes are the object's; the `sysdig_falco_*` codes are its deployment, kept apart from sysdig-1.1's `sysdig_definition_name`, `sysdig_definition_duplicate`, and `sysdig_definition_order`, which stay the codes of a rule block's own `macros` and `lists`.

| Code | Level | Where | Trigger | Failing example | Fixture |
|------|-------|-------|---------|-----------------|---------|
| `falco_definition_kind` | error | object | not exactly one of `macro` and `list`, or a payload of the other kind | `macro:` and `list:` together | [falco-two-kinds.yaml](../fixtures/invalid/falco-two-kinds.yaml) |
| `falco_definition_name` | error | object | a name that is not a Falco identifier, or a keyword | `list: ci-runners` | [falco-definition-name.yaml](../fixtures/invalid/falco-definition-name.yaml) |
| `falco_append_condition` | error | object | an appended condition that does not start with the word `and` or `or` | `append: true`, `condition: proc.pname = make` | [falco-append-condition.yaml](../fixtures/invalid/falco-append-condition.yaml) |
| `falco_definition_platform` | error | object | a rule key under `sysdig` | `configurations.sysdig.policies` | [falco-platform-key.yaml](../fixtures/invalid/falco-platform-key.yaml) |
| `falco_definition_platform` | error | object | a platform other than `sysdig` | `configurations.elastic` | [falco-platform-other.yaml](../fixtures/invalid/falco-platform-other.yaml) |
| `falco_definition_duplicate` | error | workspace | two bases of a name for one tenant; a macro and a list of one name | two `macro: ci_build_container` bases | engine |
| `falco_definition_cycle` | error | workspace | definitions that name each other in a cycle | `a` names `b`, `b` names `a` | engine |
| `sysdig_falco_not_deployed` | error | workspace with configuration | a rule names a workspace definition that does not deploy to its tenant | the list on `tenants: [a]`, the rule on `b` | engine |
| `falco_unknown_macro`, `falco_unknown_list` | error with a snapshot, warning without | engine | a name no step of the resolution defines | `and not my_hook` | engine |
| `sysdig_falco_name_taken` | error (warning offline) | preflight, snapshot | a base whose name the tenant defines with another base, Sysdig's included | `macro: container` | live |
| `sysdig_falco_base_missing` | error (warning offline) | preflight, snapshot | an append whose base is nowhere | `append: true` on an unknown name | live |
| `sysdig_falco_managed` | error | preflight, adoption | the bound or adopted entry is Sysdig's | an id copied from a managed list | live |
| `sysdig_falco_failed` | error | deploy | a `400` on a write; rules that name it are held back | a server-side validation refusal | live |
| `sysdig_falco_write_dropped` | error | deploy | a `PUT` not applied, or `409` | a concurrent console edit | live |
| `sysdig_falco_recreated` | warning | deploy | the bound entry was gone | an entry deleted in the console | live |
| `sysdig_falco_retirable` | warning | deploy | a base whose object asks for deletion, kept until a retiring run | a base list set to `DELETION` | live |
| `sysdig_falco_retire_skipped` | warning | retire | a rule of the run failed, was held back, or was partial | a retiring run with a failed rule | live |
| `sysdig_falco_unverified` | error | retire | no committed snapshot | `--retire-definitions` before the first sync | live |
| `sysdig_falco_in_use` | error | retire | a base something still names | a list a rule uses | live |
| `sysdig_create_unconfirmed`, `sysdig_tenant_unauthorized`, `sysdig_tenant_unreachable`, `sysdig_rate_limited`, `sysdig_request_failed` | error | deploy | as for rules (sysdig-1.1) | a timeout on `POST` | live |

### 6. Derived fields

Deploy derives little: the Sysdig `name` is `falco.macro` or `falco.list`, `append` is `falco.append`, and a macro's condition is its lines joined with single spaces. `name` and `description` are never sent. There are no tags, priority, or output: a definition is not a rule.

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

Then the complete block's append ([golden](../fixtures/platforms/sysdig/falco-macro-append-1.0.create.api.json)), after `groups?name=user_expected_terminal_shell_in_container_conditions` has shown its base:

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

| Step | Call |
|------|------|
| Preflight | `GET /api/secure/falco/macros/groups?name=<name>` (lists likewise) |
| Read before update | `GET /api/secure/falco/macros/{id}` |
| Delete an append, or retire a base | `DELETE /api/secure/falco/macros/{id}` |

These are the Terraform provider's calls; they were not probed ([question 3](#unresolved-questions)).

### 8. Tenant setup

Unchanged from sysdig-1.1: definitions deploy to the tenants of `platforms/sysdig.toml`. Retiring a base needs a committed snapshot of the tenant (`opentide sync sysdig`).

```toml
[[tenants]]
name = "sysdig-eu3"
description = "Sysdig Secure SaaS, EU3"
strategies = ["PREVIEW", "RELEASE"]
[tenants.setup]
ssl = true
url = "https://app.eu3.sysdig.com"
api_token = "$SYSDIG_SECURE_API_TOKEN"
tags = ["managed_by_opentide"]
```

### 9. Deploy lifecycle

**Settled: deploy ordering** (open question 3, first half). Per tenant, in one run:

1. definitions created or updated: lists, then macros; bases before appends of a name; a list after the workspace lists it names; a macro after every workspace definition it names;
2. rules, under sysdig-1.1's lifecycle;
3. appends deleted, and old appends of finished replacements; then, only on `--retire-definitions`, bases to retire.

A failed definition holds back every rule that names it on that tenant (`sysdig_falco_failed`).

| Status strategy | Binding | Calls |
|-----------------|---------|-------|
| `INERT` | any | none |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | preflight; `POST`; record the id |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | finish a pending replacement; `GET`; a renamed or re-kinded definition is replaced; else no `PUT` when unchanged, otherwise `PUT` with the write check |
| `DISABLEMENT`, `DELETION` | present | an append: `DELETE`, remove the binding. A base: `sysdig_falco_retirable`, kept |
| `DISABLEMENT`, `DELETION` | none | `external_id_missing`, no request |

An unconfirmed create (no answer, or a `5xx`) is never resent: a resent append is a silent duplicate (`sysdig_create_unconfirmed`).

**Settled: an append targets its base by name only** (open question 2). Sysdig groups entries by name and an append carries no reference to a base id; preflight checks that the name has a base on the tenant, or will by the time the append is written.

#### Replacement

A changed name or kind creates the new entry and records the old as `replaces`, `replaces_name`, and `replaces_kind`; the rules deploy; then the old entry goes. An old append is deleted at once; an old base is retired only on `--retire-definitions`, and the `replaces` fields stay until it is. A binding with `replaces` makes the next deploy finish that delete first.

#### Retiring a base

**Settled: prune** (open question 3, second half). Whether Sysdig refuses to delete a definition in use is not known ([question 2](#unresolved-questions)), and the tenant's rule conditions cannot be read in bulk: a console rule, or another repository's rule, that names a base is invisible to opentide. So in 1.0 a base is never deleted as a side effect of a status, a prune, or a replacement. It is reported as `sysdig_falco_retirable`, and deleted only on `deploy --retire-definitions`, when all of these hold:

1. no rule of the run on that tenant failed, was held back, or ended in `sysdig_deploy_partial` (else `sysdig_falco_retire_skipped`): the tenant still runs the old version of such a rule, which may name the base;
2. the tenant has a committed snapshot (else `sysdig_falco_unverified`);
3. no workspace rule or definition on the tenant names it, no snapshot macro names it, and `groups?name=`, read live just before the `DELETE`, holds no append someone else made (else `sysdig_falco_in_use`).

An append is always deletable: removing it only returns the hook to its base.

#### Adoption

An unbound entry, such as a console list, is adopted by writing its id into the definition's shard by hand. The next deploy reads it, checks that its name, kind, and append flag match and that it is not Sysdig-managed (`sysdig_falco_managed`), and updates it from then on. Deploy never adopts on its own.

#### Deployment state

```json
{"id": "7311", "name": "ci_runners", "kind": "list", "append": false}
```

One binding per definition and tenant, in the definition's own shard, with `replaces`, `replaces_name`, and `replaces_kind` while a replacement is pending.

#### Plan, dry run, and `--json`

A dry run sends nothing: it shows each definition's body, its place in the order, and, from state and the snapshot, whether it is created, updated, unchanged, replaced, deleted (an append), or retirable (a base). `deploy --json` adds per definition and tenant `action` (`create`, `update`, `unchanged`, `replace`, `delete`, `retirable`, `retire`), `kind`, `append`, and for a retirable base `referrers`.

### 10. Query validation and the snapshot

| Check | Falco definitions |
|-------|-------------------|
| `opentide validate` | The object constraints, the workspace checks, and the macro's condition through the analysis engine (every catalogued source's fields allowed; each rule that uses it is checked on its own source) |
| `opentide validate query --live` | `supported: false`, as for Sysdig rules |
| `opentide query` | no |

Resolution: the block's own definitions, the workspace's on the tenant, the snapshot, the bundled Falco defaults. An append's base resolves in the workspace, then the snapshot; the bundled defaults are a fallback only without a snapshot. The engine checks an append by parsing its base's text followed by the append's, as Sysdig joins them (with `(never_true)` when the base text is unknown).

**Settled: the snapshot** (the issue's open question 4, and [question 6](#unresolved-questions) of the first draft). Offline checks need more than a name and joined text (F9): without ids, `sysdig_falco_name_taken` would fire on our own deployed base, and nothing would tell Sysdig's bases or others' appends apart. On acceptance, `macros.json` and `lists.json` record per name, as `rules.json` and `policies.json` already do:

| Field | Holds |
|-------|-------|
| `ids` | Every entry of the name |
| `appends` | The ids among them that append |
| `managed` | The ids among them whose `origin` is `Sysdig` |

The reader's `Definition` gains `origin`. A workspace base then shadows the snapshot's text only when the snapshot's entries for its name are its own bound id and appends; any other base is a clash.

`sync sysdig --check` is unchanged: a deployed definition appears in the snapshot like any other, so a deploy that changes definitions makes the committed snapshot drift until the next sync. A generated production job that deploys definitions SHOULD run `sync sysdig` after the deploy and commit the snapshot with the state.

### 11. Fixtures

| Fixture | Proves | Test |
|---------|--------|------|
| [falco-macro-append-1.0.yaml](../fixtures/valid/falco-macro-append-1.0.yaml) | Every key; equal to [§2](#2-complete-block) | `test_object_falco` |
| [falco-macro-1.0.yaml](../fixtures/valid/falco-macro-1.0.yaml) | The smallest object; equal to [§3](#3-minimal-block) | `test_object_falco` |
| [falco-list-1.0.yaml](../fixtures/valid/falco-list-1.0.yaml) | A base list | `test_object_falco` |
| `falco-two-kinds`, `falco-definition-name`, `falco-append-condition`, `falco-platform-key`, `falco-platform-other` | One trigger each, its code on the first line | `test_object_falco` |
| `falco-list-1.0.{create,update}.api.json`, `falco-macro-append-1.0.create.api.json` | The requests of [§7](#7-request), derived from the fixtures | `test_object_falco` |

### 12. Upgrade

Additive: nothing to do. A team that keeps exclusions in rule blocks keeps them working; to move one to a hook, write a definition that appends to it and remove the exclusion from the block. A list or macro two rules copy can become one base definition both name. A console list is brought under opentide by [adoption](#adoption).

## Drawbacks

- **Global names come back.** A definition is global on the tenant, which is what RFC 0014 avoided. The workspace owns each name once and the preflight refuses a name the tenant already defines, but a person can still create a clashing entry in the console between two deploys.
- **Bases accumulate.** A base is never deleted automatically in 1.0; retirable bases stay on the tenant until someone runs `--retire-definitions`.
- **The retire checks are as good as their inputs.** The name's own entries are re-read live, but the tenant's other macros come from the snapshot, which can be older than the tenant, and console rules are not seen at all. Retiring a base is the operator's decision.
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
| Deleting a base automatically once no workspace reference remains | Console and other repositories' rules are invisible; until Sysdig is known to refuse deleting a definition in use, it could break them |
| Re-reading every tenant macro and rule condition live before a delete | Sysdig serves one definition per call: about 1,300 requests, more than one rate-limit window, for one delete |

## Unresolved questions

1. **Does Sysdig accept an append with no base?** *Position:* preflight refuses (`sysdig_falco_base_missing`), so opentide never sends one.
2. **Does Sysdig refuse to delete a macro or list a rule uses?** Rules refuse deletion while a policy holds them ([RFC 0028](0028-sysdig-live-tenant-corrections.md), V5); definitions were not probed. *Position:* no automatic base delete in 1.0; retiring is opt-in. If Sysdig is shown to refuse, a later revision can delete bases automatically.
3. **The write calls for definitions** are the Terraform provider's and were not probed: the body shape, `version` on `PUT`, and whether a stale `version` is dropped as for rules. *Position:* as for rules (F8).
4. **What Sysdig validates on a macro create.** A macro has no source; a rule create is validated against the agents (RFC 0028, V18). *Position:* a `400` is `sysdig_falco_failed`, with Sysdig's message.
5. **Do Sysdig template updates keep customer appends?** Appends are separate entries (F1), so they should survive. *Position:* a missing entry is re-created (`sysdig_falco_recreated`).
6. **The join order (F2)** is assumed from Falco and opentide's reader. *Position:* as Falco; the live test plan observes it.
7. **Other Falco platforms.** Falco OSS has no API; the family deploys to `sysdig` only. *Position:* `configurations` holds `sysdig` alone until another platform takes definitions.

## Test plan

- In this repository: `python -m unittest discover -s scripts -p 'test_*.py'` and `python scripts/validate.py`. `test_object_falco` holds the fixtures to their codes, derives each golden from its fixture, and checks that this RFC's complete and minimal blocks equal the fixtures; `test_rfc_platform_checklist` checks this RFC.
- In opentide: the object model and constraints; the workspace checks (duplicate, cycle, not deployed); the resolution order with and without a snapshot; the snapshot's new per-name fields; deploy ordering, replacement, the retire checks, and adoption against a recorded Sysdig double.
- Live, on a scratch tenant: create a base list and a base macro; append to a scratch base and to a Sysdig hook, and read `groups?name=` back (F2, question 6); `PUT` with a stale `version` (question 3); delete a list a rule uses (question 2); append to a name with no base (question 1); deploy *Terminal shell in container*'s hook append and confirm a CI shell no longer alerts.

## References

- [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457) and the epic [#3459](https://github.com/opentidehq/opentide/issues/3459).
- [RFC 0028](0028-sysdig-live-tenant-corrections.md) and [sysdig-1.1](../specs/platforms/sysdig-1.1.md): the snapshot, write safety, failure handling, and the rule lifecycle this extends.
- [RFC 0014](0014-sysdig-falco-platform.md): the expansion of a rule's own definitions.
- Sysdig, [Terraform provider](https://github.com/draios/terraform-provider-sysdig): `sysdig_secure_macro`, `sysdig_secure_list`.
- Falco, [rules](https://github.com/falcosecurity/rules): macros, lists, and appends.
