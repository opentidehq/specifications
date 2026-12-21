# RFC 0029: Falco definitions, an organisation's macros and lists as tenant configuration

- **RFC:** 0029
- **Title:** Falco definitions: an organisation's macros and lists as tenant configuration
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-11
- **Accepted:** 2026-12-18. The normative text is [specs/platforms/sysdig-falco-1.0.md](../specs/platforms/sysdig-falco-1.0.md) 1.0; [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md) is withdrawn.
- **Updated:** 2026-12-11. Rewritten, by the user's decision: definitions are `[[macros]]` and `[[lists]]` of `.opentide/configurations/platforms/sysdig-falco.toml`, each naming its tenants, and no longer `falco::1.0` objects. The write probes' findings (F10 to F16) and every settled deploy question carry over.
- **Spec:** [specs/platforms/sysdig-falco-1.0.md](../specs/platforms/sysdig-falco-1.0.md) 1.0, replacing [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md) (withdrawn); amendments to [sysdig-1.1](../specs/platforms/sysdig-1.1.md) and four other specs ([§1](#1-affected-specs))
- **Issue:** [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457), part of [#3459](https://github.com/opentidehq/opentide/issues/3459)
- **Implementation:** done in opentidehq/opentide 1.3.0 and 1.3.1: [#3493](https://github.com/opentidehq/opentide/issues/3493) (resolution), [#3457](https://github.com/opentidehq/opentide/issues/3457) (deploy), [#3560](https://github.com/opentidehq/opentide/issues/3560) (move into `sysdig.toml`)
- **Related:** [RFC 0028](0028-sysdig-live-tenant-corrections.md) (sysdig-1.1, the snapshot, write safety), [RFC 0014](0014-sysdig-falco-platform.md) (why a rule's own macros and lists are expanded, not deployed), [RFC 0010](0010-deployment-external-ids.md) (deployment state)

This is a platform RFC: it adds deploy calls and a lifecycle to the Sysdig platform, and amends [sysdig-1.1](../specs/platforms/sysdig-1.1.md). Its "block" is the definitions file, `sysdig-falco.toml`. The rule block that names its definitions is shown beside it.

## Summary

> **Amended 2026-12-12** ([sysdig-falco-1.0](../specs/platforms/sysdig-falco-1.0.md) draft rev. 3, opentidehq/opentide#3560): the `[[macros]]` and `[[lists]]` this RFC places in `.opentide/configurations/platforms/sysdig-falco.toml` live in the Sysdig platform file, `platforms/sysdig.toml`, beside its tenants. A `sysdig-falco.toml` is refused with `sysdig_falco_file_moved`. Everything else stands.

Sysdig tunes its rules through **macros**. Each managed rule excludes a hook such as `user_expected_terminal_shell_in_container_conditions` with `and not`, and the hook is `(never_true)` until a customer **appends** to it. opentide cannot do that today. A rule block's own `macros` and `lists` are expanded into the one rule that defines them ([RFC 0014](0014-sysdig-falco-platform.md)), so nothing opentide deploys reaches a macro Sysdig's rules use. An organisation that keeps its exclusions in Sysdig keeps them outside its repository.

This RFC adds the organisation's Falco definitions as configuration of its Sysdig tenants. The file `.opentide/configurations/platforms/sysdig-falco.toml` holds `[[macros]]` and `[[lists]]` tables ([sysdig-falco-1.0](../specs/platforms/sysdig-falco-1.0.md)).
- **Entries.** Each entry is one Falco macro or list, named by `name`, on the tenants it names (`tenants`, required). It is either defined by the organisation (a **base**) or appended to a definition that exists (`append = true`).
- **Deploy.** Each entry is deployed per tenant through `/api/secure/falco/macros` or `/api/secure/falco/lists`, never the Public API. The Sysdig-assigned id is kept in a per-tenant state file, keyed by the entry's kind, name, and append flag.
- **Order and removal.** Definitions deploy before the rules that name them. An append is deleted once it leaves the file for a tenant. A base is never deleted automatically in 1.0, only retired on request.
- **Validation.** Names resolve per tenant: the rule block, then the file's entries for that tenant, then the tenant snapshot.

The first draft of this RFC made each definition a `falco::1.0` object, with metadata, a status, and a deployment-state shard. The user chose configuration instead. A definition is a fact about a tenant, often different from tenant to tenant, and needs no object's identity, review metadata, or status. The object family was never released and is withdrawn with no migration.

## Motivation

| Today | With `sysdig-falco.toml` |
|-------|--------------------------|
| Tuning a Sysdig rule means copying it (a fork that stops receiving Sysdig's fixes) or an `append_to_rule` tuning per rule | One append to the hook the rule already excludes, in the repository, reviewed like any change |
| A macro or list two opentide rules share is copied into both blocks, and expanded into both | One entry, deployed once per tenant, named by both rules |
| One tenant needs a different list than another | Two entries of one name, on disjoint tenants |
| The tenant's own definitions (34 lists made in the console on the tenant this RFC records) live outside any repository | Each can be written as an entry and adopted by recording its id ([§9](#9-deploy-lifecycle)) |
| Validation knows the tenant's names only through the snapshot | It also knows the file's, before they are deployed |

[RFC 0014](0014-sysdig-falco-platform.md) chose expansion so that two rules defining one name could not overwrite each other on the tenant. That reason still holds for a rule's *private* definitions. The file answers it differently. A (kind, name, append) appears once per tenant (`sysdig_falco_duplicate`). Deploy owns each entry by id. And an append adds an entry of its own instead of rewriting anyone's.

Why configuration rather than an object family:
- A definition has no rule of its own, no severity, no ATT&CK mapping, no detection model, and no lifecycle beyond being on a tenant or not.
- It is often tenant-specific, which an object's single body expresses badly.
- One file keeps every tenant's definitions reviewable together, beside the tenants themselves.

## Research

### Sources

| Label | Source | Date |
|-------|--------|------|
| `[live-read]` | The Sysdig Secure SaaS tenant of RFC 0028 (EU3), read with `GET` only | 2026-12-11 |
| `[live]` | The same tenant's rules API, probed in the RFC 0028 survey | 2026-12-10 |
| `[sync]` | opentide's snapshot reader (`crates/opentide-connectors/src/sysdig_catalog.rs`, [opentidehq/opentide#3473](https://github.com/opentidehq/opentide/pull/3473)) | 2026-12-11 |
| `[tf]` | Sysdig's Terraform provider (`draios/terraform-provider-sysdig`): the `sysdig_secure_macro` and `sysdig_secure_list` resources (`name`, `append`, `condition` or `items`) | as cited by RFC 0028 |
| `[live-write]` | The same tenant, written by the probe script of this RFC's test plan (P1 to P7): `opentide_scratch_*` macros and lists and one scratch rule in no policy, all deleted, a final listing empty; 58 requests | 2026-12-11 |

### Transport and authentication

As sysdig-1.1: the tenant's `url`, `Authorization: Bearer <api_token>`, the shared 1,000-request window with `X-Ratelimit-*` headers, and a refusal's `message` read as sysdig-1.1's [error bodies](../specs/platforms/sysdig-1.1.md#error-bodies) say. The token needs a role that can write custom macros and lists, as it already writes custom rules.

### Findings

| # | Finding | Label | Evidence |
|---|---------|-------|----------|
| F1 | A name can have several entries: a base and appends, each with its own id | `[sync]`, `[tf]` | `GET /api/secure/falco/macros/groups?name=` (lists likewise) returns every entry of the name |
| F2 | *Assumption, in part observed:* Sysdig evaluates a name's entries as Falco joins them: base first, appends by id, conditions with a single space, items concatenated | `[sync]`, `[live-write]` | The entries are stored apart and `groups?name=` returns them base first, then appends by id (F11): the storage order is observed, the evaluation order is not, and is assumed to be Falco's, as opentide's reader assumes |
| F3 | An entry is `{id, name, origin, versionId, filename, append, version, createdOn, modifiedOn}` with `condition: {condition}` for a macro or `items: {items}` for a list | `[live-read]` | `groups?name=container`, `groups?name=shell_binaries` |
| F4 | Sysdig-managed entries are marked by `origin: Sysdig`; macros and lists carry no `templateId` or `isDefault` | `[live-read]` | All 905 macros are published by Sysdig; 351 of the 385 lists are Sysdig's and 34 were made in the console (`origin: Secure UI`) |
| F5 | Every name on the tenant has one entry today | `[live-read]` | `ids` has length 1 for each of the 905 macro and 385 list summaries |
| F6 | Sysdig's rules expose tuning hooks: 38 `user_known_*` macros and the `user_expected_*` conditions, each `(never_true)` or `(k8s_audit_never_true)` until appended to | `[live-read]` | `user_known_package_manager_in_container`, `user_expected_terminal_shell_in_container_conditions` |
| F7 | *Terminal shell in container* excludes `user_expected_terminal_shell_in_container_conditions` with `and not` | `[live-read]` | Its condition, read with `GET /api/secure/rules/groups?name=` |
| F8 | Rule writes: a stale-`version` `PUT` answers `200` and is dropped; a `429` asks for a retry. Definition writes differ (F13) | `[live]` | RFC 0028, V2 and V20 |
| F9 | The snapshot's `macros.json` and `lists.json` hold a name and its joined text only: no ids, no origin | `[sync]` | The reader's `Macro` and `List` |
| F10 | A create answers `200` with the entry: `id`, `version` 1, `origin` `Secure UI`, `versionId` empty, `filename` `falco_rules_local.yaml`; `GET` by id and `groups?name=` return the same shape | `[live-write]` | P1, on a list and a macro |
| F11 | An append is an entry of its own, with its own id; `groups?name=` returns the base, then the appends in id order | `[live-write]` | P2: two macro appends and one list append |
| F12 | An append with no base is refused: `400` `could not find the parent macro for appended macro`, nothing created | `[live-write]` | P3 |
| F13 | Definitions have no optimistic concurrency: a `PUT` with the current `version`, a stale one, or none is applied, and `version` rises each time; the last writer wins | `[live-write]` | P4 on a list: versions 2, 3 (stale, applied), 4 (no version, applied) |
| F14 | A macro create does not validate fields: `proc.nme = sh` is accepted (a syntax error was not tested). A second base of a name is refused: `400` `is already used in custom macros without append flag` | `[live-write]` | P6 |
| F15 | A definition's name cannot change: a `PUT` with another name is refused (`400`, the update read as an append to a missing macro), and the name stays | `[live-write]` | P5 |
| F16 | Deleting a macro that a rule names is refused (`400` `Undefined macro … used in filter`). Deleting a list that a macro names inside a value list succeeds, and its appends are deleted with it (a macro base's appends were not probed) | `[live-write]` | P7: the rule named the macro; the macro named the list as `proc.name in (list)`, where an undefined name likely reads as a literal value |

F10 to F16 come from the write probes of the [test plan](#test-plan), run on the tenant on 2026-12-11 and cleaned up (a final listing of every scratch name empty).

### What is open

Whether template updates keep appends ([question 5](#unresolved-questions)), and the evaluation order of a name's entries ([question 6](#unresolved-questions)).


## Detailed design

The normative text is [specs/platforms/sysdig-falco-1.0.md](../specs/platforms/sysdig-falco-1.0.md); where they differ, the spec wins.

### 1. Affected specs

| Spec | Version | Change |
|------|---------|--------|
| [specs/platforms/sysdig-falco-1.0.md](../specs/platforms/sysdig-falco-1.0.md) | new, 1.0 | The file, its validation, its resolution, and its deployment to Sysdig |
| [specs/objects/falco-1.0.md](../specs/objects/falco-1.0.md) | withdrawn | `status: deprecated`, superseded by sysdig-falco-1.0. Never released, so nothing migrates |
| [specs/platforms/sysdig-1.1.md](../specs/platforms/sysdig-1.1.md) | 1.11, then 1.13 and after | (a) Requirements, Deploy: "It MUST NOT create, update, or delete a Falco macro or list on a tenant" gains "except as an entry of `sysdig-falco.toml`". (b) Requirements: the resolution bullet gains the file's entries for the tenant, between a block's own and the snapshot. (c) Tenant snapshot: the "Bare macro or list name" row, likewise. (d) Tenant snapshot: `macros.json` and `lists.json` record per name `ids`, `appends`, and `managed` beside the joined text ([§10](#10-query-validation-and-the-snapshot); applied in 1.11). (e) Diagnostics: the "When" of `falco_unknown_macro` and `falco_unknown_list` names the file's step, and `sysdig_falco_not_deployed` is added. (f) Lifecycle: the definition step runs before the rule step, and the delete step after it |
| [specs/deployment-state.md](../specs/deployment-state.md) | with the deploy | The per-tenant state file `.opentide/states/sysdig-falco/<tenant>.json` (`sysdig.falco.state::1.0`), its schema and fixtures |
| [specs/deployment.md](../specs/deployment.md) | with the deploy | `deploy --retire-definitions` |
| [specs/workspace.md](../specs/workspace.md) | 1.9 | The `falco` object family (1.8) is removed; `platforms/sysdig-falco.toml` is listed among the platform configuration files |
| [specs/validation.md](../specs/validation.md) | 1.26 | The `falco::1.0` fixture rows (1.25) are removed; the file's codes are configuration errors |
| [specs/metaschema-keywords.md](../specs/metaschema-keywords.md) | 1.4 | The `falco::1.0` pin table (1.3) is removed |
| opentide's snapshot reader | done | `Definition` reads `origin`, and `macros.json` and `lists.json` gain `ids`, `appends`, `managed` |
| Vocabularies | none | — |

### 2. Complete block

Every key the spec defines, equal to [sysdig-falco.toml](../fixtures/platforms/sysdig-falco/valid/sysdig-falco.toml) (a test):

```toml
[[lists]]
name = "ci_runners"                      # Sysdig name; a list
tenants = ["sysdig-eu3"]                 # required: the tenants it is defined on
description = "CI runner processes. Owner: build platform."   # never sent
items = ["gitlab-runner", "buildkite-agent"]                  # Sysdig items.items
append = false                           # Sysdig append
enabled = true                           # false: absent

[[macros]]
name = "user_expected_terminal_shell_in_container_conditions"   # Sysdig's hook
tenants = ["sysdig-eu3"]
description = "CI runners open an interactive shell in build containers on every job. Ticket SEC-1234, reviewed every quarter."
condition = """
or (proc.pname in (ci_runners)
and container.image.repository startswith registry.example.com/ci/)"""   # Sysdig condition.condition, lines joined
append = true                            # add an entry to Sysdig's macro of that name
enabled = true
```

A rule's Sysdig block that names a definition, as it names any macro or list (not expanded, since both are deployed and resolve on the tenant):

```yaml
configurations:
  sysdig:
    enabled: true
    status: PRODUCTION
    source: syscall
    tenants: [sysdig-eu3]
    condition: spawned_process and proc.pname in (ci_runners) and proc.name = sh
```

### 3. Minimal block

[sysdig-falco-minimal.toml](../fixtures/platforms/sysdig-falco/valid/sysdig-falco-minimal.toml), a base macro on one tenant:

```toml
[[macros]]
name = "ci_build_container"
tenants = ["sysdig-eu3"]
condition = "container.image.repository startswith registry.example.com/ci/"
```

And the smallest rule block that names it:

```yaml
configurations:
  sysdig:
    status: PRODUCTION
    source: syscall
    condition: spawned_process and ci_build_container
```

### 4. Block fields

| Key | Type | Required | Default | Allowed values | Sysdig property | Notes |
|-----|------|----------|---------|----------------|-----------------|-------|
| `[[lists]]`, `[[macros]]` | arrays of tables | no | none | — | the endpoint | The kind |
| `name` | string | yes | — | `^[A-Za-z_][A-Za-z0-9_]*$`, not a keyword | `name` | |
| `tenants` | array of strings | yes | — | Sysdig tenants of `platforms/sysdig.toml`, non-empty | none | Where the entry is defined |
| `description` | string | no | — | — | none | The reason, owner, review |
| `condition` | string | macros | — | a Falco condition; with `append`, starting with the word `and` or `or` | `condition.condition` | Sent as written, lines joined |
| `items` | array of strings or numbers | lists | — | with `append`, at least one | `items.items` | In order |
| `append` | boolean | no | `false` | — | `append` | Add an entry to an existing name |
| `enabled` | boolean | no | `true` | — | none | `false` reads the entry as absent |

**Settled: the shape.** Two arrays of tables, because a macro and a list differ by payload and endpoint, and the table's name says which. One name MAY appear in several entries of one kind and append flag when their tenants are disjoint, which is how tenants differ. A (kind, name, append) twice on one tenant is an error. So the file holds at most one append to a name on a tenant: a stated limit. Teams that each want to tune a hook merge their exclusions into that one entry, which keeps the hook's text one reviewable condition and needs no ordering between appends.

### 5. Validation

`falco_append_condition` is the code opentide's engine already reports for a rule tuning that does not start with `and` or `or`. The `sysdig_falco_*` codes of the file are configuration errors, kept apart from sysdig-1.1's `sysdig_definition_name`, `sysdig_definition_duplicate`, and `sysdig_definition_order`, which stay the codes of a rule block's own `macros` and `lists`. The object codes of the first draft, `falco_definition_kind`, `falco_definition_platform`, and `falco_definition_duplicate`, are retired: the table names the kind, the file has no `configurations`, and `sysdig_falco_duplicate` replaces the duplicate check.

| Code | Level | Where | Trigger | Failing example | Fixture |
|------|-------|-------|---------|-----------------|---------|
| `sysdig_falco_config` | error | configuration | the file or an entry breaks its shape: unknown key, missing `name`, `tenants`, `condition` or `items`, empty `tenants`, a payload of the other kind, an appended list with no item, a wrong type | `status = "PRODUCTION"` on an entry | [sysdig-falco-unknown-key.toml](../fixtures/platforms/sysdig-falco/invalid/sysdig-falco-unknown-key.toml), [sysdig-falco-macro-items.toml](../fixtures/platforms/sysdig-falco/invalid/sysdig-falco-macro-items.toml), [sysdig-falco-tenants-missing.toml](../fixtures/platforms/sysdig-falco/invalid/sysdig-falco-tenants-missing.toml) |
| `sysdig_falco_file_moved` | error | configuration | `.opentide/configurations/platforms/sysdig-falco.toml` exists (the file of draft revisions 1 and 2); its entries belong in `platforms/sysdig.toml` and it is never read | a `sysdig-falco.toml` left from opentide 1.3.0 | engine |
| `sysdig_falco_tenant` | error | configuration | a tenant `platforms/sysdig.toml` does not configure | `tenants = ["sysdig-eu9"]` | [sysdig-falco-unknown-tenant.toml](../fixtures/platforms/sysdig-falco/invalid/sysdig-falco-unknown-tenant.toml) |
| `falco_definition_name` | error | configuration | a name that is not a Falco identifier, or a keyword | `name = "ci-runners"` | [sysdig-falco-name.toml](../fixtures/platforms/sysdig-falco/invalid/sysdig-falco-name.toml) |
| `falco_append_condition` | error | configuration | an appended condition that does not start with the word `and` or `or` | `append = true`, `condition = "proc.pname = make"` | [sysdig-falco-append-condition.toml](../fixtures/platforms/sysdig-falco/invalid/sysdig-falco-append-condition.toml) |
| `sysdig_falco_duplicate` | error | configuration | two enabled entries of one (kind, name, append) on a tenant; a macro and a list of one name on a tenant | two `ci_runners` bases on `sysdig-eu3` | [sysdig-falco-duplicate.toml](../fixtures/platforms/sysdig-falco/invalid/sysdig-falco-duplicate.toml) |
| `falco_definition_cycle` | error | configuration | entries that name each other in a cycle on a tenant | `a` names `b`, `b` names `a` | engine |
| `sysdig_falco_not_deployed` | error | workspace with configuration | a rule names a name the file defines for other tenants only, and no step defines it for a tenant the rule deploys to | the list on `sysdig-eu3`, the rule on `sysdig-us2` with no snapshot entry | engine |
| `falco_unknown_macro`, `falco_unknown_list` | error with a snapshot, warning without | engine | a name no step of the resolution defines | `and not my_hook` | engine |
| `sysdig_falco_entry_adopted` | log record at WARNING | lookup, [RFC 0041](0041-pull-request-staging.md) | a pull-request run binds an entry the inflight record names and the tenant holds | a rerun of a pull request | added by RFC 0041 |
| `sysdig_falco_entry_duplicated` | error | lookup, [RFC 0041](0041-pull-request-staging.md) | a create would add an append identical to an unrecorded one, or a base is held more than once | a rerun whose record was lost | added by RFC 0041 |
| `sysdig_falco_entry_lookup_failed` | error | lookup, [RFC 0041](0041-pull-request-staging.md) | the lookup fails; nothing is written, never a create | a `500` on `groups?name=` | added by RFC 0041 |
| `sysdig_falco_name_taken` | error; offline, error with a snapshot and warning without | preflight, snapshot | a base whose name the tenant defines with another base, Sysdig's or an unrecorded one included | `name = "container"` | live |
| `sysdig_falco_base_missing` | error; offline, error with a snapshot and warning without | preflight, snapshot | an append whose base is nowhere | `append = true` on an unknown name | live |
| `sysdig_falco_managed` | error | preflight, adoption | the recorded or adopted entry is Sysdig's | an id copied from a managed list | live |
| `sysdig_falco_failed` | error | deploy | a `400` on a write; rules that name it are held back | a server-side validation refusal | live |
| `sysdig_falco_overwritten` | error | deploy | a read-back after a `PUT` with a higher `version` than the `PUT` answered, or other content | a console edit between the `PUT` and the read-back | live |
| `sysdig_falco_changed` | warning | deploy | the entry's `version` on the tenant is above the recorded one (F13: nothing else detects it); no warning without a recorded `version` | a console edit since the last deploy | live |
| `sysdig_falco_recreated` | warning | deploy | the recorded entry was gone | an entry deleted in the console | live |
| `sysdig_falco_retirable` | warning | deploy | a base the file no longer holds for the tenant, kept until a retiring run | a base list removed from the file | live |
| `sysdig_falco_retire_skipped` | warning | retire | a rule of the run failed, was held back, or was partial | a retiring run with a failed rule | live |
| `sysdig_falco_unverified` | error | retire | no committed snapshot | `--retire-definitions` before the first sync | live |
| `sysdig_falco_in_use` | error | retire | a base something still names | a list a rule uses | live |
| `sysdig_create_unconfirmed`, `sysdig_tenant_unauthorized`, `sysdig_tenant_unreachable`, `sysdig_rate_limited`, `sysdig_request_failed` | error | deploy | as for rules (sysdig-1.1) | a timeout on `POST` | live |

### 6. Derived fields

Deploy derives little. The Sysdig endpoint is the table's. `name` and `append` are sent as written, and a macro's condition is its lines joined with single spaces. `tenants`, `description`, and `enabled` are never sent. There are no tags, priority, or output: a definition is not a rule.

### 7. Request

For the complete file's list, the first deploy to `sysdig-eu3` sends ([golden](../fixtures/platforms/sysdig/sysdig-falco-list.create.api.json)):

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

Then the macro append ([golden](../fixtures/platforms/sysdig/sysdig-falco-macro-append.create.api.json)), after `groups?name=user_expected_terminal_shell_in_container_conditions` has shown its base:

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

A later change of the list's items reads the entry, then sends ([golden](../fixtures/platforms/sysdig/sysdig-falco-list.update.api.json)):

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

These calls were probed (F10 to F16).
- **Versions.** Sysdig does not check `version` on a definition (F13), so the state file records the `version` deploy last left. An update reads the entry first: `sysdig_falco_changed` when its `version` is above the recorded one, no warning when none is recorded. It reads the entry back after: `sysdig_falco_overwritten` when its `version` is above the one the `PUT` answered, or its content differs.
- **Refusals.** A refusal's message is matched for three kind-neutral fragments: `could not find the parent` (`sysdig_falco_base_missing`), `without append flag` (`sysdig_falco_name_taken`), and, on a `DELETE`, `Undefined macro` (`sysdig_falco_in_use`). The first two were observed for macros; the list messages were not probed.
- **Names.** A definition's name cannot be changed (F15), and a rename is a new key ([§9](#9-deploy-lifecycle)).

### 8. Tenant setup

Definitions deploy to the tenants of `platforms/sysdig.toml`, which each entry names. Retiring a base needs a committed snapshot of the tenant (`opentide sync sysdig`). The token needs a role that can write custom macros and lists, as it already writes custom rules.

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

1. entries created or updated: lists, then macros; bases before appends of a name; a list after the lists it names; a macro after every entry it names;
2. rules, under sysdig-1.1's lifecycle;
3. appends removed; then, only on `--retire-definitions`, bases to retire.

A failed entry holds back every rule that names it on that tenant (`sysdig_falco_failed`).

An entry carries no status. The rule strategies `INERT`, `PREVIEW`, `RELEASE`, `UNIVERSAL`, `DISABLEMENT`, and `DELETION` do not apply to it. Every deploy run that opens the tenant (any strategy its `strategies` accepts, not a dry run) brings the tenant to what the file says:

| The file, for the tenant | State | Calls |
|--------------------------|-------|-------|
| an enabled entry of key (kind, name, append) | none | preflight; `POST`; record id and `version` |
| an enabled entry | present | `GET`; no `PUT` when unchanged, otherwise `PUT` with the write check |
| no enabled entry of the key | present, an append | `DELETE` after the rules; remove the state entry |
| no enabled entry of the key | present, a base | `sysdig_falco_retirable`, kept |

An unconfirmed create (no answer, or a `5xx`) is never resent: a resent append is a silent duplicate (`sysdig_create_unconfirmed`).

**Settled: an append targets its base by name only** (open question 2). Sysdig groups entries by name, and an append carries no reference to a base id. Preflight checks that the name has a base on the tenant, or will by the time the append is written.

#### Renames

The state key is (kind, name, append), so a rename, a change of kind, or a change of append flag is a new key. The new entry is created before the rules. The old key leaves the file, so after the rules an old append is deleted, and an old base is retirable. No replacement record is needed: the first draft's `replaces`, `replaces_name`, and `replaces_kind` are gone.

#### Retiring a base

**Settled: prune** (open question 3, second half). Sysdig refuses to delete a macro a rule names. But it deletes a list a macro names inside a value list, which likely silently changes that macro's meaning, and takes the list's appends with it (F16; a macro base's appends were not probed). The tenant's rule conditions cannot be read in bulk either, so a console rule, or another repository's rule, that names a base is invisible to opentide.

So in 1.0 a base is never deleted as a side effect of leaving the file. It is reported as `sysdig_falco_retirable`, and deleted only on `deploy --retire-definitions` (a `RELEASE` run, not narrowed), when all of these hold:

1. no rule of the run on that tenant failed, was held back, or ended in `sysdig_deploy_partial` (else `sysdig_falco_retire_skipped`): the tenant still runs the old version of such a rule, which may name the base;
2. the tenant has a committed snapshot (else `sysdig_falco_unverified`);
3. nothing names it (else `sysdig_falco_in_use`):
   - no workspace rule or entry for the tenant names it;
   - no snapshot macro names it;
   - no file or snapshot macro holds a list's name as a bare value in a value list;
   - `groups?name=`, read live just before the `DELETE`, holds no append someone else made.

An append is always deletable: removing it only returns the hook to its base.

#### Adoption

An unrecorded entry, such as a console list, is adopted by writing `{kind, name, append, id}` into the tenant's state file by hand. The next deploy reads it, checks that its name, kind, and append flag match and that it is not Sysdig-managed (`sysdig_falco_managed`), and updates it from then on. Deploy never adopts on its own: an unrecorded base of the name is `sysdig_falco_name_taken`.

#### Deployment state

Entries have no object and no uuid. Each tenant that holds entries has one state file, `.opentide/states/sysdig-falco/<tenant>.json`, outside `states/deployment/`:

```json
{
  "entries": [
    {"append": false, "id": "7311", "kind": "list", "name": "ci_runners", "version": 2},
    {"append": true, "id": "7302", "kind": "macro", "name": "user_expected_terminal_shell_in_container_conditions", "version": 1}
  ],
  "schema": "sysdig.falco.state::1.0",
  "tenant": "sysdig-eu3"
}
```

One entry per (kind, name, append), sorted. `version` is the entry's version as deploy last left it, from a create's answer or a read-back (absent on an adopted entry until its first write), and write safety compares against it. A retirable base keeps its entry until it is retired.

#### Plan, dry run, and `--json`

A dry run sends nothing. It shows each entry's body per tenant and its place in the order. From state and the snapshot, it also shows whether the entry is created, updated, unchanged, deleted (an append), or retirable (a base). `deploy --json` adds, per entry and tenant, `action` (`create`, `update`, `unchanged`, `delete`, `retirable`, `retire`), `kind`, `name`, `append`, and for a retirable base `referrers`.

### 10. Query validation and the snapshot

| Check | Falco definitions |
|-------|-------------------|
| `opentide validate` | The file's constraints at configuration load, and each macro's condition through the analysis engine (every catalogued source's fields allowed; each rule that uses it is checked on its own source) |
| `opentide validate query --live` | `supported: false`, as for Sysdig rules |
| `opentide query` | no |

**Resolution, per tenant a rule deploys to** (the block's `tenants`, else every Sysdig tenant):
- **Order.** The block's own definitions, then the file's enabled entries for the tenant, then the snapshot, then the bundled Falco defaults only without a snapshot.
- **Defined only elsewhere.** A name the file defines for other tenants only resolves on this tenant through its snapshot or defaults. It is `sysdig_falco_not_deployed` only when no step defines it for a tenant the rule deploys to.
- **Appends.** An append alone defines no name. A name's text counts each entry once: the base's own text, then the snapshot's appends the tenant's state file does not record (Sysdig's and others'), then the file's one append for the tenant. The snapshot's per-entry `entries` (sysdig-1.1 1.13) gives each entry's own text. An append's base resolves in the file, then the snapshot, with the bundled defaults as a fallback only without a snapshot.
- **Checking an append.** The engine parses its base's text followed by the append's, as Sysdig joins them (with `(never_true)` when the base text is unknown).

**Settled: the snapshot** (the issue's open question 4, and the first draft's question 6). Offline checks need more than a name and joined text (F9). Without ids, `sysdig_falco_name_taken` would fire on our own deployed base, and nothing would tell Sysdig's bases or others' appends apart. `macros.json` and `lists.json` record per name (sysdig-1.1 1.11), as `rules.json` and `policies.json` already do:

| Field | Holds |
|-------|-------|
| `ids` | Every entry of the name |
| `appends` | The ids among them that append |
| `managed` | The ids among them whose `origin` is `Sysdig` |

A base of the file then shadows the snapshot's text only when the snapshot's entries for its name are its own recorded id and appends; any other base is a clash.

`sync sysdig --check` is unchanged. A deployed entry appears in the snapshot like any other, so a deploy that changes entries makes the committed snapshot drift until the next sync. A generated production job that deploys definitions SHOULD run `sync sysdig` after the deploy and commit the snapshot with the state.

### 11. Fixtures

| Fixture | Proves | Test |
|---------|--------|------|
| [sysdig-falco.toml](../fixtures/platforms/sysdig-falco/valid/sysdig-falco.toml) | Every key; equal to [§2](#2-complete-block) and the spec's example | `test_platform_sysdig_falco` |
| [sysdig-falco-minimal.toml](../fixtures/platforms/sysdig-falco/valid/sysdig-falco-minimal.toml) | The smallest entry; equal to [§3](#3-minimal-block) | `test_platform_sysdig_falco` |
| [sysdig-falco-split.toml](../fixtures/platforms/sysdig-falco/valid/sysdig-falco-split.toml) | One name on disjoint tenants; a disabled entry counts as absent | `test_platform_sysdig_falco` |
| [sysdig-falco-append-snapshot-base.toml](../fixtures/platforms/sysdig-falco/valid/sysdig-falco-append-snapshot-base.toml) | An append whose base only the tenant's snapshot holds | `test_platform_sysdig_falco` |
| `fixtures/platforms/sysdig-falco/invalid/*.toml` | One trigger each, its code on the first line: shape (unknown key, payload of the other kind, missing or empty `tenants`, an appended list with no item), unknown tenant, name, append condition, duplicate (two bases; a macro and a list of one name), cycle | `test_platform_sysdig_falco` |
| `sysdig-falco-list.{create,update}.api.json`, `sysdig-falco-macro-append.create.api.json` | The requests of [§7](#7-request), derived from the complete fixture | `test_platform_sysdig_falco` |

### 12. Upgrade

Additive for rules: nothing to do. A team that keeps exclusions in rule blocks keeps them working. To move one to a hook, write an append entry and remove the exclusion from the block. A list or macro two rules copy can become one base entry both name. A console list is brought under opentide by [adoption](#adoption). The `falco::1.0` objects of the first draft were never released and have no upgrade path.

## Drawbacks

- **Global names come back.** An entry is global on its tenant, which is what RFC 0014 avoided. The file owns each (kind, name, append) once per tenant and the preflight refuses a name the tenant already defines, but a person can still create a clashing entry in the console between two deploys.
- **No per-definition review record.** A definition has no metadata, version, or author of its own; its history is the file's history in the repository.
- **Bases accumulate.** A base is never deleted automatically in 1.0; retirable bases stay on the tenant until someone runs `--retire-definitions`.
- **The retire checks are as good as their inputs.** The name's own entries are re-read live, but the tenant's other macros come from the snapshot, which can be older than the tenant, and console rules are not seen at all. Retiring a base is the operator's decision.
- **The last writer wins.** Sysdig does not check a definition's `version` (F13). A console edit made between deploy's read and its `PUT` is overwritten unseen. One made since the last deploy is overwritten with a warning (`sysdig_falco_changed`). The read-back only catches an edit made after the `PUT` (`sysdig_falco_overwritten`).
- **Another step in every Sysdig run.** Entries add requests (one `groups?name=` per entry) to a tenant's shared 1,000-request window.
- **The snapshot drifts after every definition deploy** until it is synced again.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| Keep definitions inside rule blocks (today) | Cannot reach Sysdig's hooks; duplicates shared lists |
| A `falco::1.0` object family (this RFC's first draft) | An object's identity, metadata, status, and shard buy nothing for a tenant fact that often differs per tenant; withdrawn by the user's decision before any release |
| Two object families, `macro::1.0` and `list::1.0` | As above, twice |
| Tenant-keyed tables (`[tenants.sysdig-eu3.macros]`) | Repeats a shared definition once per tenant; `tenants` on the entry says it once |
| An `append_to_macro` key on a rule block | Ties a tenant-wide tuning to one rule's lifecycle; deleting the rule would remove a hook others rely on |
| Rewriting Sysdig's hook (a `PUT` of its base) | Sysdig manages it (F4); its next template update would overwrite the change |
| Deleting a base automatically once no workspace reference remains | Console and other repositories' rules are invisible, and Sysdig deletes a list that a macro names inside a value list, with its appends (F16) |
| Re-reading every tenant macro and rule condition live before a delete | Sysdig serves one definition per call: about 1,300 requests, more than one rate-limit window, for one delete |

## Unresolved questions

Settled by the write probes:

- **An append with no base** is refused (F12). Preflight still checks first (`sysdig_falco_base_missing`), and the refusal's message maps to the same code.
- **Deleting a definition in use** is refused for a macro a rule names, but not for a list named inside a value list, and deleting a base takes its appends (F16). A base is therefore never deleted automatically in 1.0.
- **The write calls** are as the spec gives them (F10). Sysdig does not check a definition's `version` and the last writer wins (F13), so the state file records `version`, and write safety compares it before and after a `PUT`.
- **What Sysdig validates on a macro create:** not its fields (F14; a syntax error was not tested). The engine's offline check is the only guard, and a field no catalogued source has is an error.

Settled by the user:

- **Objects or configuration.** Configuration: `[[macros]]` and `[[lists]]` in `sysdig-falco.toml`, `tenants` required, no object metadata or status, no `opentide new` type.

Still open:

5. **Do Sysdig template updates keep customer appends?** Appends are separate entries (F11), so they should survive. *Position:* a missing entry is re-created (`sysdig_falco_recreated`). Not probed: it needs an append left in place across a template version.
6. **The evaluation order of a name's entries (F2).** Storage order is observed (F11), evaluation order is not. *Position:* as Falco.
7. **Other Falco platforms.** Falco OSS has no API; the file is Sysdig's. *Position:* another platform that takes definitions gets its own file.

## Test plan

- In this repository: `python -m unittest discover -s scripts -p 'test_*.py'` and `python scripts/validate.py`.
  - `test_platform_sysdig_falco` holds the TOML fixtures to their codes and derives each golden from the complete fixture. It checks that this RFC's complete and minimal blocks equal the fixtures, and that the object family is withdrawn.
  - `test_rfc_platform_checklist` checks this RFC.
- In opentide:
  - the file's load and constraints;
  - resolution per tenant, with and without a snapshot (not deployed, append alone, each entry counted once);
  - the snapshot's per-name fields;
  - deploy ordering, renames as new keys, the retire checks, adoption, and the per-tenant state file, against a recorded Sysdig double.
- Live, run on 2026-12-11 (P1 to P7, F10 to F16), on `opentide_scratch_*` names only, cleaned up:
  - bases, appends, and an append with no base;
  - current, stale and missing `version`;
  - a rename;
  - field and duplicate-name validation;
  - deletes in use.
- Still to run live:
  - an append to a Sysdig hook (P8, declined for now);
  - an append kept across a template update (question 5);
  - *Terminal shell in container*'s hook append, with a CI shell that no longer alerts.

## References

- [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457), [#3493](https://github.com/opentidehq/opentide/issues/3493), and the epic [#3459](https://github.com/opentidehq/opentide/issues/3459).
- [RFC 0028](0028-sysdig-live-tenant-corrections.md) and [sysdig-1.1](../specs/platforms/sysdig-1.1.md): the snapshot, write safety, failure handling, and the rule lifecycle this extends.
- [RFC 0014](0014-sysdig-falco-platform.md): the expansion of a rule's own definitions.
- Sysdig, [Terraform provider](https://github.com/draios/terraform-provider-sysdig): `sysdig_secure_macro`, `sysdig_secure_list`.
- Falco, [rules](https://github.com/falcosecurity/rules): macros, lists, and appends.
