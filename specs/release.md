---
spec: release
version: "1.0"
schema_id: deployment.state::2.0
status: draft
supersedes: null
---

# Release management

## Summary

Draft, proposed by [RFC 0039](../rfcs/0039-environments-and-reconciled-releases.md). Until that RFC is accepted, [deployment](deployment.md) 1.x (statuses, strategies, promotion) stays normative and nothing here applies.

A workspace declares an ordered list of **environments**. Each tenant belongs to exactly one. Each rule platform block says how far along the list it goes (`release`), whether it runs (`active`), and whether opentide manages it at all (`enabled`). A deploy of one environment compares the **desired state** (what the repository compiles for every tenant of that environment) with the **deployment record** (what opentide last sent there, as a digest in the deployment-state shard) and converges. Retiring a rule is making it no longer desired.

## Requirements

Configuration:

- `deployment.toml` MUST declare `[[environments]]`, each with a unique `name` matching `^[a-z][a-z0-9_-]{0,31}$` and `on` equal to `pull_request` or `default_branch`. At least one environment MUST be `default_branch`, and every `pull_request` environment MUST precede every `default_branch` environment. Otherwise: `environments_invalid`.
- `deployment.toml` MUST NOT contain `[[statuses]]` or `[promotion]` (`deployment_statuses_removed`).
- Every tenant MUST set `environment` to a declared environment name (`tenant_environment_missing`, `tenant_environment_unknown`) and MUST NOT set `strategies` (`tenant_strategies_removed`).

Rules:

- On a `rule::1.2` block, `release`, when set, MUST name a declared environment (`release_unknown_environment`); `active` is a boolean; `status` MUST NOT appear on the block or the rule root (`status_removed`).
- Every tenant a block lists in `tenants` MUST belong to an environment the block reaches (`release_unreachable_tenant`).
- A `rule::1.0` or `rule::1.1` block's `status` MUST be a key of `[legacy_statuses]` (`status_unknown`) and MUST be read as that entry's fields ([Legacy statuses](#legacy-statuses)).
- A [modifier](modifiers.md) MUST NOT edit `enabled`, `release`, `active`, `flags`, `tenants` or `schema`.

Deploy:

- `opentide deploy` MUST take exactly one `--environment` and MUST act only on that environment's tenants.
- A deploy MUST plan by comparing desired state with deployment records ([The plan](#the-plan)), never by the files a commit changed, except in a pull-request preview ([Run modes](#run-modes)).
- A deploy MUST NOT delete anything when any object file failed to load, when the desired state of the environment is empty while records for it exist, or in a pull-request preview. It MUST report the withheld deletes (`deploy_deletes_withheld`).
- A deploy MUST NOT delete because of configuration: a disabled platform, a tenant no longer configured, or an environment no longer declared leaves its records in place (`record_orphaned`).
- The dry run and the deploy MUST compute the same digest for the same rule, tenant and objects.
- A default-branch deploy job MUST deploy the default branch's tip as it is when the job starts, and MUST write back the records whenever the deploy started ([deployment-state](deployment-state.md#continuous-integration), requirements 2, 3, 5, 6, 7).
- A pull-request run MUST NOT write records and MUST NOT write to a `default_branch` environment's tenants.

## Definition

### Environments

```toml
[[environments]]
name = "staging"
description = "Shared test tenants; pull requests preview here"
on = "pull_request"

[[environments]]
name = "production"
on = "default_branch"
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | Identifier; also the CI environment's name and the lock `opentide-<name>` |
| `description` | string | no | Free text |
| `on` | `pull_request` \| `default_branch` | yes | Where the environment is deployed from |

The array's order is the pipeline's order. The array replaces across configuration layers. The bundled configuration declares `staging` (`pull_request`) and `production` (`default_branch`).

### Tenants

| Key | Type | Required | Description |
|-----|------|----------|-------------|
| `environment` | string | yes | The one environment this tenant belongs to |
| `manual` | boolean | no | Receives only blocks that list it in `tenants` (unchanged) |

### Block lifecycle fields (`rule::1.2`)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | boolean | `false` | Whether opentide manages the block. `false`: desired nowhere |
| `release` | string | the last environment | The last environment the block reaches |
| `active` | boolean | `true` | `false`: deployed in the platform's disabled form |
| `tenants` | list[string] | none | Unchanged: narrows the targets to these tenants |

### Reach and targets

With environments E₁…Eₙ in order, a block **reaches** Eᵢ when `enabled` is true and `i` is at most the index of its `release`. A tenant of the block's platform in environment *e* is a **target** of the block when the block reaches *e* and either the block lists the tenant, or the block lists no tenant and the tenant is not `manual`.

### Desired state

For an environment, the desired state holds, for every (rule, platform, tenant) where the tenant is a target in that environment, the request bodies the dry run compiles for that tenant, after its modifiers and exclusions, in the active or disabled form `active` gives. Objects are read from:

| Run | Objects |
|-----|---------|
| Default branch, `default_branch` environment | The tip |
| Default branch, `pull_request` environment | The tip, overlaid with every inflight shard younger than `inflight_max_age` ([workspace](workspace.md#inflight-preview-shards), [drift](drift.md#inflight)) |
| Pull-request run | The pull request's head |
| Outside CI | The working tree |

### Deployment records

A record is kept per (rule, platform, tenant) in the rule's shard, `.opentide/states/deployment/<uuid>.json`, schema `deployment.state::2.0`, for every platform:

| Key | Type | Description |
|-----|------|-------------|
| `applied` | string \| null | `sha256:` and 64 lower-case hex digits: the digest of what was last sent. `null`: unknown (a migration baseline) |
| `commit` | string | The commit whose objects were sent |
| `id` | platform form | The vendor id, on state-backed platforms only ([deployment-state](deployment-state.md#shard-format)) |
| `exclusions` | list | The exclusions applied ([RFC 0025](../rfcs/0025-exclusions-on-every-platform.md)), when any |

A Sysdig record also keeps its binding's keys. Writers follow [deployment-state](deployment-state.md#canonical-form). A record is written after a successful write, whatever the verification verdict, and removed after a successful delete or one the tenant answers with 404. A failed write leaves it unchanged.

The **digest** is `sha256:` and the hex SHA-256 of the canonical JSON (keys sorted at every level, no insignificant whitespace, UTF-8) of the ordered list of request bodies the dry run sends for that rule and tenant, with send-time placeholders as the dry run writes them.

### The plan

Per (rule, platform, tenant) of the environment:

| Desired | Record | Action |
|---------|--------|--------|
| target | none | `create` (`upsert` where the platform has no create) |
| target | `applied` differs or is `null` | `update`; `disable` when the body is the disabled form |
| target | `applied` equal | `unchanged`, no call |
| not a target | present | `delete` |
| not a target | none | none |

- `--redeploy` plans every `unchanged` as `update`.
- `--adopt` reads each target with a `null` record, or with no record on a platform whose remote id is derived, with the platform's [drift read-back](drift.md); where the [unchanged check](drift.md#the-unchanged-check) accepts the desired body, it records the digest and plans `unchanged`.
- `--uuid` and `--file` narrow the plan to those rules, deletes included.
- `max_changed_rules` counts the actions other than `unchanged` per tenant; `--allow-bulk` lifts it; `--redeploy` without narrowing is exempt.

### Run modes

| Where | `pull_request` environment | `default_branch` environment |
|-------|----------------------------|------------------------------|
| Pull or merge request pipeline | Preview: the rules the request changed, from its merge base, at its head; `create` and `update` only; other actions listed with `on_merge: true`; no records | `--dry-run` only: the plan against the default branch tip's records, offline. Otherwise `deploy_environment_ref` (exit 2) |
| Default branch (push, schedule, manual run) | Reconcile, records written back | Reconcile, records written back |
| Another ref in CI | `--dry-run` only | `--dry-run` only |
| Outside CI | Reconcile of the working tree | Reconcile of the working tree |

A create on a state-backed platform in a pull-request preview is refused with `deployment_state_unpersisted`, as [deployment-state](deployment-state.md#the-run-cannot-persist-state) says.

### Legacy statuses

`[legacy_statuses]` in `deployment.toml` maps each status name a `rule::1.0` or `rule::1.1` block may carry to block fields:

```toml
[legacy_statuses]
DESIGN = { enabled = false }
DEVELOPMENT = { release = "staging" }
PRODUCTION = {}
DISABLED = { active = false }
REMOVED = { enabled = false }
```

An entry's `enabled = false` overrides the block's `enabled`; `release` and `active` replace the defaults. It is deprecated: a run that reads it warns once. `opentide migrate release` writes it from the earlier `[[statuses]]`: `INERT` and `DELETION` → `enabled = false`; `PREVIEW` → `release` = the last `pull_request` environment; `RELEASE` and `UNIVERSAL` → `{}`; `DISABLEMENT` → `active = false`.

### Command line

| Flag | Meaning |
|------|---------|
| `--environment <name>` | Required, one value |
| `--dry-run` | The plan; sends nothing |
| `--redeploy` | Write every target, whatever its record says |
| `--adopt` | Fill unknown records from the tenants |
| `--uuid`, `--file` | Narrow to these rules |
| `--allow-bulk` | Lift `max_changed_rules` |
| `--no-verify`, `--strict`, `--retire-definitions`, `--persist-state-externally`, `--platform`, `--skip-unconfigured` | As in [deployment](deployment.md) |

`--strategy`, `--all`, `--prune`, `--keep-deprecated`, `--drop-deprecated`, `--wide` and `--skip-promotion` are usage errors (`deploy_strategy_removed`, exit 2) that name the replacement. `--retire-definitions` needs a default-branch reconcile that is not narrowed.

### CI jobs

`opentide setup ci` generates, per environment *e*, a job `deploy_<e>` in the CI environment *e*, holding the lock `opentide-<e>` (GitHub `concurrency` group, GitLab `resource_group`, Azure environment Exclusive Lock), which every preview, reconcile and drift job of *e* holds:

| Pipeline | Jobs |
|----------|------|
| Pull or merge request | `validate`; `plan` (each `default_branch` environment, `--dry-run`, no platform credentials); `deploy_<e>` for each `pull_request` environment; `inflight_shards` |
| Push to the default branch | `inflight_prune`; `deploy_<e>` for each `pull_request` environment, after the prune; `deploy_<e>` for each `default_branch` environment in order, each after the previous one succeeded; `share` |
| Daily schedule (default on) | The default-branch `deploy_<e>` jobs |

A default-branch job commits `.opentide/states/` only, never a rule file.

### Diagnostics

| Code | Level | Meaning |
|------|-------|---------|
| `environments_invalid` | error | Environments malformed, duplicated, misordered, or none `default_branch` |
| `deployment_statuses_removed` | error | `[[statuses]]` or `[promotion]` present |
| `tenant_environment_missing` | error | Tenant without `environment` |
| `tenant_environment_unknown` | error | `environment` not declared |
| `tenant_strategies_removed` | error | Tenant sets `strategies` |
| `release_unknown_environment` | error | `release` not declared |
| `release_unreachable_tenant` | error | Block lists a tenant it cannot reach |
| `status_removed` | error | `status` on a `rule::1.2` rule |
| `status_unknown` | error | Legacy `status` not in `[legacy_statuses]` |
| `deploy_environment_ref` | usage | A write not allowed from this ref ([Run modes](#run-modes)) |
| `deploy_strategy_removed` | usage | A removed flag |
| `deploy_deletes_withheld` | warning | Deletes planned and not sent |
| `record_orphaned` | warning | A record for an unconfigured tenant or platform |

## Relationships

- [deployment](deployment.md): replaced in part on acceptance (statuses, strategies, promotion, retiring deleted rules); verification, failed runs, definitions and narrowed deploys stay there
- [deployment-state](deployment-state.md): the shard that carries the records; `deployment.state::2.0`
- [drift](drift.md): expectations are each environment's desired state; inflight on `pull_request` environments
- [workspace](workspace.md): inflight shards and CI jobs
- [modifiers](modifiers.md): `conditions.release` and `conditions.environments`
- [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md): exclusion expiry is a scheduled reconcile

## Defaults & overrides

Bundled `deployment.toml` declares `staging` and `production` and the bundled `[legacy_statuses]`. A workspace's `[[environments]]` replaces the bundled list.

## Examples

A rule held in staging, then released by a pull request that removes `release`:

```yaml
configurations:
  splunk:
    enabled: true
    release: staging
```

The pull request's `plan` job lists one `create` per production Splunk target; the merge's `deploy_production` sends them.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 (draft) | 2026-12-19 | Draft of [RFC 0039](../rfcs/0039-environments-and-reconciled-releases.md): environments, `release` and `active`, reconciled deploys against `deployment.state::2.0` records, legacy statuses, CI per environment. Not normative. |
