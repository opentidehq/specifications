# RFC 0039: Release management as code: environments, one release field, reconciled deploys

- **RFC:** 0039
- **Title:** Release management as code: environments, one release field per platform block, and deploys that reconcile the repository with recorded state
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-19
- **Extends:** question 3, replaces how every deploy decides what to send, in `specs/release.md`
- **Issue:** none yet; to be opened with the pull request that carries this draft
- **Breaking:** yes. `deployment.toml` `[[statuses]]` and `[promotion]`, the tenant's `strategies`, the platform block's `status`, and `opentide deploy --strategy`, `--all`, `--prune`, `--keep-deprecated`, `--drop-deprecated`, `--wide` and `--skip-promotion` are removed. `opentide migrate release` rewrites a workspace in one pass ([§12](#12-migration)).
- **Draft spec:** [release](../specs/release.md) 1.0 (draft) holds the normative text this RFC proposes. [deployment](../specs/deployment.md) 1.15 points to it; it stays normative, unchanged in substance, until this RFC is accepted.
- **Related:** [RFC 0010](0010-deployment-external-ids.md) (deployment state: the shard this RFC extends to every platform), [RFC 0024](0024-drift-detection.md) (drift: its `--strategy`, its inflight rule and its expectations), [RFC 0025](0025-exclusions-on-every-platform.md) (exclusions, draft: its `conditions.status`, its applied-exclusions record and its nightly re-arm), [RFC 0034](0034-deploy-verification.md) (verification after the writes), [RFC 0026](0026-typed-tenant-modifiers.md) (modifiers: `conditions.status`), [RFC 0023](0023-backtesting-and-alert-budgets.md) (backtest: where a rule is measured), [RFC 0006](0006-sharing-ci.md) (sharing on the production merge: `rule_statuses`)

## Summary

Three settings decide today what a deploy sends and where: a rule block's `status`, the strategy `deployment.toml` maps it to, and the run's `--strategy` intersected with each tenant's `strategies`. A fourth mechanism, promotion, rewrites `status` in CI on the default branch and commits the rule files back. Deploys read the rule files a commit changed, so a deleted file needs `--prune`, an archived rule needs `--keep-deprecated`, a full redeploy needs `--all`, and a run that is cancelled, rejected or skipped loses its rules until they change again.

This RFC replaces all of it with the model code deployment uses:

1. **Environments.** `deployment.toml` declares an ordered list of environments (bundled: `staging`, then `production`). Each says where it is deployed from: `pull_request` or `default_branch`. Each tenant belongs to exactly one environment. An environment is also the name of the CI environment its job runs in.
2. **One release field.** A platform block says how far it goes with `release: <environment>` (default: the last environment, so a merge ships, as it does today), whether it runs with `active` (default `true`; `false` deploys it disabled), and whether it is managed at all with the existing `enabled`. Moving a rule forward (promotion) or back (rollback) is a reviewed change to `release`. Nothing rewrites rule files in CI.
3. **Reconciled deploys.** A default-branch deploy of an environment compares the desired state (what the tip of the default branch compiles for each tenant of the environment) with the **deployment record** (what opentide last applied there, now kept in the deployment-state shard for every platform, as a digest), and converges: create, update, disable, delete, or nothing. Deletion is "no longer desired". A pull request plans every environment offline against the records, and previews its own changes on its `pull_request` environments.

`opentide deploy --environment <name>` is the only deploy invocation. `--redeploy` rewrites what the records say is current; `--adopt` reads the tenants to fill records once. `opentide migrate release` converts statuses, strategies and tenants, rewrites rules to `rule::1.2`, and writes baseline records, so the first reconcile changes nothing that the old model had not already deployed.

## Motivation

### What is wrong today

1. **Three indirections for one question.** "Does rule R reach tenant T?" needs the block's status, the status's strategy among six, the run's strategies and the tenant's strategies, plus `manual` and the block's `tenants`. The docs need a flowchart and a seven-row table of worked examples, and still warn that `STAGING` means nothing.
2. **CI rewrites what was reviewed.** Promotion turns a merged `DEVELOPMENT` rule into `PRODUCTION` in the production job, validates the rewritten files, and commits them back. The reviewed commit is not the deployed one. With promotion on (the default), any changed rule in `DESIGN` goes to production on merge. With it off, nothing reaches production until someone edits the status, and the edit itself is not previewed (`RELEASE` rules are not deployed by the pull request job).
3. **Change-based selection loses work.** A deploy reads the files its push changed. A cancelled pending run, a rejected approval, `[skip deploy]`, a failure on one tenant, or an out-of-order run leaves those rules undeployed until they change again. The CI docs say so ("drops that push's rules"). A change to a modifier, an exclusion, a tenant's settings, or opentide's compiler changes nothing on any tenant until a rule file changes. A tenant added to the configuration receives nothing until `--all`.
4. **Retirement is four mechanisms.** A status that maps to `DISABLEMENT`, one that maps to `DELETION`, a deleted file with `--prune` (read from the diff's base commit on six platforms, from shards on eight), and `--all` that leaves the first two out unless `--keep-deprecated`. A rule set back to `DESIGN` stays on its tenants. A tenant that accepts only `PREVIEW` keeps the preview copy of a retired rule forever.
5. **Tenants shared by two jobs.** A tenant that accepts both strategies (the default when `strategies` is omitted) is written by the pull-request job and the production job. GitLab needs a shared `resource_group`; GitHub and Azure cannot serialise them and `setup ci` warns ([opentide#3680](https://github.com/opentidehq/opentide/issues/3680)). Drift needs a special case: such a tenant "takes no shard".
6. **Strategy leaks everywhere.** `validate query --live --strategy`, `drift --strategy`, `setup ci --drift-strategy`, `deploy --wide`, modifier and exclusion `conditions.status`, backtest `conditions.status`, sharing `rule_statuses`, the MCP `release_statuses`: each re-derives the mapping.

### What code deployment already settled

One artifact (the commit). Environments as a declared, ordered pipeline, each with its own credentials, lock and approval. Promotion as a reviewed change, not a CI-time rewrite. Desired state in git, recorded state beside it, and apply = diff + converge (Terraform, Argo CD, Kubernetes). Retirement as absence from desired state. Pull requests get a plan and a preview environment; the default branch applies. A skipped or cancelled apply loses nothing, because the next apply converges.

## Decisions

The standing rule for this RFC is the most sound design, breaking where needed. These are the decisions, each with why.

| # | Decision | Why |
|---|----------|-----|
| D1 | **Environments replace statuses, strategies and tenant strategies.** Declared in `deployment.toml` `[[environments]]`, ordered, each `on = "pull_request"` or `"default_branch"`. | One concept answers "where": the tenant's environment and the block's `release`. It is also the CI environment's name, so approvals, secrets and locks attach to the same word. |
| D2 | **A tenant belongs to exactly one environment** (`environment`, required). | One writer per tenant. The both-strategies race, its GitLab shared lock, its GitHub/Azure warning, and drift's "takes no shard" rule all disappear. A team with one tenant declares one environment. |
| D3 | **A block's lifecycle is three orthogonal fields:** `enabled` (managed or not; unchanged), `release` (how far along the pipeline; default the last environment), `active` (running or disabled on the tenant; default `true`). | Each field answers one question. `DESIGN`/`REMOVED` are `enabled: false`; `DEVELOPMENT`…`ACCEPTANCE` are `release: staging`; `PRODUCTION` is the default; `DISABLED` is `active: false`. No mapping table, no names that "mean nothing". |
| D4 | **Release reaches every environment up to and including the named one.** | Rings, as in progressive delivery: a rule in production has been through staging and canary. A rule held back names the last ring it may reach. |
| D5 | **No promotion step.** Moving `release` forward is a pull request; its plan shows the production creates. | The deployed commit is the reviewed commit. The production job commits no rule files, so its validation-and-commit step goes. |
| D6 | **Default-branch deploys reconcile the whole environment against deployment records.** | Nothing is lost to a cancelled, rejected, skipped or failed run; a modifier, exclusion, compiler or tenant change reaches every tenant it affects; deletion needs no flag and no diff. |
| D7 | **The record is a digest of what was sent, per rule, platform and tenant, in the existing shard.** Every platform gets a shard (`deployment.state::2.0`). | Plans are computed offline, without credentials and without reading tenants: a pull request can show the production plan. The shard, its write-back, replay and recovery already exist for eight platforms (RFC 0010); this reuses them instead of a second store. |
| D8 | **Reading the tenant is drift's job, not apply's.** Apply trusts the record; drift (RFC 0024) compares the tenant with the repository; verification (RFC 0034) proves each write. `--adopt` and `--redeploy` are the explicit bridges. | The Terraform split of plan/apply versus refresh, with verification closing the gap at write time. Apply stays cheap: no read per rule per run. |
| D9 | **A default-branch job deploys the default branch's tip at the time it starts**, not the commit that triggered it. | An older run that starts late never rolls a tenant back. With reconciliation, the triggering commit carries no meaning a later tip does not. |
| D10 | **Configuration absence never deletes; only rule content does.** A disabled platform, a removed tenant, a rule file that fails to load: nothing is deleted. | The failure mode of a declarative system is "an empty desired state deletes everything". Deletion requires a rule (or its file) to say so, and a fully loaded workspace. |
| D11 | **Pull-request runs preview, never retire.** They create and update their changed rules on `pull_request` environments; removals are shown as `on merge`. | An abandoned pull request must not leave a deletion behind. |
| D12 | **`pull_request` environments are reconciled on the default branch too**, to the tip overlaid with fresh inflight shards. | Staging converges: retired rules leave it, merged previews become the committed version, open previews stay. The overlay is drift's existing inflight rule, so drift and deploy agree on what staging should hold. |
| D13 | **`opentide deploy` keeps its name; `--environment` is required and takes one environment.** | One job holds one environment's credentials and lock, as the drift job already does. The verb is in every pipeline, MCP tool and doc; renaming it buys nothing. |
| D14 | **`rule::1.2` carries the new fields; `rule::1.0` and `1.1` keep `status`, read through `[legacy_statuses]`.** | [versioning](../specs/versioning.md) requires revisions to coexist; open pull requests written before the migration still validate and deploy. The bridge maps a status to the three fields, nothing else, and is deprecated. |
| D15 | **The bridge and the migration map by what is deployed, not by what promotion would have done.** A `PREVIEW` status becomes `release: <last pull_request environment>` even where promotion was on. | The first reconcile must not push to production a rule that is not there. Under-deploying is visible in the plan; over-deploying is an incident. |
| D16 | **The rule root `status` is removed in `rule::1.2`.** | No command reads it (the MCP tools say so); it was the source of the "which status counts" confusion. Editorial stages belong in `flags`. |

## Detailed design

### 1. Affected specs

| Spec | Change on acceptance |
|------|----------------------|
| [release](../specs/release.md) (new, draft 1.0 here) | Environments, the block's lifecycle fields, reach, desired state, deployment records, the plan, run modes, fail-closed deletion, the CLI, CI jobs. Becomes normative. |
| [deployment](../specs/deployment.md) → 2.0 | Statuses, bundled statuses, strategy semantics, promotion, `[promotion]`, retiring deleted rules and narrowed deploys move to or are replaced by [release](../specs/release.md). Kept: vendor-assigned ids (re-keyed on actions), failed runs, Falco and Splunk definitions (a "full run" becomes "a default-branch reconcile that is not narrowed"), verification, `[proxy]`, `[debug]`, `[deployment]`. |
| [deployment-state](../specs/deployment-state.md) → 2.0, `deployment.state::2.0` | Every platform has a shard; a binding becomes a record object (§7). "The run cannot persist state" becomes "not on the default branch". CI requirement 1 relaxes (a dropped pending run loses nothing); requirement 4 loses rule files; requirement 8 (`--prune`) goes. `migrate-state` reads 1.0 and writes 2.0. |
| [workspace](../specs/workspace.md) | CI jobs per environment (§10); "Tenants that accept both strategies" is removed; "Production deployment state" applies to every default-branch deploy job. Inflight shards: their second consumer is every `pull_request` environment. |
| [drift](../specs/drift.md) | `--strategy` → `--environment`; expectations are the plan of each environment; inflight applies on `pull_request` environments; `lingering` is "a record, or a derived id, for a rule not desired"; a fix toward the tenant is a narrowed `deploy --redeploy`. |
| [configuration](../specs/configuration.md) | `deployment.toml`'s purpose; drift option `--drift-strategy` → `--drift-environment`; the reconcile schedule option. |
| [modifiers](../specs/modifiers.md) | `conditions.status` → `conditions.release` and new `conditions.environments`; protected fields `status` → `release`, `active`. |
| [sharing](../specs/sharing.md) | `rule_statuses` → `rule_environments` (default: the last environment); a disabled block is not shared. |
| [backtest](../specs/backtest.md) | "Where its release would deploy it" = the last environment's tenants; `--as-deployed` = the environments its `release` reaches; `conditions.status` → `conditions.release`. |
| [platforms/index](../specs/platforms/index.md) | Shared block: `status` → `release`, `active` (rule::1.2). Platform `schema_id`s stay `::1.0`: the shared fields follow the rule revision. |
| `objects/rule-1.2.md` (new, beside [rule-1.1](../specs/objects/rule-1.1.md)) | `rule::1.2`: root `status` removed; block `status` removed; `release`, `active` added. `rule::1.0` and `1.1` unchanged, read through the bridge. |
| [metaschema-keywords](../specs/metaschema-keywords.md) | `tide.config.statuses` → `tide.config.environments` (the enum of `release`). |
| [validation](../specs/validation.md) | The codes of §11. |
| [RFC 0025](0025-exclusions-on-every-platform.md) (draft) | Amended as in [§9.2](#92-exclusions-rfc-0025). |

### 2. Environments

```toml
# .opentide/configurations/deployment.toml (bundled)
[[environments]]
name = "staging"
description = "Shared test tenants. Every pull request previews its rules here."
on = "pull_request"

[[environments]]
name = "production"
description = "Live tenants."
on = "default_branch"
```

| Field | Type | Required | Meaning |
|-------|------|----------|---------|
| `name` | string, `^[a-z][a-z0-9_-]{0,31}$` | yes | Unique. Also the CI environment and lock name (`opentide-<name>`). |
| `description` | string | no | Free text. |
| `on` | `"pull_request"` \| `"default_branch"` | yes | Where the environment is deployed from ([§8](#8-run-modes)). |

- Order is the array's order, and it is the pipeline: a rule reaches environments in this order.
- Every `pull_request` environment MUST come before every `default_branch` environment, and at least one `default_branch` environment MUST exist (`environments_invalid`).
- The array replaces across configuration layers, like every array ([configuration](../specs/configuration.md#defaults--overrides)): a workspace that declares `[[environments]]` declares all of them.

A ring layout with a canary:

```toml
[[environments]]
name = "staging"
on = "pull_request"

[[environments]]
name = "canary"            # two customer tenants first
on = "default_branch"

[[environments]]
name = "production"
on = "default_branch"
```

### 3. Tenants

```toml
# .opentide/configurations/platforms/splunk.toml
[[tenants]]
name = "splunk-test"
environment = "staging"

[[tenants]]
name = "splunk-prod"
environment = "production"

[[tenants]]
name = "splunk-lab"
environment = "production"
manual = true               # only blocks that list it in `tenants`
```

- `environment` is required and MUST name a declared environment (`tenant_environment_missing`, `tenant_environment_unknown`).
- `strategies` is refused (`tenant_strategies_removed`, naming `environment` and `opentide migrate release`).
- `manual` keeps its meaning.

### 4. The platform block (`rule::1.2`)

```yaml
metadata:
  schema: rule::1.2
configurations:
  sentinel:
    enabled: true            # managed by opentide (unchanged; default false)
    release: production      # optional; default: the last environment
    active: true             # optional; false deploys the rule disabled
    tenants: [sentinel-a]    # optional; unchanged
    query: ...
  splunk:
    enabled: true
    release: staging         # Splunk translation still being tuned
    query: ...
```

| Field | Type | Default | Meaning |
|-------|------|---------|---------|
| `enabled` | boolean | `false` | Whether opentide manages this block. `false`: desired nowhere, so removed where a record says it was deployed. |
| `release` | environment name | the last environment | The last environment this block reaches. |
| `active` | boolean | `true` | `false`: deployed in the platform's disabled form (the old `DISABLEMENT`). |
| `tenants` | list[string] | all non-manual tenants | Unchanged. Each tenant MUST belong to an environment the block reaches (`release_unreachable_tenant`). |

`status` on a `rule::1.2` block is `status_removed`. The rule root `status` is removed (D16). [Modifiers](../specs/modifiers.md) MUST NOT edit `enabled`, `release`, `active`, `flags`, `tenants` or `schema`.

### 5. Reach and desired state

Environments are E₁…Eₙ in order. A block **reaches** Eᵢ when `enabled` is true and `i ≤ index(release)`. A tenant *t* of platform *p* in environment *e* is a **target** of a block for *p* when the block reaches *e* and either the block lists *t*, or it lists no tenant and *t* is not `manual`.

The **desired state** of an environment is, for every rule and every block, for every target tenant in that environment, the body the dry run compiles for that tenant (after its [modifiers](../specs/modifiers.md) and exclusions), active or disabled as `active` says. The rule objects are read from:

| Run | Objects |
|-----|---------|
| Default-branch run, `default_branch` environment | The tip, as checked out |
| Default-branch run, `pull_request` environment | The tip, overlaid with every inflight shard younger than `inflight_max_age`, by the overlay rule of [workspace](../specs/workspace.md#inflight-preview-shards) |
| Pull-request run | The pull request's head |
| Local run | The working tree |

### 6. The plan

For one environment, per (rule, platform, tenant) of that environment:

| Desired | Record | Action |
|---------|--------|--------|
| target | none | `create` (`upsert` where the platform has no create) |
| target | digest differs, or `null` | `update`, or `disable` when the body is the disabled form |
| target | digest equal | `unchanged` (no call) |
| not a target | present | `delete` |
| not a target | none | nothing |

`--redeploy` turns every `unchanged` into `update`. Narrowing with `--uuid` or `--file` limits the rows to those rules, deletes included. The **digest** is `sha256:` and the hex SHA-256 of the canonical JSON (sorted keys, no insignificant whitespace, UTF-8) of the list of request bodies the dry run would send for that rule and tenant, with send-time [placeholders](../specs/drift.md#placeholders) as written. The dry run and the deploy MUST compute it identically.

`max_changed_rules` counts the rows other than `unchanged` per tenant, as today; `--allow-bulk` lifts it. `--redeploy` without narrowing is exempt, as `--all` was.

### 7. Deployment records (`deployment.state::2.0`)

Every platform keeps a shard per rule. A binding becomes a record:

```json
{
  "object_uuid": "8f2a…",
  "platforms": {
    "sentinel": {
      "sentinel-prod": { "applied": "sha256:9c1e…", "commit": "4b7d0e2…" }
    },
    "sentinel_one": {
      "s1-prod": { "applied": "sha256:51aa…", "commit": "4b7d0e2…", "id": "1873450012" }
    }
  },
  "schema": "deployment.state::2.0"
}
```

- `applied`: the digest of what was last sent, or `null` (unknown: written by the migration's baseline; the next reconcile writes the rule).
- `commit`: the commit whose objects were sent.
- `id`: the vendor id, on state-backed platforms only, in the form [deployment-state](../specs/deployment-state.md#shard-format) gives today. A Sysdig record keeps its binding's keys beside `applied` and `commit`. An exclusion list ([§9.2](#92-exclusions-rfc-0025)) is a record key too.
- Written after a successful write; removed after a successful delete (or a delete the tenant answers 404); unchanged by a failed write. A write whose verification ([RFC 0034](0034-deploy-verification.md)) is `unverified` still records what was sent: a second identical write would not help, and drift reports the difference.
- Every other rule of [deployment-state](../specs/deployment-state.md) holds: canonical form, durable writes, no rediscovery of ids, the create guard, the CI write-back, replay per record, recovery refs, `external_id_recorded`.

### 8. Run modes

`opentide deploy --environment <e>`, one environment per run:

| Where the run is | `on = "pull_request"` | `on = "default_branch"` |
|------------------|-----------------------|-------------------------|
| Pull or merge request pipeline | **Preview**: the rules the request changed (from its merge base), at its head; `create` and `update` only, on every platform; removals listed as `on merge`; no deployment records written: the ids of what it creates or adopts go to the inflight id record ([RFC 0041](0041-pull-request-staging.md)) | **Plan** with `--dry-run`, offline, against the default branch tip's records. Without `--dry-run`: usage error `deploy_environment_ref` |
| Default branch (push, schedule, manual) | **Reconcile** (§5, §6), records written back | **Reconcile**, records written back |
| Any other ref in CI | `--dry-run` only; otherwise `deploy_environment_ref` | same |
| Outside CI | Reconcile of the working tree; the operator commits the records | same |

A default-branch job fetches the default branch and deploys its tip at the time it starts (D9). A pull-request run creates on every platform, state-backed ones included ([RFC 0041](0041-pull-request-staging.md)): a rule with no record is looked up on the tenant by its opentide marker and adopted when found, and the id it creates or adopts is kept in the inflight id record (`.opentide/inflight/deployment/<uuid>.json`), which the staging job publishes, its reruns read after the records, and the default-branch reconcile folds into the deployment records on merge. `deployment_state_unpersisted` remains only for a platform that does not adopt (a deployer plugin).

### 9. Interactions

#### 9.1 Drift (RFC 0024)

- `opentide drift --environment <e>` replaces `--strategy`; the drift job has one environment, fixed at generation (`setup ci --drift-environment`), as one strategy was.
- **Expectations** are each environment's desired state (§5), not `deploy --all --strategy PREVIEW --strategy RELEASE`. A target is expected present (active or disabled); a rule with a record that is not a target is expected absent, and is `lingering` if held. Without a record, a non-target is not read, as a rule with no binding is not today.
- **Inflight** applies on `pull_request` environments, and only there. "Accepts only PREVIEW" and "takes no shard" go: a tenant is in one environment.
- **Apply versus drift.** Apply compares the repository with the record; drift compares the tenant with the repository. A console edit is invisible to apply (the record still matches) and visible to drift, whose fix toward the tenant is `deploy --environment <e> --uuid … --redeploy`.
- **`--adopt`** is drift's read used once by deploy: for each target with a `null` or missing record (no record only where the remote id is derived, never a vendor id), read the tenant; where the unchanged check accepts the desired body, record its digest and plan `unchanged`; otherwise plan the write.

#### 9.2 Exclusions (RFC 0025)

RFC 0025 is a draft; on acceptance of this RFC it is amended:

- `conditions.status` in `exclusions.toml` → `conditions.release`, and `conditions.environments` as in modifiers.
- Its per-tenant `exclusions` record (name, digest, expiry) is a key of the deployment record (§7), written in the same write.
- **Expiry needs no special re-arm.** An exclusion applies on date *d* when *d* ≤ `expires`; the compiled body, so the digest, changes on the day after expiry. A **scheduled reconcile** (the default-branch deploy jobs on a daily schedule, §10) therefore re-deploys exactly the rules whose exclusion expired. Step 1 of RFC 0025's hygiene job ("Re-arm") is that scheduled reconcile; its steps 2 (warn) and 3 (clean-up pull request) are unchanged.

#### 9.3 Deploy verification (RFC 0034)

Unchanged in substance. Every `create`, `update`, `disable` and `delete` row is verified; a delete is verified absent by the record's id, or the derived id. Verification never writes and never changes the record beyond §7.

#### 9.4 Deployment state (RFC 0010)

The shard is the record for every platform (§7). The production write-back becomes the write-back of every default-branch deploy job. Because a job deploys the tip and a reconcile loses nothing, CI requirement 1's reason (a cancelled pending run never deploys) no longer holds: a `concurrency` group that cancels pending runs is allowed. Requirement 4 commits no rule files (there is no promotion). Requirement 8 (`--prune`) is gone: deletion is planned.

#### 9.5 Modifiers, backtest, sharing, validate, MCP

| Surface | Today | Proposed |
|---------|-------|----------|
| Modifier `conditions` | `status` | `release` (the block's release) and `environments` (the tenant's environment) |
| `validate query --live` | tenants accepting the run's strategies; `--strategy`, `--wide` | the targets in every environment, or `--environment`; `--wide` ignores `release` (every enabled block, every tenant of the environment) |
| Backtest | "where its `RELEASE` deploy reaches"; `conditions.status` | the last environment's targets (where it is headed); `--as-deployed`: the environments its `release` reaches; `conditions.release` |
| Sharing | `rule_statuses = ["PRODUCTION"]` | `rule_environments`, default the last environment: shared when an enabled, active block reaches one of them |
| MCP `deploy_rule` | dry run with the strategies the status maps to | dry run with `--environment` (default: the last environment the block reaches) |
| MCP coverage "in production" | `release_statuses` | an enabled, active block reaching the last environment |
| MCP `deployment_status` | bindings of eight platforms | records of every platform: digest, commit, per tenant |
| Editor schema | `tide.config.statuses` | `tide.config.environments` |

### 10. CI

`opentide setup ci` generates one deploy job per environment, named `deploy_<environment>`, in the CI environment of the same name, holding the lock `opentide-<environment>` (GitHub `concurrency` group, GitLab `resource_group`, Azure environment with its Exclusive Lock). Every job that writes or reads an environment's tenants (preview, reconcile, drift) holds that environment's lock, and only it.

| Pipeline | Jobs |
|----------|------|
| Pull or merge request | `validate`; `plan` (every `default_branch` environment, `--dry-run`, no credentials, the tip's records overlaid, summary posted); `deploy_<e>` for each `pull_request` environment (preview); `inflight_shards` |
| Push to the default branch | `inflight_prune`; `deploy_<e>` for each `pull_request` environment (reconcile, after the prune, not a gate); `deploy_<e>` for each `default_branch` environment, in order, each needing the previous one to succeed; `share` |
| Schedule (daily, `--reconcile-schedule`, default on) | the same default-branch `deploy_<e>` jobs: catch-up and exclusion expiry |
| Schedule (nightly, `--drift`) | `drift`, one environment |

Each default-branch deploy job: fetch the default branch and check out its tip; `opentide deploy --environment <e> --dry-run`; `opentide deploy --environment <e>`; write back `.opentide/states/` whenever the deploy started (requirements 2, 3, 5, 6, 7 of deployment-state, unchanged). It commits no rule file.

### 11. Diagnostics

| Code | Level | When |
|------|-------|------|
| `environments_invalid` | error | No `default_branch` environment; a `pull_request` environment after a `default_branch` one; a duplicate or malformed name |
| `tenant_environment_missing` | error | A tenant without `environment` |
| `tenant_environment_unknown` | error | `environment` names no declared environment |
| `tenant_strategies_removed` | error | A tenant still sets `strategies`. Names `environment` and `opentide migrate release` |
| `deployment_statuses_removed` | error | `deployment.toml` still has `[[statuses]]` or `[promotion]`. Names `[[environments]]`, `[legacy_statuses]` and the migration |
| `release_unknown_environment` | error | `release` names no declared environment |
| `release_unreachable_tenant` | error | A block lists a tenant in an environment it does not reach |
| `status_removed` | error | `status` on a `rule::1.2` block or root |
| `status_unknown` | error | A `rule::1.0`/`1.1` block's `status` is not a key of `[legacy_statuses]` |
| `deploy_environment_ref` | usage (exit 2) | `--environment` of a `default_branch` environment without `--dry-run` in a pull-request pipeline, or any write on another ref in CI |
| `deploy_strategy_removed` | usage (exit 2) | `--strategy`, `--all`, `--prune`, `--keep-deprecated`, `--drop-deprecated`, `--wide`, `--skip-promotion`. Names the replacement |
| `deploy_deletes_withheld` | warning | Deletes planned but not sent because an object file failed to load, the desired state is empty while records exist, or the run is a pull-request preview |
| `record_orphaned` | warning | A record for a tenant or platform that is no longer configured or enabled. Kept, never deleted |

### 12. Migration

`opentide migrate release` (dry run unless `--apply`):

1. **`deployment.toml`.** Writes `[[environments]]`: one `pull_request` environment `staging` when any status mapped to `PREVIEW` or a tenant accepted `PREVIEW`, and `production`. Writes `[legacy_statuses]` from `[[statuses]]` with the table below. Removes `[[statuses]]` and `[promotion]`.
2. **Tenants.** `strategies = ["PREVIEW"]` → `environment = "staging"`; `["RELEASE"]` → `"production"`; both, or none (the old default) → `"production"`, with the warning `tenant_environment_assumed` naming each, since such a tenant no longer receives pull-request previews. `--tenant-environment <platform>/<tenant>=<env>` overrides one.
3. **Rules.** Each `rule::1.0`/`1.1` file is moved to `rule::1.2` (its `metadata.schema` set, `metadata.version` untouched): each block's `status` is replaced by the fields of its mapping, written only where they differ from the default; the root `status` is removed. Edits are surgical, as `migrate vocab-scope`'s are.
4. **Conditions.** `conditions.status` in platform files' `[[modifiers]]`, `backtest.toml` and `exclusions.toml` → `conditions.release`, statuses mapped to their `release`; a status that maps to `enabled = false` is dropped; one that maps to `active = false` is mapped to its release with the warning `condition_status_lossy`. `sharing.toml` `rule_statuses` → `rule_environments`.
5. **Baseline records.** For each block and tenant the old model deployed to (a status mapping to `PREVIEW`, `RELEASE`, `UNIVERSAL` or `DISABLEMENT`, on a tenant that accepted the strategy that deploys it), writes a record with `applied: null`, keeping any existing vendor id. Shards move to `deployment.state::2.0`.
6. **Pipelines.** Reports the pipeline files to regenerate (`opentide setup ci <provider> --yes`).

| Old strategy | Block fields (and the `[legacy_statuses]` entry) |
|--------------|--------------------------------------------------|
| `INERT` | `enabled: false` |
| `PREVIEW` | `release: <last pull_request environment>` |
| `RELEASE`, `UNIVERSAL` | (defaults) |
| `DISABLEMENT` | `active: false` |
| `DELETION` | `enabled: false` |

The mapping follows what is deployed (D15): `PREVIEW` rules are on staging tenants only, whatever `[promotion]` said. After `--apply`, the first default-branch reconcile rewrites every rule with a `null` record once (bulk: `--allow-bulk`), or `deploy --adopt` records the rules the tenants already hold and writes only the rest.

`[legacy_statuses]` keeps `rule::1.0`/`1.1` files from open branches valid and deployable after the migration. It is deprecated: opentide warns once per run that reads it, and a later major release removes it.

### 13. Every case, before and after

| Case | Today | Proposed |
|------|-------|----------|
| Draft rule | status mapping to `INERT` (`DESIGN`) | `enabled: false`, or no block |
| Preview on a pull request | `deploy --strategy PREVIEW`: changed rules whose status maps to `PREVIEW`/`UNIVERSAL`, on tenants accepting `PREVIEW` | `deploy_staging` previews every changed enabled block on its `staging` targets; production is shown as a plan |
| Release on merge | promotion rewrites the status to `PRODUCTION`, `deploy --strategy RELEASE` deploys the push's changed rules, the job commits the rewritten files | reconcile of each `default_branch` environment from the tip; nothing rewritten |
| Hold a rule in staging | status mapping to `PREVIEW` with promotion off | `release: staging` |
| Promotion | automatic on merge, or a status edit | a pull request that removes `release: staging` (or names a later environment); its plan lists the creates |
| Disable | status mapping to `DISABLEMENT`, on `RELEASE` tenants only | `active: false`, on every target |
| Delete | status mapping to `DELETION`, or delete the file and pass `--prune` | delete the file or the block, or `enabled: false` |
| Deleted rule file | `--prune` on `RELEASE` runs; six platforms read the diff's base, eight the shards; `--all` cannot find the first six | absent from desired state; the record says where it is |
| Manual-only tenant | `manual = true`, rule lists it | unchanged; the tenant's environment must be reached |
| Rule-pinned tenants | block `tenants`, filtered by strategies | block `tenants`, checked against reach (`release_unreachable_tenant`) |
| Full redeploy | `--strategy PREVIEW --strategy RELEASE --all` (deprecated rules left out unless `--keep-deprecated`) | `deploy --environment <e> --redeploy` |
| Deprecated rules on `--all` | left out by default | no such class: disabled rules stay disabled, deleted ones have no record |
| `validate query --live` tenants | tenants accepting the rule's strategy; `--strategy` | every target; `--environment` narrows |
| Rollback | revert, then hope the push's diff covers it; a deleted file needs `--prune` | `git revert`; the reconcile converges, including removing what the reverted change added |
| Roll a promotion back | edit the status back; the rule stays on production tenants (a status change never deletes) | lower `release`; the rule is deleted from the environments it no longer reaches |
| Hotfix | a pull request; merge | a pull request; merge. Break-glass: `deploy --environment production --uuid <u>` from a branch, then merge it; drift reports the divergence until then. Emergency stop: `active: false` |
| Per-tenant canary | a status mapping to `PREVIEW` plus a tenant accepting `PREVIEW`, or block `tenants` | a `canary` environment (`release: canary`), or block `tenants` |
| Multiple platforms | a status per block | a `release` and `active` per block |
| Cancelled, rejected, skipped or out-of-order run | the push's rules are lost until they change | the next run converges |
| Modifier, exclusion or tenant setting changed | nothing until a rule file changes | every affected rule's digest changes; the reconcile updates them |
| New tenant | receives nothing until `--all` | receives its environment's rules on the next reconcile (bulk guard) |
| opentide upgrade changes a compiled body | nothing until the rule changes | an update, visible in the plan; bulk guard |
| Console edit on a tenant | drift | drift; fix: `--uuid … --redeploy` |
| Exclusion expiry | RFC 0025's narrowed re-arm job | the daily scheduled reconcile |
| A rule file fails to load | the run fails; retirements withheld | the run fails for that rule; every delete withheld (D10) |
| Platform disabled, tenant removed | not deployed | not deployed; records kept (`record_orphaned`) |
| Tenant used by both jobs | race; shared GitLab lock; warning on GitHub and Azure | impossible: one environment per tenant |

## Implementation plan (opentide)

Release as opentide 2.0.0 (the command line, configuration and rule model break). One tracking issue, one pull request per phase, each behind no flag: phases 1 to 3 land on a `release-2.0` integration branch and merge together.

| Phase | Work | Main code |
|-------|------|-----------|
| 0 | Accept this RFC; open the tracking issue; land [release](../specs/release.md) as normative, deployment 2.0, deployment-state 2.0, the other deltas of §1, fixtures (environments, tenants, `rule::1.2` blocks, records 2.0, plan tables) | specifications |
| 1 | **Model and configuration.** `[[environments]]`, tenant `environment`, `[legacy_statuses]`; `rule::1.2` with `release`, `active`; validation codes; `tide.config.environments`; the reach function replacing `StatusStrategy`, with its Verus proof (`reaches`, target selection) in place of `deploys_spec` | `opentide-schema` `configuration/{types,models}.rs`, `objects/`, `generate/schema.rs`; `opentide-compile/src/strategy.rs` → `release.rs`; `plan.rs` `Tenant::accepts`/`takes` |
| 2 | **Records.** `deployment.state::2.0` reader and writer (reads 1.0), digest of the dry run's bodies, replay per record, `migrate-state` to 2.0 | `opentide-compile/src/state_plan.rs`, `dry_run.rs`; `opentide-cli` `deploy_state.rs`, `deploy_bindings.rs`, `deploy_replay.rs` |
| 3 | **Planner and runs.** Desired state per environment (inflight overlay for `pull_request`), the plan table, run modes, fail-closed deletes, `--redeploy`, `--adopt` (drift read-backs), bulk guard; remove promotion, diff selection on the default branch, `--prune`/`--all`/deprecated flags; `--json` (`environment`, `on_merge`, `unchanged` count; `skipped` and `retirable` removed); golden cases | `opentide-compile/src/plan.rs`, `preview.rs`; delete `promotion.rs`, `deploy_promote.rs`, `promotion_preview.rs`; rework `deploy.rs`, `deploy_retire.rs`, `deploy_send.rs`; `tests/golden/cases.toml` |
| 4 | **Migration.** `opentide migrate release` (§12), surgical YAML and TOML edits, baseline records, golden fixtures from today's bundled and customised configurations | `opentide-cli/src/commands/migrate.rs` (new subcommand), `opentide-schema/src/migration/` |
| 5 | **Other surfaces.** `validate query --live --environment`; `drift --environment`, expectations from the plan, inflight on `pull_request` environments; modifiers and backtest `conditions.release`/`environments`; sharing `rule_environments`; MCP tools; LSP schema | `validate_live*`, `drift*`, `backtest/`, `share/`, `mcp/`, `opentide-lsp` |
| 6 | **CI generation.** Jobs per environment, locks per environment, tip checkout, plan job, daily reconcile schedule, write-back of state only; remove the both-strategies logic and the rule-file validation step; `doctor` checks | `opentide-cli/src/commands/setup/`, `opentide-compile/src/ci/mod.rs`, `doctor*.rs` |
| 7 | **Docs and companions.** Replace `statuses-and-strategies.md` with `environments-and-releases.md`; rewrite `ci-cd.md`, `deploy.md`, `configuration.md`, `drift.md`, `validate.md`; an upgrade guide; changelog fragments; opentidehq/skills companion PR (deploy commands, statuses in skills) | `docs/`, `changelog.d/` |

Tests per phase follow the definition of done: unit tests on reach, the plan table (every row), the digest's stability, fail-closed deletes; CLI end-to-end on a fixture workspace through preview, reconcile, revert, `--redeploy`, `--adopt` against the recorded cassettes; migration goldens from the old bundled configuration and from one with custom statuses, promotion off and tenants accepting both.

## Drawbacks

- **Breaking for every workspace.** One migration pull request, a pipeline regeneration, and a first reconcile that rewrites every rule (or an `--adopt` that reads every rule).
- **Staging holds the whole catalogue.** A `pull_request` environment is reconciled to the tip, so its tenants run every enabled rule, not only previews. That is what a staging environment is for, but it costs alerts and licence on those tenants.
- **Records become load-bearing.** A lost shard no longer only loses a vendor id: its rule is not deleted when retired (it becomes an orphan, never a wrong deletion) and is rewritten once. Shards are committed, replayed and recovered as today.
- **Apply does not see console edits.** By design (D8); drift does.
- **Approvals approve "the tip".** A production approval deploys the default branch as it is when the job starts.

## Alternatives

- **Keep statuses, drop strategies** (a status names the tenants it reaches). Keeps free-form names that must be mapped somewhere; does not fix change-based selection or promotion.
- **Keep change-based selection, add a periodic `--all`.** Halves the problem: deletions still need the diff, and between full runs the tenants are wrong.
- **Read every tenant on every deploy instead of records.** Correct without state, but one read per rule per tenant per run, impossible within Exabeam's or Datadog's budgets, and plans would need credentials, so pull requests could not show them.
- **A separate state store (a lock file per environment).** A second store beside the shards, with its own write-back and conflicts. The shard already carries per-rule, per-tenant data and its whole CI machinery.
- **A tenant in several environments.** Brings back the two-writer race this RFC removes.
- **Promotion kept as an opt-in.** Two release mechanisms to test and explain; a reviewed `release` change does the same thing visibly.

## Unresolved questions

1. **Staging scope.** Position taken: full catalogue (D12). If reviewers need a preview-only environment, a later RFC can add an environment option; it is not needed for correctness.
2. **Digest stability across opentide releases.** Position taken: a compiler change is a real change and shows in the plan. A release that changes many bodies says so in its notes, and `--adopt` can absorb it where the tenants already hold the new form.
3. **Pull-request creates on state-backed platforms.** Closed: pull-request environments create on every platform ([RFC 0041](0041-pull-request-staging.md), [deployment-state](../specs/deployment-state.md#adoption) 1.21; opentidehq/opentide#4228). A create is preceded by a lookup by the rule's opentide marker (one match adopted, several `<platform>_rule_duplicated`, a failed lookup never creates), and the ids a pull-request run gets live in the inflight id record, `.opentide/inflight/deployment/<uuid>.json` (`inflight.deployment::1.0`), beside the inflight shards. Under this RFC the record holds the same `id` a deployment record would; the default-branch reconcile of a `pull_request` environment folds it into the deployment records (§7) when the rule's version reaches the default branch.
4. **Closed pull requests' shards** keep their version on staging until `inflight_max_age`. Position taken: acceptable; pruning closed requests' shards is an inflight concern, not this RFC's. A rule a closed, unmerged pull request created on staging is deleted by `opentide deploy retire-staging` from the inflight id record ([RFC 0041](0041-pull-request-staging.md)).

## References

- Today's model: opentide `docs/usage/concepts/statuses-and-strategies.md`, `docs/usage/workflows/ci-cd.md`, `docs/cli/deploy.md`; `crates/opentide-compile/src/strategy.rs`, `promotion.rs`, `plan.rs`; `crates/opentide-cli/src/commands/deploy_promote.rs`, `deploy_retire.rs`
- [deployment](../specs/deployment.md) 1.14, [deployment-state](../specs/deployment-state.md) 1.20, [workspace](../specs/workspace.md) 1.17, [drift](../specs/drift.md) 1.15
- [opentide#3680](https://github.com/opentidehq/opentide/issues/3680): tenants written by two deploy jobs
- Prior art: Terraform plan/apply and state; Argo CD and Flux sync to a branch's head; Kubernetes declarative apply with pruning; progressive delivery rings
