---
spec: configuration
version: "1.11"
schema_id: null
status: normative
supersedes: null
---

# Configuration and overrides

## Summary

opentide merges bundled package configuration with optional client overrides from `.opentide/configurations/`. Deep merge applies at the TOML key level; later layers override earlier ones for scalar and replaced subtrees.

## Requirements

- Bundled configuration MUST include `paths.toml` (or equivalent `global` alias).
- Client overrides MUST live only under `.opentide/configurations/` in the discovered workspace.
- Merge order MUST be: bundled package → bundled platforms → client workspace → parent instance (if applicable).
- Vocabulary files MUST NOT be overridden by clients; extensions use `schema.toml` only.
- Files under `.opentide/schemas/` MUST NOT be treated as configuration overrides.
- Platform configurations MUST be keyed by filename stem (`platforms/<id>.toml`). The `[platform]` table takes `enabled`, `name` and `description` only; any other key, `identifier`, `subschema` and `flags` included, is an unknown key ([platforms](platforms/index.md#the-platform-table)).

## Definition

### Merge layers

| Layer | Source | Notes |
|-------|--------|-------|
| 1. Bundled | `opentide.data.configurations/` | `paths.toml`, `deployment.toml`, `schema.toml`, etc. |
| 2. Bundled platforms | `configurations/platforms/*.toml` | Merged into `platforms` / `systems` |
| 3. Client workspace | `.opentide/configurations/` | Deep-merged on top |
| 4. Parent instance | `../.opentide/configurations/` | When workspace is nested |

An additional implementation-only layer applies during opentide's own test suite (selected by `OPENTIDE_TIDE_WORKSPACE`); it is not part of a normal client workspace and authors can ignore it.

If bundled config lacks `global`, `paths` is aliased to `global`. If `platforms` is absent, `systems` is used as fallback.

### Overridable configuration files

| File | May override? | Purpose |
|------|---------------|---------|
| `paths.toml` | Yes | Workspace directory paths |
| `deployment.toml` | Yes | Rule lifecycle statuses and promotion |
| `schema.toml` | Yes | Template defaults, vocabulary extensions |
| `visibility.toml` | Yes | Assets, log sources (each named by its dataset, with optional columns) and external detectors ([visibility.md](visibility.md)) |
| `documentation.toml` | Yes | Documentation generation settings |
| `platforms/*.toml` | Yes | Per-platform connection and behavior, tenants, and [`[[modifiers]]`](modifiers.md); `sysdig.toml` also holds Falco `[[macros]]` and `[[lists]]` ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md)), and `splunk.toml` the organisation's Splunk search `[[macros]]` ([splunk-macros-1.0](platforms/splunk-macros-1.0.md)) and its alert actions, `[actions.<name>]` ([Splunk](#splunk)) |
| `drift.toml` | Yes | The drift policy: the direction per object kind, platform, tenant or field ([drift](drift.md#the-drift-policy), `drift.policy::1.0`) |
| `backtest.toml` | Yes | Alert budgets: `[backtest]`, `[budget]`, `[[overrides]]` and `[[exceptions]]` ([backtest](backtest.md#the-budget-file), `backtest.policy::1.0`) |
| `lint.toml` | Yes | Lint levels: `[codes]`, `[<check>]` and `[[overrides]]` ([linting](linting.md#the-file), `lint.policy::1.0`) |
| `exclusions.toml` | Yes | Workspace exclusions: `[settings]` and `[[exclusions]]` ([exclusions](exclusions.md#the-file), `exclusions.policy::1.0`) |
| `sharing.toml` | Yes | Every sharing integration block (`[[misp]]`), in one file |
| `sharing/*` | **No** | Not a configuration location. Sharing blocks live in `sharing.toml`. |
| Vocabulary `.vocab.toml` | **No** | Canonical in `specifications/vocabularies/` |
| `.opentide/schemas/*` | **No** | Generated artifacts |

### Drift options

`opentide setup ci --drift` adds the nightly [drift job](workspace.md#drift-job) to the generated pipeline. These options set it:

| Option | `setup ci` flag | Manual run input | Default | Effect |
|--------|-----------------|------------------|---------|--------|
| Tenants | `--drift-strategy` | none | `RELEASE` | `RELEASE`: production only. `PREVIEW`: staging, with inflight. `all` is a usage error: one job holds one environment's credentials and one deploy lock (below), so it cannot read both strategies' tenants safely; a recorded `all` is the same usage error on a regenerate, and the message names `RELEASE` and `PREVIEW`. Check the other strategy by hand, e.g. `opentide drift --strategy PREVIEW`. |
| Platforms | `--drift-platform`, repeatable | `platform` | every enabled platform | Limits the reads and the credentials mapped. |
| Tenant | none | `tenant` | every tenant in scope | One tenant, for a check after an incident. |
| Schedule | `--drift-schedule` | none | `17 3 * * *` UTC | The cron written to the file. GitLab keeps it in the pipeline schedule. |
| Issue | `--drift-issue` / `--no-drift-issue` | none | on | Off: the run only fails and keeps its reports. |
| Fix pull request | `--drift-fix-pr` / `--no-drift-fix-pr` | none | off | On: the findings whose policy says `repository` are written back on a branch and a pull request is opened. |

The generated file's header `regenerate with` line records the flags, and a regenerate keeps them; the `--no-` form turns a recorded option off. The strategy is fixed when the file is generated, because the job's environment and lock follow it: a manual run or a schedule variable cannot change it, and a leftover `strategy` input or `OPENTIDE_DRIFT_STRATEGY` variable is not read. Per provider:

| Provider | File | Trigger |
|----------|------|---------|
| GitHub | `.github/workflows/opentide-drift.yml` | `schedule` and `workflow_dispatch` with the inputs above. `permissions: contents: read, issues: write` (and `contents: write`, `pull-requests: write` with `--drift-fix-pr`); `environment: production`, or `staging` in `PREVIEW` scope |
| Azure | `opentide-drift.yml` | `trigger: none`, `pr: none`, `schedules` on the default branch with `always: true`; runtime parameters for a manual run; a deployment job on the `production` environment, or `staging` in `PREVIEW` scope, whose Exclusive Lock check the matching deploy job also holds. No issue: the run fails and publishes the reports |
| GitLab | a `drift` job in `.gitlab-ci.yml`, with `environment: production` and `resource_group: opentide-production`, or `environment: staging/drift` and `opentide-staging` in `PREVIEW` scope, each with `action: access`, and `resource_group: opentide-deploy` instead where the deploy jobs share one lock ([workspace](workspace.md#tenants-that-accept-both-strategies)) | a pipeline schedule on the default branch with `OPENTIDE_DRIFT=true`, or a pipeline run by hand on the default branch with that variable; `OPENTIDE_DRIFT_PLATFORM`, `OPENTIDE_DRIFT_TENANT` as schedule variables. Issues through the issues API with `OPENTIDE_DRIFT_TOKEN`; without it the job only fails |

The drift policy, `drift.toml`, is read from `.opentide/configurations/drift.toml` and is merged like any file there. Its keys, and the code `drift_policy_invalid`, are in [drift](drift.md#the-drift-policy).

### Backtest

The budget file, `backtest.toml`, is read from `.opentide/configurations/backtest.toml`. Its tables merge key by key like any file here; its `[[overrides]]` and `[[exceptions]]` merge entry by entry on `name`: unlike `sharing.toml`'s entries, which merge key by key, an entry whose name an earlier layer has replaces that entry whole, in place, keeping its position, and a new name is appended after the earlier layers' entries. In CI it is read from the trusted configuration. Its keys and codes are in [backtest](backtest.md#the-budget-file).

A tenant in a platform file may carry `[tenants.backtest]`: `native_jobs` (Datadog) and a credential for backtests that replaces the tenant's `setup` credentials for them alone ([backtest](backtest.md#safety-and-cost)).

### Splunk

`platforms/splunk.toml` holds two things a [`platform::splunk::2.0`](platforms/splunk-2.0.md) block needs:

- **`[actions.<name>]`** declares an alert action Splunk does not ship, or a new parameter of one it does: `label`, `custom`, `tenants`, and `[actions.<name>.params]` with one entry per parameter ([splunk-2.0](platforms/splunk-2.0.md#workspace-actions)). The tables merge key by key, layer over layer. A fault is `splunk_action_config` or `splunk_action_redefined`.
- **`[tenants.setup]` `version`**, optional text (`"10.6"`): the tenant's Splunk version, for checks that contact no tenant.

One tenant serves blocks of both revisions. The setup keys that rewrite a 1.0 block (`allow_skew`, `schedule_offset`, `frequency_scheduling`, `actions_enabled`, `default_actions`) are not read for a 2.0 block ([splunk-2.0](platforms/splunk-2.0.md#tenant-setup)).

### Lint settings

The lint settings, `lint.toml`, are read from `.opentide/configurations/lint.toml`. Its tables merge key by key; its `[[overrides]]` merge entry by entry on `name`, a later layer's entry replacing an earlier one whole, in place. Its keys and codes are in [linting](linting.md#the-file).

### Exclusions options

The exclusions file, `exclusions.toml`, is read from `.opentide/configurations/exclusions.toml`. Its `[settings]` merge key by key; its `[[exclusions]]` merge entry by entry on `name`, a later layer's entry replacing an earlier one whole, in place, as `backtest.toml`'s `[[overrides]]` do. An inherited entry cannot be removed, only replaced (`enabled = false` turns it off). Its keys and codes are in [exclusions](exclusions.md#the-file).

`opentide setup ci --exclusions` adds the nightly [exclusions hygiene job](workspace.md#exclusions-hygiene-job). These options set it, and are recorded in the generated file's header like the drift options:

| Option | Default | Effect |
|--------|---------|--------|
| `--exclusions` / `--no-exclusions` | off | Adds or removes the job. |
| `--exclusions-schedule` | `30 0 * * *` UTC | The cron written to the file. GitLab keeps it in the pipeline schedule. |
| `--exclusions-rearm` / `--no-exclusions-rearm` | on | Off: the job reports only and deploys nothing. |
| `--exclusions-pr` / `--no-exclusions-pr` | on | Off: no clean-up pull request. |
| `--exclusions-issue` / `--no-exclusions-issue` | on | Off: the job only fails and keeps its report. |
| `--exclusions-unused <window>` | off | Each run also lists [the exclusions that removed nothing](exclusions.md#the-hygiene-job) over the window. Azure Pipelines has no issue: there they are a warning, and do not fail the run. |

An `--exclusions-*` option without `--exclusions`, a schedule that is not a five-field cron, or `--exclusions-unused` with `--no-exclusions-rearm`, which leaves the job no tenant credential, is a usage error.

### Configuration discovery

- Top-level `.toml` files in a configuration directory map to keys by filename (without `.toml`).
- Subdirectories (e.g. `platforms/`) map to nested dicts; each file becomes an entry keyed by platform identifier.
- Sharing is the exception: one `sharing.toml` holds every destination as a top-level integration array (`[[misp]]`). Implementations MUST NOT treat `.opentide/configurations/sharing/` as a configuration directory.

### Path resolution

Path values in merged configuration MUST resolve to absolute paths, including legacy aliases (the `tide` and `core` path groups map onto their modern equivalents).

## Relationships

- [workspace.md](workspace.md) — default paths from `paths.toml`
- [deployment.md](deployment.md) — `deployment.toml` semantics
- [specs/vocabularies/format.md](vocabularies/format.md) — vocabulary extension via `schema.toml`
- [platforms/index.md](platforms/index.md) — platform TOML under `platforms/`
- [modifiers.md](modifiers.md) — `[[modifiers]]` in a platform file
- [platforms/splunk-macros-1.0.md](platforms/splunk-macros-1.0.md) — `[[macros]]` in `splunk.toml`; like every array here, a layer that sets `[[macros]]` replaces the earlier layers' entries
- [platforms/splunk-2.0.md](platforms/splunk-2.0.md): `[actions.<name>]` and `setup.version` in `splunk.toml`
- [sharing.md](sharing.md) — single-file `sharing.toml`, integration arrays merged by `name`
- [visibility.md](visibility.md) — `visibility.toml`, `visibility::1.0`
- [drift.md](drift.md) — `drift.toml`, `drift.policy::1.0`, and the drift job's options
- [backtest.md](backtest.md) — `backtest.toml`, `backtest.policy::1.0`, and `[tenants.backtest]`
- [linting.md](linting.md): `lint.toml`, `lint.policy::1.0`
- [exclusions.md](exclusions.md): `exclusions.toml`, `exclusions.policy::1.0`, and the hygiene job's options

## Defaults & overrides

Package defaults ship in the PyPI wheel (`get_data_root()`). Clients deep-merge overrides from `.opentide/configurations/`. Scalar values replace; nested tables merge recursively; arrays replace. The exceptions are `sharing.toml`, whose top-level arrays of tables merge entry by entry on `name` ([sharing.md](sharing.md)), and `backtest.toml`'s `[[overrides]]` and `[[exceptions]]`, which merge on `name` too, each entry replaced whole ([Backtest](#backtest)), as `exclusions.toml`'s `[[exclusions]]` are ([Exclusions options](#exclusions-options)).

## Examples

Platform override pattern: `.opentide/configurations/platforms/sentinel.toml` with `[platform] enabled = true`.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.11 | 2026-12-25 | `lint.toml` joins the overridable files, its `[[overrides]]` merged whole on `name` ([linting](linting.md) 1.5, [RFC 0048](../rfcs/0048-linting.md)). |
| 1.10 | 2026-12-25 | `--exclusions-unused` joins the [exclusions options](#exclusions-options) ([exclusions](exclusions.md) 1.5). |
| 1.8 | 2026-12-23 | [Splunk](#splunk): `[actions.<name>]` tables and the tenant's `setup.version` in `platforms/splunk.toml`, read for `platform::splunk::2.0` blocks ([RFC 0030](../rfcs/0030-splunk-2.0-saved-searches.md)). |
| 1.9 | 2026-12-23 | `exclusions.toml` joins the overridable files, its `[[exclusions]]` merged whole on `name`; the [exclusions options](#exclusions-options) of `opentide setup ci --exclusions` ([exclusions](exclusions.md) 1.0, [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.7 | 2026-12-18 | Platform files are keyed by filename stem alone, and the keys of `[platform]` are named once, in [platforms](platforms/index.md#the-platform-table): `enabled`, `name`, `description`. `platform.identifier` and `tide.identifier` are not keys ([specifications#78](https://github.com/opentidehq/specifications/issues/78)). A correction to the examples, no new contract. |
| 1.6 | 2026-12-17 | `platforms/splunk.toml` holds the organisation's Splunk search macros as `[[macros]]` ([splunk-macros-1.0](platforms/splunk-macros-1.0.md); [RFC 0033](../rfcs/0033-splunk-search-macros.md)); the array replaces, layer over layer, like any array. |
| 1.5 | 2026-12-17 | Drift options: GitLab's `drift` job takes `resource_group: opentide-deploy` where a tenant accepts both strategies ([workspace](workspace.md#tenants-that-accept-both-strategies) 1.15, [opentide#3680](https://github.com/opentidehq/opentide/issues/3680)). |
| 1.4 | 2026-12-13 | Drift options: the strategy is fixed at generation, and `all` is a usage error (a recorded one too), because a job holds one environment and one lock; GitHub's job takes `staging` in `PREVIEW` scope, GitLab's `staging/drift` with `action: access`, Azure's the matching environment; `--no-drift-fix-pr` pairs with `--drift-fix-pr`. |
| 1.3 | 2026-12-13 | `backtest.toml` joins the overridable files; its `[[overrides]]` and `[[exceptions]]` merge by `name`; `[tenants.backtest]` in platform files ([backtest](backtest.md), [RFC 0023](../rfcs/0023-backtesting-and-alert-budgets.md)). |
| 1.2 | 2026-12-13 | `drift.toml` joins the overridable files; the pipeline's [drift options](#drift-options) of `opentide setup ci --drift` ([drift](drift.md), [RFC 0024](../rfcs/0024-drift-detection.md)). |
| 1.1 | 2026-12-10 | A platform file's `[[modifiers]]` follow [modifiers](modifiers.md) ([RFC 0026](../rfcs/0026-typed-tenant-modifiers.md)). |
| 1.0 | 2026-09-28 | `sharing.toml` is overridable; its integration arrays (`[[misp]]`) merge by `name`. `sharing/` is not a configuration location. |
| 1.0 | 2026-06-25 | Initial spec from opentide `core/files.py` |
