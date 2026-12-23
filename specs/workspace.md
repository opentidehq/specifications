---
spec: workspace
version: "1.21"
schema_id: null
status: normative
supersedes: null
---

# Workspace layout

## Summary

Defines the standard detection-repository directory layout scaffolded by `opentide setup` and used for object storage, generated artifacts, documentation mirrors, and client configuration overrides.

## Requirements

- A healthy opentide workspace MUST contain `objects/` with subdirectories for each core object family.
- Generated artifacts MUST live under `.opentide/` — not committed as hand-edited sources.
- `.opentide/states/deployment/` is generated deployment state and MUST be committed. `.opentide/states/sharing.jsonl` is a regenerable cache and SHOULD be gitignored. Implementations MUST NOT gitignore the whole `.opentide/states/` directory ([deployment-state.md](deployment-state.md#git-policy)).
- Client configuration overrides MUST live only under `.opentide/configurations/`.
- Object YAML files MUST reside in the paths defined by merged `paths.toml` configuration.
- An object instance MUST be a YAML file placed directly in its family directory (`objects/rules/rule.yaml`, not `objects/rules/team/rule.yaml`). A file in a subdirectory of a family directory is not an object instance: implementations MUST NOT deploy or share it, and SHOULD warn that it is outside the catalogue. Nested folders under a family directory are otherwise outside this specification.
- Object YAML **filenames** SHOULD use dash-case slugs (lowercase, hyphens) ideally aligned with the object `name` field via the same `slugify()` rules the opentide engine uses for documentation paths. The `name` field itself MAY be richer (title case, punctuation, spaces). On slug collision, append a short UUID suffix. This is a soft convention for catalogue hygiene, not a schema validation requirement.
- `opentide generate schemas` MUST emit schema artifacts to `.opentide/schemas/`.
- `opentide generate templates` MUST emit templates to `.opentide/templates/`.

## Definition

### Core object families

| Family | Config key | Default path |
|--------|------------|--------------|
| Threat | `paths.objects.threat` | `objects/threats/` |
| Objective | `paths.objects.objective` | `objects/objectives/` |
| Rule | `paths.objects.rule` | `objects/rules/` |

Registered objects list: `threat`, `objective`, `rule`.

Threat, objective, and rule are the core families, which a healthy workspace has a directory for. An organisation's Falco macros and lists for Sysdig are not objects: they are platform configuration, the `[[macros]]` and `[[lists]]` of `.opentide/configurations/platforms/sysdig.toml` ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md)). Nor are an organisation's Splunk search macros: they are the `[[macros]]` of `.opentide/configurations/platforms/splunk.toml` ([splunk-macros-1.0](platforms/splunk-macros-1.0.md)).

#### Drift job

The `drift` job that `opentide setup ci --drift` generates ([drift](drift.md), options in [configuration](configuration.md#drift-options)) reads the tenants and writes nothing to them. It MUST:

1. run on a schedule and by hand, on the default branch only, and MUST NOT run on a push, a pull request or a merge request;
2. use the credentials of one environment and wait for any deploy in progress there, so it does not read a tenant halfway through a write: production in `RELEASE` scope, staging in `PREVIEW` scope. The scope is fixed when the file is generated, and `setup ci` refuses `all` ([configuration](configuration.md#drift-options)).
   - GitLab: `resource_group: opentide-production` or `opentide-staging`, the lock of the matching deploy job ([CI jobs](#ci-jobs)), or `opentide-deploy` where the deploy jobs share one lock ([Tenants that accept both strategies](#tenants-that-accept-both-strategies)), with environment `production` or `staging/drift` and `action: access`, so that environment-scoped variables reach the job and no deployment is recorded.
   - Azure Pipelines: a deployment job on the `production` or `staging` environment, whose Exclusive Lock check the matching deploy job also holds.
   - GitHub Actions, where the production deploy job MUST NOT be in a `concurrency` group ([deployment-state](deployment-state.md#continuous-integration) requirement 1): in either scope the job waits until no `deploy_production` job on the default branch and no `deploy_staging` job on any branch is queued or in progress, asking the Actions jobs API, and fails (leaving the issue alone) if that takes longer than its timeout. The wait narrows the window but does not close it: a deploy that starts after it can overlap the read.
   - A tenant that accepts both strategies is written by both deploy jobs ([Tenants that accept both strategies](#tenants-that-accept-both-strategies)). On GitLab the drift job holds the shared lock, so it cannot read such a tenant while a deploy writes it. On GitHub Actions and Azure Pipelines the deploy jobs hold no common lock, so the job can read such a tenant while the other strategy's deploy writes it ([opentide#3680](https://github.com/opentidehq/opentide/issues/3680)); a finding caused that way is transient: a later run clears it, and any write-back of it is a pull request a person reviews (step 6);
3. check out the default branch's tip, which holds the production write-back and the inflight shards;
4. in `PREVIEW` scope, run `opentide generate inflight prune` in its own workspace first, without committing. Steps 5 and 6 run in that pruned workspace, but the fix pull request's commits (step 6) MUST NOT add, change or delete any file under `.opentide/inflight/`;
5. run `opentide --json drift --strategy <scope> --format markdown --output opentide-reports/drift.md`, with one `--platform` per `--drift-platform`, write the Markdown to the job summary and keep both reports as an artifact. Exit 1 with the Markdown report written opens or updates one issue labelled `opentide-drift`, with a comment per run while drift persists. Exit 0 with status `passed` closes that issue only when `summary.unsupported` is 0; with objects not compared, it comments and leaves it open. Exit 0 with status `skipped` leaves the issue alone: a run that compared nothing never says the tenants are in sync. Exit 2, or exit 1 without a report, fails the job and leaves the issue alone;
6. never fix toward a tenant. With `--drift-fix-pr` (off by default) it MAY run `opentide drift fix --yes --only repository`, which writes back only the findings whose drift policy says `repository` and lists the rest as `excluded`, leaving them in the issue (an exit 1 `drift_unresolved` keeps the pull request and does not fail the job), push the write-back to a branch `opentide/drift-fix-<date>` and open or update one pull request labelled `opentide-drift-fix`. It MUST NOT commit to the default branch.

When a GitLab pipeline has the `drift` job, every other job MUST start with a rule that excludes scheduled pipelines and any pipeline with `OPENTIDE_DRIFT == "true"`, so that neither a drift schedule nor a drift pipeline run by hand on the default branch runs the production deploy. That rule SHOULD be emitted whether or not drift is on.

#### Exclusions hygiene job

The `opentide-exclusions` job that `opentide setup ci --exclusions` generates ([exclusions](exclusions.md#the-hygiene-job), options in [configuration](configuration.md#exclusions-options)) redeploys the rules whose applied exclusions are out of date, chiefly the expired ones. It is a production deploy job on a schedule. It MUST:

1. run on a schedule and by hand, on the default branch only, never on a push, a pull request or a merge request;
2. use the production environment's credentials and approvals, and queue as the production deploy job does ([deployment-state](deployment-state.md#continuous-integration) requirement 1): on GitLab the same `resource_group`, on Azure Pipelines the same Exclusive Lock, and on GitHub Actions, where the production job is in no `concurrency` group, the drift job's wait until no deploy job is queued or in progress. An environment with a required reviewer makes a person approve each run: `setup ci` says so, since an unapproved run re-arms nothing;
3. check out the default branch's tip, overlay the state from it, and fold, as the production job does (requirement 2 there);
4. run `opentide --json exclusions hygiene --rearm --format markdown --output opentide-reports/exclusions.md`, without `--rearm` under `--no-exclusions-rearm`. The command MUST NOT create, delete, retire or promote a rule. After an exit 0 or 1, the job writes the Markdown to the job summary and keeps the reports; an exit 1 also fails the job at its end;
5. write the state back as the production job does (requirements 3, 5 and 6 there), and nothing else, to the default branch;
6. open, update or close one issue labelled `opentide-exclusions`, unless `--no-exclusions-issue`. Azure Pipelines has no issue: the run fails and keeps its report;
7. run `opentide exclusions hygiene --remove-expired` in a clean checkout of the tip, unless `--no-exclusions-pr`, and open or update one pull request, labelled `opentide-exclusions`, from the branch `opentide/exclusions-expired`. It is closed when nothing is expired.

On GitHub the job has `contents: write`, `issues: write` and `pull-requests: write`, each only with the step that needs it. On GitLab, every other job excludes a scheduled pipeline and one with `OPENTIDE_EXCLUSIONS == "true"`, as it does for the drift job.

### `.opentide/` layout

| Path | Purpose | Client may override config? |
|------|---------|----------------------------|
| `.opentide/configurations/` | TOML overrides (paths, deployment, schema, platforms) | Yes |
| `.opentide/configurations/platforms/` | Per-platform TOML; `sysdig.toml` also holds the organisation's Falco macros and lists per Sysdig tenant ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md)), and `splunk.toml` its Splunk search macros per Splunk tenant ([splunk-macros-1.0](platforms/splunk-macros-1.0.md)). A `sysdig-falco.toml` here is refused (`sysdig_falco_file_moved`) | Yes |
| `.opentide/configurations/drift.toml` | The drift policy: the direction in which each kind of finding is resolved ([drift](drift.md#the-drift-policy), contract `drift.policy::1.0`) | Yes |
| `.opentide/configurations/exclusions.toml` | Workspace exclusions ([exclusions](exclusions.md#the-file), contract `exclusions.policy::1.0`) | Yes |
| `.opentide/configurations/sharing.toml` | Every sharing integration block (`[[misp]]`) | Yes |
| `.opentide/states/sharing.jsonl` | Current sharing synchronization ledger. One JSON object per line. Regenerable cache; SHOULD be gitignored. | No |
| `.opentide/states/deployment/` | Deployment state: one `<uuid>.json` shard (`deployment.state::1.0`) per rule holding the vendor-assigned rule ids per platform and tenant (SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps). Authoritative; MUST be committed. | No |
| `.opentide/states/exclusions/` | One `<uuid>.json` (`exclusions.state::1.0`) per rule with an applied exclusion: name, source, expiry and digest per platform and tenant ([exclusions](exclusions.md#the-record)). Written by a deploy that persists state; MUST be committed. | No |
| `.opentide/states/sysdig-falco/` | One `<tenant>.json` (`sysdig.falco.state::1.0`) per Sysdig tenant, holding the Sysdig ids of its Falco macro and list entries ([deployment-state](deployment-state.md#sysdig-falco-definitions-state)). Authoritative; MUST be committed. | No |
| `.opentide/states/splunk-macros/` | One `<tenant>.json` (`splunk.macros.state::1.0`) per Splunk tenant, recording the search macros opentide deployed there ([deployment-state](deployment-state.md#splunk-search-macros-state)). Authoritative; MUST be committed. | No |
| `.opentide/catalogs/sysdig/<tenant>/` | Read-only snapshot of a Sysdig tenant's policies, rule names, macros, and lists, written by `opentide sync sysdig` and read by validation ([sysdig-1.1](platforms/sysdig-1.1.md#tenant-snapshot)). SHOULD be committed. | No |
| `.opentide/catalogs/splunk/<tenant>/` | Read-only snapshot of a Splunk tenant's search macros (`meta.json`, `macros.json`), written by `opentide sync splunk` and read by validation and deploy ([splunk-macros-1.0](platforms/splunk-macros-1.0.md#snapshot)). SHOULD be committed. | No |
| `.opentide/schemas/` | Generated JSON Schema | No |
| `.opentide/templates/` | Generated YAML templates | No |
| `.opentide/exports/` | Generated exports | No |
| `.opentide/inflight/` | What open pull and merge requests propose and have on staging: CI preview shards, and the [inflight id records](#inflight-id-records). MUST be committed, and MUST NOT move under `.opentide/states/` ([deployment-state](deployment-state.md#git-policy)). | No |

### Documentation mirror paths

| Key | Default path |
|-----|--------------|
| `paths.docs.root` | `docs/` |
| `paths.docs.rules` | `docs/rules/` |
| `paths.docs.objectives` | `docs/objectives/` |
| `paths.docs.threats` | `docs/threats/` |

### Generated schema artifacts

| Family | Artifact filename |
|--------|-------------------|
| threat | `threat.1.0.schema.json` |
| threat | `threat.1.1.schema.json` |
| objective | `objective.1.0.schema.json` |
| objective | `objective.1.1.schema.json` |
| rule | `rule.1.0.schema.json` |
| visibility | `visibility.1.0.schema.json` |
| router | `opentide.schema.json` |
| inflight shard | `inflight.shard.1.0.schema.json` |

Inflight shard schema source of truth: [schemas/inflight.shard.1.0.schema.json](../schemas/inflight.shard.1.0.schema.json). Deployment state shard schema source of truth: [schemas/deployment.state.1.0.schema.json](../schemas/deployment.state.1.0.schema.json). Generated copies MAY be emitted to `.opentide/schemas/` by `opentide generate schemas` when supported.

`visibility.1.0.schema.json` is **not** an object family — there are no `visibility` objects under `objects/`. It is the schema used to validate the client `visibility.toml` [configuration](configuration.md) ([visibility.md](visibility.md)), emitted here alongside the object schemas. `opentide.schema.json` is the IDE router that dispatches object YAML to the correct object schema by `metadata.schema`.

### Generated template artifacts

| Family | Template filename |
|--------|-------------------|
| threat | `threat.1.0.template.yaml` |
| threat | `threat.1.1.template.yaml` |
| objective | `objective.1.0.template.yaml` |
| objective | `objective.1.1.template.yaml` |
| rule | `rule.1.0.template.yaml` |

### Export artifacts

| Key | Filename |
|-----|----------|
| `artifacts.exports.revisions` | `revisions.export.json` |
| `artifacts.exports.objects` | `objects.export.json` |
| `artifacts.exports.attack_layer` | `attack-navigator.json` |

### Other paths

| Key | Default |
|-----|---------|
| `paths.opentide.root` | `.opentide/` |
| `paths.opentide.schemas` | `.opentide/schemas/` |
| `paths.opentide.templates` | `.opentide/templates/` |
| `paths.exports.root` | `.opentide/exports/` |
| `paths.objects.snippet_file` | `.vscode/model-templates.code-snippets` |

### Example workspace tree

```
detection-repo/
├── objects/
│   ├── threats/
│   ├── objectives/
│   └── rules/
├── docs/
│   ├── rules/
│   ├── threats/
│   └── objectives/
├── .opentide/
│   ├── configurations/
│   │   └── platforms/
│   ├── schemas/
│   ├── templates/
│   ├── exports/
│   ├── inflight/
│   └── states/
│       ├── deployment/
│       │   └── <uuid>.json
│       └── sharing.jsonl
├── .vscode/
├── .github/workflows/
├── README.md
└── .gitignore
```

### Inflight preview shards

CI writes one JSON file per changed object UUID under `.opentide/inflight/<uuid>.json` on pull requests and merge requests. Shards use schema `inflight.shard::1.0` and wrap the parsed object document plus PR/MR metadata:

| Field | Type | Description |
|-------|------|-------------|
| `schema` | string | Always `inflight.shard::1.0` |
| `written_at` | string (ISO-8601) | When the shard was written |
| `object` | object | Full parsed threat, objective, or rule document |
| `change` | object | PR/MR provenance (`platform`, `number`, `url`, `title`, `head_ref`, `base_ref`, `head_sha`, `source_path`, `recorded_at`) |

Consumers overlay shards onto the committed registry when the shard object `metadata.version` is greater than the committed version, or equal with a wrapped shard (preview wins on ties). After merge to the default branch, `opentide generate inflight prune` removes shards superseded by committed YAML.

A shard has a second consumer, [drift](drift.md#inflight): on a tenant that accepts only `PREVIEW`, the held version of a rule that matches a shard's object is `inflight`, not drift. Drift reads shards and never writes or removes one. A tenant that accepts only `RELEASE`, or both strategies, takes no shard. A shard older than `inflight_max_age` (default 14 days, by `written_at`) is reported as `stale_inflight` and is not applied.

#### CI metadata sources

| Platform | Detected when | Primary env vars |
|----------|---------------|------------------|
| GitHub Actions | `GITHUB_ACTIONS` set | `GITHUB_EVENT_PATH` (pull_request payload), `GITHUB_HEAD_REF`, `GITHUB_BASE_REF`, `GITHUB_SHA` |
| GitLab CI | `CI` set (and not GitHub/Azure) | `CI_MERGE_REQUEST_IID`, `CI_PROJECT_URL`, `CI_MERGE_REQUEST_TITLE`, `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `CI_COMMIT_SHA` |
| Azure Pipelines | `TF_BUILD` set | `SYSTEM_PULLREQUEST_PULLREQUESTNUMBER` or `SYSTEM_PULLREQUEST_PULLREQUESTID`, `BUILD_REPOSITORY_PROVIDER`, `SYSTEM_PULLREQUEST_PULLREQUESTURI` when the pipeline sets it, else `SYSTEM_COLLECTIONURI`, `SYSTEM_TEAMPROJECT` and `BUILD_REPOSITORY_NAME`, `SYSTEM_PULLREQUEST_PULLREQUESTTITLE`, `SYSTEM_PULLREQUEST_SOURCEBRANCH`, `SYSTEM_PULLREQUEST_TARGETBRANCH`, `BUILD_SOURCEVERSION` |
| Local | none of the above | `INFLIGHT_CHANGE_JSON` optional override |

`change.platform` is the forge that hosts the repository (`github`, `gitlab` or `azure`; `local` outside CI), which on Azure Pipelines `BUILD_REPOSITORY_PROVIDER` decides:

- **`GitHub`:** `platform` MUST be `github`. `number` is `SYSTEM_PULLREQUEST_PULLREQUESTNUMBER`, never `SYSTEM_PULLREQUEST_PULLREQUESTID`, which is GitHub's internal id. `url` is `https://github.com/<BUILD_REPOSITORY_NAME>/pull/<number>`, with `BUILD_REPOSITORY_NAME` as `owner/name`. A value the run does not give is null.
- **`TfsGit`** (Azure Repos): `platform` is `azure`, and `url` is the pull request's address on Azure Repos.
- **Any other value, or none:** `platform` is `azure` and `url` is null, so the run names no pull request.

`change.source_path` is the object YAML path relative to the workspace root (`OPENTIDE_REPO_ROOT`).

#### CI jobs

| Job id | Trigger | Command |
|--------|---------|---------|
| `inflight_shards` | pull request / merge request | `opentide generate inflight` |
| `inflight_prune` | push to default branch | `opentide generate inflight prune` |
| `share` | push to the default branch only, and only when setup selected the sharing stage | `opentide share push --changed` |
| `drift` | schedule and manual run, on the default branch only; never a push, a pull request or a merge request | `opentide --json drift --strategy <scope> --format markdown --output opentide-reports/drift.md` ([Drift job](#drift-job)) |
| `opentide-exclusions` | schedule and manual run, on the default branch only | `opentide --json exclusions hygiene --rearm --format markdown --output opentide-reports/exclusions.md` ([Exclusions hygiene job](#exclusions-hygiene-job)) |
| `deploy_staging` | pull request / merge request | `opentide deploy --strategy PREVIEW`, in the same workflow or pipeline file as `deploy_production`; GitHub `environment: staging`; GitLab `resource_group: opentide-staging` (`opentide-deploy` where the jobs share one lock, [below](#tenants-that-accept-both-strategies)) and an environment under `staging/` (e.g. `staging/mr-$CI_MERGE_REQUEST_IID`), its variables scoped `staging/*`; Azure a deployment job on the `staging` environment |
| `deploy_production` | push to the default branch | `opentide deploy --strategy RELEASE`, then the deployment-state write-back whenever the deploy started ([below](#production-deployment-state)); GitLab `resource_group: opentide-production` (`opentide-deploy` where the jobs share one lock) |

`share` is the production release. Setup defaults the stage off (`--no-sharing`; the wizard checkbox is unchecked). `opentide setup` MUST NOT emit it, or any other `opentide share` command, on a pull request or merge request. The trigger, the setup choice, and the diff are specified in [sharing.md](sharing.md#setup).

#### Inflight id records

Beside the shards, `.opentide/inflight/deployment/<uuid>.json` (`inflight.deployment::1.0`) records what pull or merge request runs created or adopted on staging tenants, and `.opentide/inflight/sysdig-falco/<tenant>.json` and `.opentide/inflight/splunk-macros/<tenant>.json` do the same for the name-keyed state ([deployment-state.md](deployment-state.md#inflight-id-record)). They are not shards: a reader of shards reads only the `*.json` files directly under `.opentide/inflight/`, and `generate inflight prune` never removes a record. `deploy_staging` publishes them to the default branch. The shard is the state of the tenants production deploys and the record the state of the tenants only `PREVIEW` reaches: the production deploy folds into deployment state only bindings a merged change held on a tenant that accepts `RELEASE`, a `PREVIEW`-only tenant's bindings stay in the record, and `staging_cleanup` deletes every binding no open or merged change holds.

| Job id | Trigger | Command |
|--------|---------|---------|
| `deploy_staging` | pull request / merge request | as above, then commits `.opentide/inflight/deployment/`, `.opentide/inflight/sysdig-falco/` and `.opentide/inflight/splunk-macros/` to the default branch whenever the deploy started ([deployment-state.md](deployment-state.md#continuous-integration) requirement 9); GitHub `permissions: contents: write, pull-requests: read`, its single `concurrency` group kept, skipped for a pull request from a fork (`if: github.event.pull_request.head.repo.full_name == github.repository`), never `pull_request_target` ([Forks](deployment-state.md#forks-and-the-jobs-write-access)) |
| `staging_cleanup` | GitHub: `pull_request` closed without merging, for a change from the repository itself (`if: github.event.pull_request.head.repo.full_name == github.repository`), and a schedule; GitLab CI and Azure Pipelines: a schedule | `opentide deploy retire-staging` with the staging environment's credentials, then the same commit, of `.opentide/inflight/` only ([deployment-state.md](deployment-state.md#continuous-integration) requirement 10). It deletes every binding no open or merged change holds, whether or not the default branch holds the rule, after the ownership check and, on a tenant that accepts `RELEASE`, never what the default-branch tip deploys there; and the record's `displaced` and `duplicates`; the scheduled run sweeps every record, including stacked pull requests merged into another base, which fire no `closed` event. It holds the same lock as `deploy_staging` (GitHub `opentide-deploy-staging`; GitLab `resource_group: opentide-staging`, `opentide-deploy` where a tenant accepts both strategies; Azure the environment lock). It never folds into a shard; GitHub `permissions: contents: write, pull-requests: read` |

### Tenants that accept both strategies

A tenant **accepts both strategies** when its platform file lists `PREVIEW` and `RELEASE` in the tenant's `strategies`, or lists none (the default; names are read as `opentide deploy` reads them: trimmed, in any case, a list or one string). Both generated deploy jobs write such a tenant, and a drift job reads it. A `manual` tenant counts: a rule that names it reaches it from either job. Where each job holds a lock of its own, a pull-request deploy and a production deploy, or a deploy and a drift run, can overlap on that tenant, and the later write wins.

The race exists only where the jobs that share the tenant exist: the `deploy_staging` job is generated (`--staging`, the default of `opentide setup ci`), or the drift job runs in `PREVIEW` scope beside the production deploy. Without either, no tenant is shared and every lock is the one in the table above.

When a workspace has such a tenant and the race exists, `opentide setup` and `opentide setup ci` MUST:

- **GitLab CI:** put `deploy_staging`, `deploy_production` and the `drift` job in one `resource_group: opentide-deploy`, in either drift scope. GitLab queues the jobs of a group without dropping one, so a staging deploy waits behind a production deploy, and the reverse. One group serves the whole workspace, since a job names one group and a pipeline has one job per strategy, not one per tenant.
- **GitHub Actions:** keep each deploy job's own `concurrency` group, `opentide-deploy-staging` and `opentide-deploy-production`, and share none. Requirement 1 of [deployment-state](deployment-state.md#continuous-integration) is not changed here: it forbids a group on the production job because GitHub cancels an older pending run, and whether a group with `queue: max` (which keeps every pending run, and which opentide's generated workflow uses) meets it is a question of its own ([RFC 0024](../rfcs/0024-drift-detection.md), unresolved question 5). Requirements 2 and 5 bound the damage of an overlap.
- **Azure Pipelines:** keep one deployment job per environment. An Exclusive Lock check protects one resource, so the `staging` and `production` environments cannot share a lock from YAML.
- **On GitHub and Azure, warn.** The `setup ci` result carries one warning that names each such tenant as `<platform>/<tenant>`, says that a pull-request deploy and a production deploy (and a `PREVIEW` drift run) can write it at the same time, and says what to do: list one strategy in the tenant's `strategies`, `PREVIEW` for a staging tenant and `RELEASE` for a production one, and give each strategy its own tenant. The warning is not given on GitLab, where the race is closed, and not when no tenant is shared.

### Production deployment state

The production deploy job (`opentide deploy --strategy RELEASE` on a push to the default branch) is the only generated job that commits deployment state. `opentide setup` and `opentide setup ci` MUST generate it to meet [deployment-state.md CI requirements 1–7](deployment-state.md#continuous-integration):

1. Queue production jobs without dropping runs (no GitHub `concurrency` group, GitLab `resource_group`, Azure the strongest available lock, documented). GitLab's group is shared with the staging deploy and a `PREVIEW` drift job where a tenant accepts both strategies ([above](#tenants-that-accept-both-strategies)).
2. Before the dry run and the deploy, overlay `.opentide/states/deployment/`, `.opentide/inflight/deployment/` and the name-keyed state and inflight record directories from the default-branch tip, then fold: mark merged changes, and move into the shard only bindings a merged change held on a tenant that accepts `RELEASE` ([deployment-state.md](deployment-state.md#on-merge-fold)).
3. Run the write-back whenever the deploy started, including after a failure, a cancellation, or a timeout.
4. Stage shards and the inflight records the fold changed independently of rule files; commit rule files only when `opentide validate --strict` passes on exactly those files, read NUL-delimited.
5. On a rebase conflict, replay this run's state delta per platform and tenant, in shards and inflight records (`opentide deploy replay-state`); a concurrent change to the same binding is `deployment_state_conflict` and fails the job.
6. On every terminal write-back failure, print the state diff and push the commit to `refs/opentide/deployment-state/<commit>` before failing.
7. Log every recorded id as `external_id_recorded` at `WARNING`.

Staging, pull-request, and merge-request deploy jobs MUST NOT commit `.opentide/states/`. They deploy to staging tenants on every platform: a create on a state-backed platform first looks the rule up by its marker and adopts it when found ([deployment-state.md](deployment-state.md#adoption)), and the ids they get go to the inflight id record ([below](#inflight-id-records)). Only a platform that does not adopt (a deployer plugin) has its creates refused with `deployment_state_unpersisted` ([deployment-state.md](deployment-state.md#the-run-cannot-persist-state)).

## Relationships

- [configuration.md](configuration.md) — how `paths.toml` is merged and overridden
- [deployment-state.md](deployment-state.md) — `.opentide/states/deployment/` and the production write-back
- [versioning.md](versioning.md) — schema artifact naming
- [drift.md](drift.md) — the second consumer of `.opentide/inflight/`, and `drift.toml`
- [exclusions.md](exclusions.md): `exclusions.toml`, the applied-exclusions record and the hygiene job
- Object specs — where instances are stored

## Defaults & overrides

Bundled `paths.toml` ships in the opentide package. Clients MAY override path values via `.opentide/configurations/paths.toml`. See [configuration.md](configuration.md).

## Examples

Object fixtures assume the default layout: rules under `objects/rules/`, etc.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.20 | 2026-12-23 | `.opentide/inflight/` stays its own root ([deployment-state](deployment-state.md#git-policy) 1.32, [specifications#31](https://github.com/opentidehq/specifications/issues/31)). No path changes. |
| 1.19 | 2026-12-23 | [CI metadata sources](#ci-metadata-sources), erratum: `change.platform` is the forge that hosts the repository, so an Azure Pipelines run that builds a GitHub repository names GitHub's pull request, by its number and never its id; the Azure Repos URL's variables are listed ([opentide#4355](https://github.com/opentidehq/opentide/issues/4355)). |
| 1.18 | 2026-12-21 | [Inflight id records](#inflight-id-records): `.opentide/inflight/deployment/<uuid>.json` and the name-keyed records beside the inflight shards; `deploy_staging` publishes them (contents write), and a new `staging_cleanup` job retires a closed, unmerged change's staging copies. Staging jobs create on every platform that adopts; `deployment_state_unpersisted` remains only for a platform that does not ([RFC 0041](../rfcs/0041-pull-request-staging.md), opentidehq/opentide#4228). `deploy_staging` runs only for same-repository changes (no `pull_request_target`) with `pull-requests: read`; `staging_cleanup` commits only `.opentide/inflight/`, never folds, and deletes the record's `duplicates`. Second review round: the production fold moves only bindings a merged change held on a tenant that accepts `RELEASE`; a `PREVIEW`-only tenant's bindings stay in the record; `staging_cleanup` deletes any binding no open or merged change holds, runs on `closed` only for same-repository changes, and its schedule sweeps every record. Third review round: `staging_cleanup` holds the staging lock and never deletes, on a tenant that accepts `RELEASE`, what the default-branch tip deploys there. |
| 1.17 | 2026-12-18 | The generated artifacts of `threat::1.1` (`threat.1.1.schema.json`, `threat.1.1.template.yaml`), as `objective::1.1` has ([threat-1.1](objects/threat-1.1.md)). |
| 1.16 | 2026-12-17 | `platforms/splunk.toml` holds the organisation's Splunk search macros (`[[macros]]`, [splunk-macros-1.0](platforms/splunk-macros-1.0.md)); `.opentide/states/splunk-macros/<tenant>.json` and `.opentide/catalogs/splunk/<tenant>/` join the layout ([RFC 0033](../rfcs/0033-splunk-search-macros.md)). |
| 1.15 | 2026-12-17 | [Tenants that accept both strategies](#tenants-that-accept-both-strategies): where such a tenant is written by the staging and the production deploy, GitLab's deploy jobs and drift job share `resource_group: opentide-deploy`; GitHub keeps each deploy job's own `concurrency` group and Azure one lock per environment, and `setup ci` warns on both, naming each tenant. The drift job's gap is closed on GitLab and stated on GitHub and Azure ([opentide#3680](https://github.com/opentidehq/opentide/issues/3680), [deployment-state](deployment-state.md) 1.18, [configuration](configuration.md) 1.5). |
| 1.14 | 2026-12-13 | [Drift job](#drift-job): one environment and one lock per job, so the scope is fixed at generation and `all` is refused; GitLab `staging/drift` with `action: access`; Azure the environment's Exclusive Lock; GitHub waits for `deploy_production` on the default branch and `deploy_staging` on any branch in either scope; a tenant that accepts both strategies is a stated gap ([opentide#3680](https://github.com/opentidehq/opentide/issues/3680)); the fix pull request never touches `.opentide/inflight/`; one `--platform` per `--drift-platform`; a drift pipeline run by hand runs no other job. The CI jobs table gains `deploy_staging` and its lock ([configuration](configuration.md) 1.4). |
| 1.12 | 2026-12-13 | Inflight shards gain a second consumer, drift on tenants that accept `PREVIEW`; the CI jobs table gains `drift` and the [Drift job](#drift-job); `.opentide/configurations/drift.toml` joins the configuration files ([drift](drift.md), [RFC 0024](../rfcs/0024-drift-detection.md)). |
| 1.13 | 2026-12-13 | [Drift job](#drift-job): a `passed` run closes the issue only when nothing was left uncompared; step 6: `drift fix --only repository` lists the other findings as `excluded`, and its exit 1 `drift_unresolved` keeps the pull request without failing the job ([drift](drift.md) 1.3). |
| 1.11 | 2026-12-12 | The Sysdig Falco macros and lists move into `platforms/sysdig.toml` (sysdig-1.1 1.16, sysdig-falco-1.0 draft rev. 3); a `platforms/sysdig-falco.toml` is refused with `sysdig_falco_file_moved`. |
| 1.10 | 2026-12-11 | `.opentide/states/sysdig-falco/`, the per-tenant state of the Sysdig Falco definitions ([deployment-state](deployment-state.md#sysdig-falco-definitions-state) 1.16). |
| 1.9 | 2026-12-11 | The Falco definition family of 1.8 is removed before any release, with `objects/falco-definitions/`, `paths.objects.falco`, `falco.1.0.schema.json`, and `falco.1.0.template.yaml`: Falco macros and lists are Sysdig configuration, `.opentide/configurations/platforms/sysdig-falco.toml` ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md), [RFC 0029](../rfcs/0029-falco-definitions.md) rewritten). |
| 1.8 | 2026-12-11 | The Falco definition family, `objects/falco-definitions/` (`paths.objects.falco`), with `falco.1.0.schema.json` and `falco.1.0.template.yaml` ([falco-1.0](objects/falco-1.0.md), draft; opentidehq/opentide#3513). The family is optional; threat, objective, and rule stay the core families. |
| 1.7 | 2026-12-10 | `.opentide/catalogs/sysdig/<tenant>/`, the Sysdig tenant snapshot `opentide sync sysdig` writes ([sysdig-1.1](platforms/sysdig-1.1.md#tenant-snapshot), [RFC 0028](../rfcs/0028-sysdig-live-tenant-corrections.md)). |
| 1.6 | 2026-11-25 | The shard directory no longer lists Microsoft Defender for Endpoint, which is removed; its replacement, `microsoft_defender`, keeps no shard ([RFC 0021](../rfcs/0021-defender-graph-beta-detection-rules.md)). |
| 1.5 | 2026-10-20 | The production deploy job runs `opentide deploy --strategy RELEASE`; opentide 0.17.0 removed `--plan`. |
| 1.4 | 2026-10-19 | `objective::1.1` schema and template artifacts beside `objective::1.0` ([RFC 0011](../rfcs/0011-signal-reuse.md)). |
| 1.3 | 2026-10-19 | Object instances are the YAML files placed directly in each family directory. A file in a subfolder is not an instance and is neither deployed nor shared ([specifications#16](https://github.com/opentidehq/specifications/pull/16), [opentide#312](https://github.com/opentidehq/opentide/issues/312)). |
| 1.2 | 2026-10-16 | The production deploy job has no GitHub Actions `concurrency` group ([specifications#43](https://github.com/opentidehq/specifications/issues/43)). |
| 1.1 | 2026-10-16 | `.opentide/states/deployment/` holds committed deployment-state shards; `.opentide/states/` is never ignored whole and setup ignores `sharing.jsonl` only. The production deploy job serialises, overlays the default branch's state, and writes it back, and staging jobs cannot create on state-backed platforms ([RFC 0010](../rfcs/0010-deployment-external-ids.md)). |
| 1.0 | 2026-09-28 | Optional CI stage `share` runs `opentide share push --changed` on a push to the default branch. |
| 1.0 | 2026-09-28 | Sharing uses one client file, `sharing.toml`, and one generated ledger, `.opentide/states/sharing.jsonl`. |
| 1.0 | 2026-06-25 | Initial spec from opentide `paths.toml` |
| 1.21 | 2026-12-23 | The [exclusions hygiene job](#exclusions-hygiene-job); `.opentide/configurations/exclusions.toml` and `.opentide/states/exclusions/` join the layout ([exclusions](exclusions.md) 1.0, [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md)). |
